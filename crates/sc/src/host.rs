//! The client's side of a conversation with a host (docs/host.md): connect,
//! sign in, ask. Used by `sc` for `sc://` remotes and by `sc-host` to look
//! after a running host.

use crate::heard::Answer;
use crate::packet::{Frame, Kind};
use crate::repo::Records;
use crate::sync::{self, Ask, Fault, FaultKind, Hello, PROTOCOL, Welcome};
use crate::transport::{self, Framed, TransportError};
use rustls::pki_types::CertificateDer;
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::timeout;

/// Port of a host when none is named.
pub const PORT: u16 = 7420;
const CONNECT: Duration = Duration::from_secs(15);
/// The longest answer read. The branches of a repository are the longest there
/// is, and it cannot have more than this.
const LONGEST: usize = 64 << 20;

/// Why a request did not get its answer.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// No connection, or it broke.
    #[error("cannot reach the host: {0}")]
    Unreachable(#[from] TransportError),
    /// The same at each of several addresses.
    #[error("the host answers at none of its addresses: {said}")]
    Nowhere {
        /// Each address and what was wrong there.
        said: String,
        /// As [`HostError::lasting`], for all of them.
        lasting: bool,
    },
    /// It takes too long.
    #[error("the host does not answer")]
    Silent,
    /// The host says no, in words of its own.
    #[error("the host says: {}", .0.message)]
    Fault(Fault),
    /// It answered something this version does not understand.
    #[error("the host answered in a way this version does not understand: {0}")]
    Strange(&'static str),
}

impl HostError {
    /// Whether nothing but another certificate or setting can help.
    pub fn lasting(&self) -> bool {
        match self {
            HostError::Unreachable(e) => e.lasting(),
            HostError::Nowhere { lasting, .. } => *lasting,
            _ => false,
        }
    }
}

/// Where a host is and how to know it.
#[derive(Clone)]
pub struct Address {
    /// Name or address, as in its certificate.
    pub name: String,
    /// Port.
    pub port: u16,
    /// The CA that signed the host's certificate. Only this one is trusted.
    pub ca: PathBuf,
}

impl Address {
    /// The way there, with a certificate of the client's own if the host
    /// wants one.
    pub fn way(&self, identity: Option<&(PathBuf, PathBuf)>) -> Result<Way, HostError> {
        Ok(Way {
            at: vec![(self.name.clone(), self.port)],
            tls_name: self.name.clone(),
            cas: transport::load_certs(&self.ca)?,
            identity: identity.cloned().map(Identity::from),
        })
    }
}

/// How to reach a host from wherever this computer is. A host at home has one
/// address there and another from outside; whichever answers with the right
/// certificate is it.
#[derive(Debug, Clone)]
pub struct Way {
    /// Names or addresses, and ports, the usual one first.
    pub at: Vec<(String, u16)>,
    /// The name in the host's certificate, whatever its address.
    pub tls_name: String,
    /// The CAs one of which signed that certificate. No other is trusted.
    pub cas: Vec<CertificateDer<'static>>,
    /// A certificate and key for this client, for a host that asks for one
    /// (`SC_HOST_CLIENT_CA`).
    pub identity: Option<Identity>,
}

/// A certificate and its key, PEM.
#[derive(Clone)]
pub enum Identity {
    /// In these files.
    Files(PathBuf, PathBuf),
    /// Read already.
    Text(String, String),
}

impl From<(PathBuf, PathBuf)> for Identity {
    fn from((cert, key): (PathBuf, PathBuf)) -> Identity {
        Identity::Files(cert, key)
    }
}

// Never the key.
impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Identity::Files(cert, _) => write!(f, "Identity({})", cert.display()),
            Identity::Text(..) => f.write_str("Identity(..)"),
        }
    }
}

/// What a host has and the client may lack.
pub(crate) enum Offered {
    /// Ids of objects.
    Objects(Vec<String>),
    /// Commits with records, and the names of those.
    Records(Vec<(String, String)>),
}

/// What the client asked for.
pub(crate) enum Wanted {
    /// Pieces of objects.
    Pieces(Vec<u8>),
    /// Records of some commits.
    Records(Vec<Records>),
}

/// How much later each further address is tried, so that the first wins when
/// several work.
const HEAD_START: Duration = Duration::from_millis(300);

/// A signed-in connection.
pub struct Client {
    io: Framed<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    /// The request under way.
    stream: u32,
    /// The account the token belongs to.
    pub who: Option<String>,
    /// When the token stops working, in ms since 1970.
    pub expires: Option<i64>,
    /// From when on it can be renewed.
    pub(crate) renews: Option<i64>,
}

impl Client {
    /// Connects to the host at `at` and signs in with `token`.
    pub async fn connect(at: &Address, token: Option<String>) -> Result<Client, HostError> {
        Client::through(&at.way(None)?, token).await
    }

    /// The same, at whichever of the host's addresses answers first. The token
    /// goes only to one whose certificate is right: in another network, the
    /// host's address at home may be somebody else's computer.
    pub async fn through(way: &Way, token: Option<String>) -> Result<Client, HostError> {
        let identity = match &way.identity {
            Some(Identity::Files(cert, key)) => {
                Some((transport::load_certs(cert)?, transport::load_key(key)?))
            }
            Some(Identity::Text(cert, key)) => {
                Some((transport::read_certs(cert)?, transport::read_key(key)?))
            }
            None => None,
        };
        let cfg = transport::client_config(transport::roots(&way.cas)?, identity)?;
        let mut tries = tokio::task::JoinSet::new();
        for (n, (name, port)) in (0u32..).zip(&way.at) {
            // An IPv6 address needs brackets beside a port.
            let to = match name.contains(':') {
                true => format!("[{name}]:{port}"),
                false => format!("{name}:{port}"),
            };
            let (cfg, tls_name) = (cfg.clone(), way.tls_name.clone());
            tries.spawn(async move {
                tokio::time::sleep(HEAD_START * n).await;
                let io = timeout(CONNECT, transport::connect(&to, &tls_name, cfg)).await;
                let io = io.map_err(|_| HostError::Silent);
                io.and_then(|r| r.map_err(Into::into)).map_err(|e| (to, e))
            });
        }
        let mut failed = Vec::new();
        let io = loop {
            match tries.join_next().await {
                Some(Ok(Ok(io))) => break io,
                Some(Ok(Err(e))) => failed.push(e),
                Some(Err(_)) => {}
                None if failed.len() == 1 => return Err(failed.remove(0).1),
                None => {
                    let said = failed.iter().map(|(to, e)| format!("{to}: {e}"));
                    return Err(HostError::Nowhere {
                        said: said.collect::<Vec<_>>().join("; "),
                        lasting: failed.iter().all(|(_, e)| e.lasting()),
                    });
                }
            }
        };
        drop(tries);
        let mut c = Client {
            io,
            stream: 0,
            who: None,
            expires: None,
            renews: None,
        };
        let hello = Hello {
            protocol: PROTOCOL,
            token,
        };
        let w: Welcome = c.exchange(Kind::Hello, Kind::Hello, 0, &hello).await?;
        (c.who, c.expires, c.renews) = (w.who, w.expires, w.renews);
        Ok(c)
    }

    /// Asks and waits for the answer, which is fit to be shown and used
    /// ([`crate::heard`]).
    pub async fn ask<T: Answer>(&mut self, ask: &Ask) -> Result<T, HostError> {
        self.stream = self.stream.wrapping_add(1).max(1);
        self.same(ask).await
    }

    /// Asks as part of the request under way.
    pub(crate) async fn same<T: Answer>(&mut self, ask: &Ask) -> Result<T, HostError> {
        self.exchange(Kind::Ask, Kind::Answer, self.stream, ask)
            .await
    }

    /// Sends a message of the request under way.
    pub(crate) async fn send(&mut self, kind: Kind, payload: Vec<u8>) -> Result<(), HostError> {
        let f = Frame::new(kind, self.stream, payload).map_err(TransportError::from)?;
        let sent = self.io.send(&f).await;
        if sent.is_err() {
            // It may have said why before it closed.
            if let Err(e @ HostError::Fault(_)) = self.receive().await {
                return Err(e);
            }
        }
        Ok(sent?)
    }

    async fn of_this(&mut self) -> Result<Frame, HostError> {
        let f = self.receive().await?;
        if f.stream != self.stream {
            return Err(HostError::Strange("an answer to something else"));
        }
        Ok(f)
    }

    /// What the host wants of an offer, and from which byte on.
    pub(crate) async fn wants(&mut self) -> Result<Vec<(String, u64)>, HostError> {
        let f = self.of_this().await?;
        (f.kind == Kind::Want)
            .then(|| crate::packet::wants(&f.payload))
            .flatten()
            .ok_or(HostError::Strange("not the list that belongs here"))
    }

    /// The host's next offer, or `None` when it has no more.
    pub(crate) async fn offer(&mut self) -> Result<Option<Offered>, HostError> {
        let f = self.of_this().await?;
        let read = match f.kind {
            Kind::End => return Ok(None),
            Kind::Offer => crate::packet::ids(&f.payload).map(Offered::Objects),
            Kind::Told => crate::packet::told(&f.payload).map(Offered::Records),
            _ => return Err(HostError::Strange("not an offer")),
        };
        read.map(Some)
            .ok_or(HostError::Strange("an offer that does not read"))
    }

    /// What was wanted, or `None` once all of it came.
    pub(crate) async fn wanted(&mut self) -> Result<Option<Wanted>, HostError> {
        let f = self.of_this().await?;
        match f.kind {
            Kind::Part => Ok(Some(Wanted::Pieces(f.payload))),
            Kind::Records => sync::read(&f)
                .map(|r| Some(Wanted::Records(r)))
                .ok_or(HostError::Strange("records that do not read")),
            Kind::Answer => Ok(None),
            _ => Err(HostError::Strange("neither objects nor an answer")),
        }
    }

    async fn exchange<A: serde::Serialize, T: Answer>(
        &mut self,
        send: Kind,
        want: Kind,
        stream: u32,
        v: &A,
    ) -> Result<T, HostError> {
        let f = sync::frame(send, stream, v).map_err(TransportError::from)?;
        // Nothing was asked: it can only say why it ends the connection, and
        // that may be lost once it gets a request on one that it closed.
        if self.io.arrived().await {
            self.receive().await?;
            return Err(HostError::Strange("an answer to nothing"));
        }
        // A host that says no at once may close before all of it is sent; its
        // reason is still there to read.
        let sent = self.io.send(&f).await;
        let got = match self.receive().await {
            Err(HostError::Unreachable(_)) if sent.is_err() => {
                return Err(sent.map_or_else(Into::into, |()| HostError::Silent));
            }
            got => got?,
        };
        if got.kind != want || got.stream != stream {
            return Err(HostError::Strange("an answer to something else"));
        }
        let got: Option<T> = sync::read(&got);
        got.ok_or("an answer that does not read")
            .and_then(T::heard)
            .map_err(HostError::Strange)
    }

    /// The next message, a long answer whole; a fault from the host is an
    /// error.
    async fn receive(&mut self) -> Result<Frame, HostError> {
        let mut first: Vec<u8> = Vec::new();
        let f = loop {
            let mut f = match self.io.recv().await {
                Ok(Some(f)) => f,
                Ok(None) => return Err(HostError::Strange("it closed the connection")),
                Err(TransportError::Timeout) => return Err(HostError::Silent),
                Err(e) => return Err(e.into()),
            };
            if first.len() + f.payload.len() > LONGEST {
                return Err(HostError::Strange("an answer without an end"));
            }
            match f.kind {
                Kind::More if !f.payload.is_empty() => first.append(&mut f.payload),
                Kind::Answer if !first.is_empty() => {
                    first.append(&mut f.payload);
                    f.payload = std::mem::take(&mut first);
                    break f;
                }
                Kind::Error => break f,
                _ if first.is_empty() => break f,
                _ => return Err(HostError::Strange("half an answer")),
            }
        };
        if f.kind == Kind::Error {
            let fault = sync::read(&f).unwrap_or(Fault::new(FaultKind::Internal, "(no reason)"));
            return Err(HostError::Fault(printable(fault)));
        }
        Ok(f)
    }
}

/// A host's words go to a terminal or an agent: only plain characters, and
/// not more than a few lines of them.
fn printable(mut f: Fault) -> Fault {
    f.message = f
        .message
        .chars()
        .filter(|c| !crate::text::is_hidden(*c))
        .take(1000)
        .collect();
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T345: a hostile host could otherwise move the cursor, change colours
    /// or fill the screen of whoever reads its answer.
    #[test]
    fn t345_a_hosts_words_are_plain_text_and_not_many() {
        let says = |s: &str| printable(Fault::new(FaultKind::Refused, s)).message;
        assert_eq!(
            says("no\u{1b}[2J\u{1b}]0;x\u{7} room\r\n\u{9b}1m\0\u{7f}\u{202e}\u{2028}\u{200b}é"),
            "no[2J]0;x room1mé"
        );
        assert_eq!(says(&"é".repeat(5000)), "é".repeat(1000));
    }
}
