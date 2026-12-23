//! The client's side of a conversation with a host (docs/host.md): connect,
//! sign in, ask. Used by `sc` for `sc://` remotes and by `sc-host` to look
//! after a running host.

use crate::packet::{Frame, Kind};
use crate::sync::{self, Ask, Fault, FaultKind, Hello, PROTOCOL, Welcome};
use crate::transport::{self, Framed, TransportError};
use serde::de::DeserializeOwned;
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::timeout;

/// Port of a host when none is named.
pub const PORT: u16 = 7420;
const CONNECT: Duration = Duration::from_secs(15);

/// Why a request did not get its answer.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// No connection, or it broke.
    #[error("cannot reach the host: {0}")]
    Unreachable(#[from] TransportError),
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

/// A signed-in connection.
pub struct Client {
    io: Framed<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    next: u32,
    /// The account the token belongs to.
    pub who: Option<String>,
}

impl Client {
    /// Connects to the host at `at` and signs in with `token`.
    pub async fn connect(at: &Address, token: Option<String>) -> Result<Client, HostError> {
        let roots = transport::roots(&transport::load_certs(&at.ca)?)?;
        let cfg = transport::client_config(roots, None)?;
        // An IPv6 address needs brackets beside a port.
        let to = match at.name.contains(':') {
            true => format!("[{}]:{}", at.name, at.port),
            false => format!("{}:{}", at.name, at.port),
        };
        let io = timeout(CONNECT, transport::connect(&to, &at.name, cfg))
            .await
            .map_err(|_| HostError::Silent)??;
        let mut c = Client {
            io,
            next: 1,
            who: None,
        };
        let hello = Hello {
            protocol: PROTOCOL,
            token,
        };
        let w: Welcome = c.exchange(Kind::Hello, Kind::Hello, 0, &hello).await?;
        c.who = w.who;
        Ok(c)
    }

    /// Asks and waits for the answer.
    pub async fn ask<T: DeserializeOwned>(&mut self, ask: &Ask) -> Result<T, HostError> {
        let s = self.next;
        self.next = self.next.wrapping_add(1).max(1);
        self.exchange(Kind::Ask, Kind::Answer, s, ask).await
    }

    async fn exchange<A: serde::Serialize, T: DeserializeOwned>(
        &mut self,
        send: Kind,
        want: Kind,
        stream: u32,
        v: &A,
    ) -> Result<T, HostError> {
        let f = sync::frame(send, stream, v).map_err(TransportError::from)?;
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
        sync::read(&got).ok_or(HostError::Strange("an answer that does not read"))
    }

    /// The next message; a fault from the host is an error.
    async fn receive(&mut self) -> Result<Frame, HostError> {
        let f = match self.io.recv().await {
            Ok(Some(f)) => f,
            Ok(None) => return Err(HostError::Strange("it closed the connection")),
            Err(TransportError::Timeout) => return Err(HostError::Silent),
            Err(e) => return Err(e.into()),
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
        .filter(|c| !c.is_control())
        .take(1000)
        .collect();
    f
}
