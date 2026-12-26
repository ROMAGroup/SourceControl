//! Network transport: [`crate::packet`] frames over TLS 1.3 (rustls), with
//! optional mutual TLS so the server can tell which agent or person is
//! connecting. TLS 1.2 and older are not offered. No custom handshake.

use crate::packet::{self, Frame, HEADER_LEN, Header, PacketError};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// ALPN protocol id. A peer that does not offer it is refused.
pub const ALPN: &[u8] = b"sc/1";

/// Transport errors.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// Socket or TLS error.
    #[error("connection error: {0}")]
    Io(#[from] std::io::Error),
    /// TLS configuration error (bad certificate, key or CA).
    #[error("TLS setup error: {0}")]
    Tls(String),
    /// Peer sent an invalid frame.
    #[error("protocol error: {0}")]
    Packet(#[from] PacketError),
    /// Peer sent nothing for longer than the idle timeout.
    #[error("peer idle for too long")]
    Timeout,
}

impl TransportError {
    /// Whether a certificate is wrong, on either side, or a setting. Trying
    /// again changes nothing about that.
    pub fn lasting(&self) -> bool {
        use rustls::AlertDescription as A;
        let tls = match self {
            TransportError::Tls(_) => return true,
            TransportError::Io(e) => e.get_ref().and_then(|e| e.downcast_ref()),
            _ => None,
        };
        match tls {
            Some(rustls::Error::InvalidCertificate(_)) => true,
            Some(rustls::Error::AlertReceived(a)) => matches!(
                a,
                A::BadCertificate
                    | A::UnsupportedCertificate
                    | A::CertificateRevoked
                    | A::CertificateExpired
                    | A::CertificateUnknown
                    | A::UnknownCA
                    | A::CertificateRequired
            ),
            _ => false,
        }
    }
}

fn tls_err(e: impl std::fmt::Display) -> TransportError {
    TransportError::Tls(e.to_string())
}

pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // rustls 0.23.48 deprecates ring's provider because ring has no
    // post-quantum key exchange. ring stays the documented choice
    // (docs/security/crypto.md) until switching providers is decided.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Reads every certificate in a PEM file.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(tls_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(tls_err)?;
    if certs.is_empty() {
        return Err(tls_err(format!("no certificates in {}", path.display())));
    }
    Ok(certs)
}

/// Reads one private key from a PEM file.
pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, TransportError> {
    PrivateKeyDer::from_pem_file(path).map_err(tls_err)
}

/// Like [`load_certs`], from the text itself.
pub(crate) fn read_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
    match certs.map_err(tls_err)? {
        none if none.is_empty() => Err(tls_err("no certificate in what was given")),
        certs => Ok(certs),
    }
}

/// Like [`load_key`], from the text itself.
pub(crate) fn read_key(pem: &str) -> Result<PrivateKeyDer<'static>, TransportError> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(tls_err)
}

/// Builds a root store from CA certificates.
pub fn roots(cas: &[CertificateDer<'static>]) -> Result<RootCertStore, TransportError> {
    let mut r = RootCertStore::empty();
    for c in cas {
        r.add(c.clone()).map_err(tls_err)?;
    }
    Ok(r)
}

/// Server TLS config: TLS 1.3 only, ALPN `sc/1`. With `client_ca`, every
/// client must present a certificate signed by it (mutual TLS).
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_ca: Option<RootCertStore>,
) -> Result<Arc<ServerConfig>, TransportError> {
    let builder = ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?;
    let builder = match client_ca {
        Some(ca) => {
            let v = WebPkiClientVerifier::builder_with_provider(Arc::new(ca), crypto_provider())
                .build()
                .map_err(tls_err)?;
            builder.with_client_cert_verifier(v)
        }
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder.with_single_cert(chain, key).map_err(tls_err)?;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

/// Client TLS config: TLS 1.3 only, trusts only `roots` (never the system
/// store by default, so a public CA cannot impersonate our server).
pub fn client_config(
    roots: RootCertStore,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<ClientConfig>, TransportError> {
    let builder = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .with_root_certificates(roots);
    let mut cfg = match identity {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key).map_err(tls_err)?,
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

/// Connects to `addr` and completes the TLS handshake, checking the server
/// certificate against `server_name`.
pub async fn connect(
    addr: &str,
    server_name: &str,
    cfg: Arc<ClientConfig>,
) -> Result<Framed<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>, TransportError> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    tcp.set_nodelay(true)?;
    let name = ServerName::try_from(server_name.to_string()).map_err(tls_err)?;
    let tls = tokio_rustls::TlsConnector::from(cfg)
        .connect(name, tcp)
        .await?;
    if tls.get_ref().1.alpn_protocol() != Some(ALPN) {
        return Err(tls_err("server did not agree to protocol sc/1"));
    }
    Ok(Framed::new(tls))
}

/// How long, and how much, a peer that was refused is still heard.
const HEARD_FOR: Duration = Duration::from_secs(1);
const HEARD: u64 = 64 * 1024;

/// Reads what a peer still sends, and forgets it, until it closes its side:
/// `most` bytes at most. Whoever closes a connection with something unread
/// resets it, and on Windows the peer then loses what was said to it last,
/// such as why it is refused.
async fn hear_out(io: impl AsyncRead + Unpin, most: u64) {
    let _ = tokio::io::copy(&mut io.take(most), &mut tokio::io::sink()).await;
}

/// Accepts the TLS handshake on an incoming connection. One that is refused
/// takes a second longer at most ([`hear_out`]).
pub async fn accept(
    tcp: tokio::net::TcpStream,
    cfg: Arc<ServerConfig>,
) -> Result<Framed<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>, TransportError> {
    tcp.set_nodelay(true)?;
    let accept = tokio_rustls::TlsAcceptor::from(cfg).accept(tcp);
    let tls = match accept.into_fallible().await {
        Ok(tls) => tls,
        Err((e, mut tcp)) => {
            let gone = async {
                let _ = tcp.shutdown().await;
                hear_out(&mut tcp, HEARD).await;
            };
            let _ = tokio::time::timeout(HEARD_FOR, gone).await;
            return Err(e.into());
        }
    };
    if tls.get_ref().1.alpn_protocol() != Some(ALPN) {
        return Err(tls_err("client did not offer protocol sc/1"));
    }
    Ok(Framed::new(tls))
}

/// Frames over any async byte stream. Reads the header first and checks it
/// before reading the payload, so a bad length never causes an allocation.
pub struct Framed<S> {
    io: S,
    idle: Duration,
    out: Vec<u8>,
    /// The first byte of the next frame, when [`Framed::arrived`] found it.
    early: Option<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Framed<S> {
    /// Wraps a stream with a 60 second idle timeout.
    pub fn new(io: S) -> Framed<S> {
        Framed {
            io,
            idle: Duration::from_secs(60),
            out: Vec::new(),
            early: None,
        }
    }

    /// Changes the idle timeout for [`Framed::recv`].
    pub fn set_idle_timeout(&mut self, d: Duration) {
        self.idle = d;
    }

    /// Queues a frame. Call [`Framed::flush`] to send queued frames; batching
    /// many small frames into one write is much faster than one write each.
    pub fn queue(&mut self, f: &Frame) {
        f.encode_into(&mut self.out);
    }

    /// Sends queued frames.
    pub async fn flush(&mut self) -> Result<(), TransportError> {
        self.io.write_all(&self.out).await?;
        self.out.clear();
        self.io.flush().await?;
        Ok(())
    }

    /// Queues and sends one frame.
    pub async fn send(&mut self, f: &Frame) -> Result<(), TransportError> {
        self.queue(f);
        self.flush().await
    }

    /// Receives the next frame. `Ok(None)` means the peer closed cleanly
    /// between frames.
    pub async fn recv(&mut self) -> Result<Option<Frame>, TransportError> {
        match self.recv_header().await? {
            Some(h) => Ok(Some(self.recv_payload(h).await?)),
            None => Ok(None),
        }
    }

    /// The first half of [`Framed::recv`]: the next frame's checked header.
    /// Nothing is allocated for its payload yet, so a server can first see
    /// whether it has room for one of this size.
    pub async fn recv_header(&mut self) -> Result<Option<Header>, TransportError> {
        let mut h = [0u8; HEADER_LEN];
        // A clean close is EOF before the first header byte. EOF inside a
        // header or payload is an error: the peer cut a frame short.
        if let Some(b) = self.early.take() {
            h[0] = b;
        } else {
            let first = tokio::time::timeout(self.idle, self.io.read(&mut h[..1])).await;
            if first.map_err(|_| TransportError::Timeout)?? == 0 {
                return Ok(None);
            }
        }
        match tokio::time::timeout(self.idle, self.io.read_exact(&mut h[1..])).await {
            Err(_) => return Err(TransportError::Timeout),
            Ok(r) => {
                r?;
            }
        }
        Ok(Some(packet::parse_header(&h)?))
    }

    /// Whether the peer said something already, or closed: then
    /// [`Framed::recv`] tells what, without waiting for it. Asked before
    /// something is sent to a peer that closes a connection by itself: on
    /// Windows, sending to one that did loses what it said last.
    pub async fn arrived(&mut self) -> bool {
        for again in [true, false] {
            if self.early.is_some() {
                return true;
            }
            let mut b = [0u8; 1];
            let io = &mut self.io;
            let got = std::future::poll_fn(|cx| {
                let mut b = tokio::io::ReadBuf::new(&mut b);
                Poll::Ready(match Pin::new(&mut *io).poll_read(cx, &mut b) {
                    Poll::Ready(r) => Some(r.map(|()| b.filled().first().copied())),
                    Poll::Pending => None,
                })
            })
            .await;
            match got {
                Some(Ok(Some(b))) => self.early = Some(b),
                // Closed, or broken: that is there to be read again.
                Some(_) => return true,
                // The runtime looks at the network only now and then; this
                // makes it.
                None if again => tokio::task::yield_now().await,
                None => {}
            }
        }
        self.early.is_some()
    }

    /// The second half: the payload that belongs to the header just received.
    pub async fn recv_payload(&mut self, hdr: Header) -> Result<Frame, TransportError> {
        let mut payload = vec![0u8; hdr.len];
        match tokio::time::timeout(self.idle, self.io.read_exact(&mut payload)).await {
            Err(_) => return Err(TransportError::Timeout),
            Ok(r) => {
                r?;
            }
        }
        Ok(Frame {
            kind: hdr.kind,
            stream: hdr.stream,
            payload,
        })
    }

    /// Sends bytes as they are, for tests that play a hostile peer.
    #[doc(hidden)]
    pub async fn send_raw_for_tests(&mut self, bytes: &[u8]) {
        let _ = self.io.write_all(bytes).await;
        let _ = self.io.flush().await;
    }

    /// Closes the write side.
    pub async fn shutdown(&mut self) -> Result<(), TransportError> {
        self.io.shutdown().await?;
        Ok(())
    }

    /// Closes the write side after a last word, and hears the peer out, up to
    /// `most` bytes, so that the word arrives. Until the peer closes its side:
    /// the caller sets a limit in time.
    pub async fn part(&mut self, most: u64) -> Result<(), TransportError> {
        self.shutdown().await?;
        hear_out(&mut self.io, most).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Kind;
    use std::io;
    use std::task::Context;

    /// Says that nothing is there as often as `not_yet`, as a network does that
    /// the runtime did not look at yet; then all of `has`.
    struct Slow {
        not_yet: u32,
        has: Vec<u8>,
    }

    impl AsyncRead for Slow {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            b: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.not_yet > 0 {
                self.not_yet -= 1;
                return Poll::Pending;
            }
            let n = b.remaining().min(self.has.len());
            b.put_slice(&self.has.drain(..n).collect::<Vec<_>>());
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Slow {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            b: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// T354: what arrived is seen though the first look finds nothing yet, and
    /// nothing of it is lost by looking.
    #[tokio::test]
    async fn t354_a_last_word_is_looked_for_twice() {
        let f = Frame::new(Kind::Pong, 3, b"last".to_vec()).unwrap();
        for (not_yet, there) in [(0, true), (1, true), (9, false)] {
            let has = f.encode();
            let mut c = Framed::new(Slow { not_yet, has });
            assert_eq!(c.arrived().await, there, "{not_yet}");
            if there {
                assert!(c.arrived().await, "still");
                assert_eq!(c.recv().await.unwrap().unwrap(), f);
            }
        }
    }
}
