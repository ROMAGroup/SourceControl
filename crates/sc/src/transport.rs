//! Network transport: [`crate::packet`] frames over TLS 1.3 (rustls), with
//! optional mutual TLS so the server can tell which agent or person is
//! connecting. TLS 1.2 and older are not offered. No custom handshake.

use crate::packet::{self, Frame, HEADER_LEN, Header, PacketError};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::path::Path;
use std::sync::Arc;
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

/// Accepts the TLS handshake on an incoming connection.
pub async fn accept(
    tcp: tokio::net::TcpStream,
    cfg: Arc<ServerConfig>,
) -> Result<Framed<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>, TransportError> {
    tcp.set_nodelay(true)?;
    let tls = tokio_rustls::TlsAcceptor::from(cfg).accept(tcp).await?;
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
}

impl<S: AsyncRead + AsyncWrite + Unpin> Framed<S> {
    /// Wraps a stream with a 60 second idle timeout.
    pub fn new(io: S) -> Framed<S> {
        Framed {
            io,
            idle: Duration::from_secs(60),
            out: Vec::new(),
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
        let first = match tokio::time::timeout(self.idle, self.io.read(&mut h[..1])).await {
            Err(_) => return Err(TransportError::Timeout),
            Ok(r) => r?,
        };
        if first == 0 {
            return Ok(None);
        }
        match tokio::time::timeout(self.idle, self.io.read_exact(&mut h[1..])).await {
            Err(_) => return Err(TransportError::Timeout),
            Ok(r) => {
                r?;
            }
        }
        Ok(Some(packet::parse_header(&h)?))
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
}
