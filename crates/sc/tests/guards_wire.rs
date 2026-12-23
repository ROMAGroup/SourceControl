//! Guards on the wire (T10 to T13) that no other test noticed when they were
//! taken out: the protocol both sides must name, TLS 1.3 on the client, idle
//! limits and the frame decoder.

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sc::packet::{Decoder, Frame, Kind, PacketError};
use sc::transport::{self, Framed, TransportError};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// A throwaway authority and a certificate for `localhost` from it.
fn pki() -> (CertificateDer<'static>, Identity) {
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
    let kp = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&kp, &ca)
        .unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
    (ca.as_ref().der().clone(), (vec![cert.der().clone()], key))
}

#[allow(deprecated)] // ring provider: see transport::crypto_provider
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap().to_string();
    (l, a)
}

/// Connects with [`transport::connect`] to a server that offers only
/// `versions` and `alpn`; the error, if any.
async fn connect_to(
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Option<TransportError> {
    let (ca, (chain, key)) = pki();
    let mut scfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    scfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
        tls.accept(tcp).await.is_ok()
    });
    let ccfg = transport::client_config(transport::roots(&[ca]).unwrap(), None).unwrap();
    let r = transport::connect(&addr, "localhost", ccfg).await.err();
    let _ = server.await;
    r
}

#[tokio::test]
async fn t11_our_client_refuses_a_tls12_server() {
    let ours: &[&[u8]] = &[transport::ALPN];
    assert!(connect_to(&[&rustls::version::TLS13], ours).await.is_none());
    assert!(connect_to(&[&rustls::version::TLS12], ours).await.is_some());
}

/// A server that names no protocol completes the handshake: only our own
/// check tells it is not a SourceControl server.
#[tokio::test]
async fn our_client_refuses_a_server_that_names_no_protocol() {
    let e = connect_to(&[&rustls::version::TLS13], &[]).await;
    assert!(matches!(e, Some(TransportError::Tls(_))), "{e:?}");
}

/// The same for a client: another program that trusts our authority.
#[tokio::test]
async fn our_server_refuses_a_client_that_names_no_protocol() {
    let (ca, (chain, key)) = pki();
    let scfg = transport::server_config(chain, key, None).unwrap();
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        transport::accept(tcp, scfg).await.err()
    });
    let ccfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(transport::roots(&[ca]).unwrap())
        .with_no_client_auth();
    let tcp = TcpStream::connect(&addr).await.unwrap();
    let _tls = tokio_rustls::TlsConnector::from(Arc::new(ccfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    let e = server.await.unwrap();
    assert!(matches!(e, Some(TransportError::Tls(_))), "{e:?}");
}

#[test]
fn a_certificate_file_that_holds_none_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("ca.pem");
    std::fs::write(&p, "# nothing here\n").unwrap();
    assert!(matches!(
        transport::load_certs(&p),
        Err(TransportError::Tls(_))
    ));
}

/// T13: a peer that goes quiet before a frame, inside its header or inside
/// its payload is let go, so silent connections do not pile up.
#[tokio::test]
async fn t13_a_peer_that_goes_quiet_is_let_go() {
    let frame = Frame::new(Kind::Ping, 1, vec![7; 100]).unwrap().encode();
    for sent in [0, 5, 50] {
        let (mut peer, ours) = tokio::io::duplex(4096);
        peer.write_all(&frame[..sent]).await.unwrap();
        let mut f = Framed::new(ours);
        f.set_idle_timeout(Duration::from_millis(1));
        // The long limit is only met when the idle limit is missing, so
        // that this fails instead of hanging.
        let r = tokio::time::timeout(Duration::from_secs(120), f.recv()).await;
        assert!(
            matches!(r, Ok(Err(TransportError::Timeout))),
            "{sent} bytes: {r:?}"
        );
    }
}

#[test]
fn t13_the_decoder_refuses_a_stranger_at_once() {
    // Two bytes are enough to tell: no waiting for ten more.
    let mut d = Decoder::new();
    d.feed(b"HT").unwrap();
    assert_eq!(d.next_frame(), Err(PacketError::Magic));
}

#[test]
fn t13_only_an_object_frame_with_a_whole_id_is_an_object() {
    let short = Frame::new(Kind::Object, 1, vec![0; 31]).unwrap();
    assert_eq!(short.object_parts(), Err(PacketError::ShortObject));
    let other = Frame::new(Kind::Error, 1, vec![0; 64]).unwrap();
    assert_eq!(other.object_parts(), Err(PacketError::ShortObject));
}
