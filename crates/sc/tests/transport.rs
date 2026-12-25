//! TLS transport tests over loopback, with a throwaway CA made per test run.

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sc::packet::{Frame, Kind, PacketError};
use sc::transport::{self, TransportError};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Pki {
    ca: CertificateDer<'static>,
    server: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
    client: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
}

fn leaf(
    name: &str,
    issuer: &CertifiedIssuer<'_, KeyPair>,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let kp = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .signed_by(&kp, issuer)
        .unwrap();
    (
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
    )
}

fn pki() -> Pki {
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
    Pki {
        ca: ca.as_ref().der().clone(),
        server: leaf("localhost", &ca),
        client: leaf("agent-1", &ca),
    }
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap().to_string();
    (l, a)
}

#[tokio::test]
async fn mutual_tls_round_trip() {
    let p = pki();
    let scfg = transport::server_config(
        p.server.0,
        p.server.1,
        Some(transport::roots(std::slice::from_ref(&p.ca)).unwrap()),
    )
    .unwrap();
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let mut f = transport::accept(tcp, scfg).await.unwrap();
        let mut ids = Vec::new();
        while let Some(fr) = f.recv().await.unwrap() {
            match fr.kind {
                Kind::Object => ids.extend_from_slice(&fr.object_parts().unwrap().0),
                Kind::End => break,
                _ => {}
            }
        }
        f.send(&Frame::new(Kind::Ack, 1, ids).unwrap())
            .await
            .unwrap();
    });
    let ccfg =
        transport::client_config(transport::roots(&[p.ca]).unwrap(), Some(p.client)).unwrap();
    let mut c = transport::connect(&addr, "localhost", ccfg).await.unwrap();
    for i in 0..100u8 {
        c.queue(&Frame::object(1, &[i; 32], &vec![i; 1000]).unwrap());
    }
    c.queue(&Frame::new(Kind::End, 1, vec![]).unwrap());
    c.flush().await.unwrap();
    let ack = c.recv().await.unwrap().unwrap();
    assert_eq!(ack.kind, Kind::Ack);
    assert_eq!(ack.payload.len(), 100 * 32);
    server.await.unwrap();
}

#[tokio::test]
async fn client_without_certificate_is_refused() {
    let p = pki();
    let scfg = transport::server_config(
        p.server.0,
        p.server.1,
        Some(transport::roots(std::slice::from_ref(&p.ca)).unwrap()),
    )
    .unwrap();
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        transport::accept(tcp, scfg).await.is_err()
    });
    let ccfg = transport::client_config(transport::roots(&[p.ca]).unwrap(), None).unwrap();
    // TLS 1.3 client auth failures can surface on the first read, not the handshake.
    let refused = match transport::connect(&addr, "localhost", ccfg).await {
        Err(_) => true,
        Ok(mut c) => c.recv().await.is_err(),
    };
    assert!(refused);
    assert!(server.await.unwrap());
}

/// Longer than anything here takes, also on a slow machine.
const LONG: std::time::Duration = std::time::Duration::from_secs(60);

/// A server that takes one connection, and what became of it.
async fn takes_one() -> (String, tokio::task::JoinHandle<Result<(), TransportError>>) {
    let p = pki();
    let scfg = transport::server_config(p.server.0, p.server.1, None).unwrap();
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        transport::accept(tcp, scfg).await.map(drop)
    });
    (addr, server)
}

/// T354: who is refused in the handshake hears why, though they sent more than
/// was read by then: a connection closed with something unread is reset, and
/// Windows then forgets what had arrived.
#[tokio::test]
async fn t354_who_is_refused_hears_the_last_word() {
    let (addr, server) = takes_one().await;
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(&[b'x'; 40_000]).await.unwrap();
    // Only once the connection is closed there: a reset has come by then.
    assert!(server.await.unwrap().is_err());
    let mut heard = vec![];
    c.read_to_end(&mut heard).await.expect("reset");
    assert_eq!(heard.first(), Some(&21), "no TLS alert: {heard:?}");
    // Linux tells of a reset only here, Windows instead of what was said.
    assert!(c.take_error().unwrap().is_none(), "reset");
    // Linux tells of a reset only here, Windows instead of what was said.
    assert!(c.take_error().unwrap().is_none(), "reset");
}

/// T354: and nobody keeps a place that way, by saying nothing more or by never
/// ending.
#[tokio::test]
async fn t354_who_is_refused_is_not_heard_for_ever() {
    let (addr, server) = takes_one().await;
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(&[b'x'; 100]).await.unwrap();
    let ended = tokio::time::timeout(LONG, server).await;
    assert!(ended.expect("still waits").unwrap().is_err());
    drop(c);
    let (addr, server) = takes_one().await;
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut sent = 0;
    while c.write_all(&[b'x'; 1000]).await.is_ok() {
        sent += 1000;
        // What the two systems keep under way is a few megabytes.
        assert!(sent < 100 << 20, "still reads");
    }
    assert!(server.await.unwrap().is_err());
}

#[tokio::test]
async fn server_from_another_ca_is_refused() {
    let p = pki();
    let other = pki();
    let scfg = transport::server_config(p.server.0, p.server.1, None).unwrap();
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let _ = transport::accept(tcp, scfg).await;
    });
    let ccfg = transport::client_config(transport::roots(&[other.ca]).unwrap(), None).unwrap();
    assert!(matches!(
        transport::connect(&addr, "localhost", ccfg).await,
        Err(TransportError::Io(_))
    ));
}

#[tokio::test]
async fn wrong_server_name_is_refused() {
    let p = pki();
    let scfg = transport::server_config(p.server.0, p.server.1, None).unwrap();
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let _ = transport::accept(tcp, scfg).await;
    });
    let ccfg = transport::client_config(transport::roots(&[p.ca]).unwrap(), None).unwrap();
    assert!(
        transport::connect(&addr, "evil.example", ccfg)
            .await
            .is_err()
    );
}

#[tokio::test]
#[allow(deprecated)] // ring provider: see transport::provider
async fn tls12_client_is_refused() {
    let p = pki();
    let scfg = transport::server_config(p.server.0, p.server.1, None).unwrap();
    let (l, addr) = listener().await;
    tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let _ = transport::accept(tcp, scfg).await;
    });
    let mut ccfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(transport::roots(&[p.ca]).unwrap())
    .with_no_client_auth();
    ccfg.alpn_protocols = vec![transport::ALPN.to_vec()];
    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let r = tokio_rustls::TlsConnector::from(Arc::new(ccfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(r.is_err());
}

#[tokio::test]
async fn oversized_frame_header_rejected_before_allocation() {
    let p = pki();
    let scfg = transport::server_config(p.server.0, p.server.1, None).unwrap();
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let mut f = transport::accept(tcp, scfg).await.unwrap();
        f.recv().await
    });
    let ccfg = transport::client_config(transport::roots(&[p.ca]).unwrap(), None).unwrap();
    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(ccfg)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut hdr = b"SC\x01\x03\0\0\0\x01".to_vec();
    hdr.extend_from_slice(&u32::MAX.to_be_bytes());
    tls.write_all(&hdr).await.unwrap();
    tls.flush().await.unwrap();
    let r = server.await.unwrap();
    assert!(matches!(
        r,
        Err(TransportError::Packet(PacketError::TooLarge(_)))
    ));
}

#[tokio::test]
async fn truncated_frame_is_an_error_not_a_clean_close() {
    let p = pki();
    let scfg = transport::server_config(p.server.0, p.server.1, None).unwrap();
    let (l, addr) = listener().await;
    let server = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let mut f = transport::accept(tcp, scfg).await.unwrap();
        f.recv().await
    });
    let ccfg = transport::client_config(transport::roots(&[p.ca]).unwrap(), None).unwrap();
    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(ccfg)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(b"SC\x01\x03").await.unwrap();
    tls.shutdown().await.unwrap();
    assert!(server.await.unwrap().is_err());
}
