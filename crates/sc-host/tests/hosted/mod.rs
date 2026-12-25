//! A host in this process, for tests: a certificate of its own, two people and
//! two repositories.
#![allow(dead_code)] // each test file uses a part of it

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use sc::host::{Address, Client, HostError};
use sc::transport::{self, Framed};
use sc_host::DbError;
use sc_host::accounts::{self, Permission::*, Token};
use sc_host::db::{self, Db};
use sc_host::dir::{DataDir, Use};
use sc_host::jobs::Limits;
use sc_host::server::{Server, Settings, StartError};
use sc_host::uploads;
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::oneshot;

pub const LONG: Duration = Duration::from_secs(30);

/// A port for a host that is still to start, and may stop and start again: its
/// address is in its setup and its invitations before it listens. So it can't
/// be one the system gives out (from 32768 up on Linux, 49152 on Windows and
/// macOS): the next program that asked for any port could get it. Other tests
/// see that it is taken by the UDP socket, which is held until this program
/// ends and is in no TCP server's way.
pub fn free_port() -> u16 {
    static TAKEN: Mutex<Vec<UdpSocket>> = Mutex::new(Vec::new());
    const PORTS: std::ops::Range<u16> = 20_000..30_000;
    let mut taken = TAKEN.lock().unwrap();
    let from = std::process::id() as usize * 101;
    for i in 0..PORTS.len() {
        let port = PORTS.start + ((from + i) % PORTS.len()) as u16;
        let Ok(mine) = UdpSocket::bind(("127.0.0.1", port)) else {
            continue;
        };
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            taken.push(mine);
            return port;
        }
    }
    panic!("no free port in {PORTS:?}");
}

pub type Ca = CertifiedIssuer<'static, KeyPair>;

pub fn ca() -> Ca {
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap()
}

pub fn private(p: &Path, text: &str) {
    std::fs::write(p, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// Writes a certificate for localhost and its key into `dir`.
pub fn certificate(ca: &Ca, dir: &Path) {
    certificate_for("localhost", ca, dir);
}

pub fn certificate_for(name: &str, ca: &Ca, dir: &Path) {
    let kp = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .signed_by(&kp, ca)
        .unwrap();
    private(&dir.join("key.pem"), &kp.serialize_pem());
    private(&dir.join("cert.pem"), &cert.pem());
}

pub struct Host {
    pub tmp: tempfile::TempDir,
    pub at: Address,
    pub db: Arc<Db>,
    pub log: Arc<Mutex<Vec<String>>>,
    pub stop: Option<oneshot::Sender<()>>,
    pub task: tokio::task::JoinHandle<Result<(), DbError>>,
}

pub fn data(tmp: &tempfile::TempDir) -> PathBuf {
    std::fs::canonicalize(tmp.path()).unwrap().join("data")
}

pub async fn try_start(change: impl FnOnce(&mut Settings)) -> Result<Host, StartError> {
    let tmp = tempfile::tempdir().unwrap();
    let ca = ca();
    private(&tmp.path().join("ca.pem"), &ca.as_ref().pem());
    certificate(&ca, tmp.path());
    let (dir, db) = opened(&tmp);
    db.write("people", LONG, |tx| {
        accounts::add_account(tx, "ada", None, true, 1 << 30)?;
        accounts::add_account(tx, "bob", None, false, 1 << 30)?;
        accounts::add_repository(tx, "game", 1 << 30)?;
        accounts::add_repository(tx, "hidden", 1 << 30)?;
        accounts::set_grant(tx, "ada", "game", Some(Admin))?;
        accounts::set_grant(tx, "bob", "game", Some(Read))
    })
    .unwrap();
    for id in 1..=2 {
        sc_host::places::open(&dir, id).unwrap();
    }
    serve(tmp, "localhost", (dir, db), change).await
}

type Opened = (Arc<DataDir>, Arc<Db>);

pub fn opened(tmp: &tempfile::TempDir) -> Opened {
    let dir = Arc::new(DataDir::open(&data(tmp), Use::Host).unwrap());
    let db = Arc::new(Db::open(&dir, db::Settings::default()).unwrap());
    (dir, db)
}

/// Runs a host on what is in `tmp`: its data, `ca.pem`, and a certificate for
/// `name`.
pub async fn serve(
    tmp: tempfile::TempDir,
    name: &str,
    (dir, db): Opened,
    change: impl FnOnce(&mut Settings),
) -> Result<Host, StartError> {
    let limits = Limits::default();
    let ws = uploads::workers(dir.clone(), db.clone(), limits.clone(), 2).unwrap();
    let mut set = Settings::new(tmp.path().join("cert.pem"), tmp.path().join("key.pem"));
    set.floor = 0;
    set.drain = Duration::from_secs(5);
    change(&mut set);
    let log = Arc::new(Mutex::new(Vec::new()));
    let l = log.clone();
    let say = Box::new(move |s: &str| l.lock().unwrap().push(s.to_string()));
    let s = Server::bind(
        dir,
        db.clone(),
        (ws, limits),
        "127.0.0.1:0".parse().unwrap(),
        set,
        say,
    )
    .await?;
    let at = Address {
        name: name.into(),
        port: s.address().unwrap().port(),
        ca: tmp.path().join("ca.pem"),
    };
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(s.run(async { drop(stopped.await) }));
    Ok(Host {
        tmp,
        at,
        db,
        log,
        stop: Some(stop),
        task,
    })
}

pub async fn start(change: impl FnOnce(&mut Settings)) -> Host {
    try_start(change).await.unwrap()
}

impl Host {
    pub fn token(&self, who: &'static str) -> (i64, String) {
        self.db
            .write("token", LONG, move |tx| {
                let t = Token::random()?;
                let id = accounts::make_token(tx, &t, who, "", None, &[])?;
                Ok::<_, accounts::AccountError>((id, t.reveal().to_string()))
            })
            .unwrap()
    }

    pub async fn sign_in(&self, token: &str) -> Result<Client, HostError> {
        Client::connect(&self.at, Some(token.into())).await
    }

    pub async fn stranger(&self) -> Client {
        Client::connect(&self.at, None).await.unwrap()
    }

    /// TLS done, nothing said yet.
    pub async fn raw(&self) -> Framed<tokio_rustls::client::TlsStream<TcpStream>> {
        let roots = transport::roots(&transport::load_certs(&self.at.ca).unwrap()).unwrap();
        let cfg = transport::client_config(roots, None).unwrap();
        transport::connect(&format!("127.0.0.1:{}", self.at.port), "localhost", cfg)
            .await
            .unwrap()
    }

    pub async fn end(mut self) -> (tempfile::TempDir, Vec<String>) {
        drop(self.stop.take());
        self.task.await.unwrap().unwrap();
        let log = self.log.lock().unwrap().clone();
        (self.tmp, log)
    }
}
