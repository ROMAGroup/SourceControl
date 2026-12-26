//! A stand-in for the internet, for tests of commands that go outside.
//!
//! `Net` is a proxy on this computer that answers for the hosts a test
//! names, over real TLS with a throwaway certificate authority. The real
//! `sc` program is run with `HTTPS_PROXY` and `SSL_CERT_FILE` pointing at
//! it. Nothing else in the product is switched off or replaced for a test,
//! but that it does not ask this computer for the addresses of those hosts
//! (`SC_TEST_NAMES`, which a release build does not have): on some networks
//! `api.github.com` leads inside, and is refused.
#![allow(dead_code)]

pub mod hub;
pub mod robot;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

/// What a host was asked.
#[derive(Debug, Clone, Default)]
pub struct Asked {
    pub host: String,
    pub method: String,
    pub path: String,
    /// Names in lower case.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// What it answers.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Sent again and again after `body`, with this pause, without end.
    pub drip: Option<(Vec<u8>, std::time::Duration)>,
}

impl Answer {
    pub fn new(status: u16, mime: &str, body: impl Into<Vec<u8>>) -> Answer {
        Answer {
            status,
            headers: vec![("content-type".into(), mime.into())],
            body: body.into(),
            drip: None,
        }
    }
    pub fn html(body: &str) -> Answer {
        Answer::new(200, "text/html; charset=utf-8", body)
    }
    pub fn json(v: serde_json::Value) -> Answer {
        Answer::new(200, "application/json", v.to_string())
    }
    pub fn to(status: u16, location: &str) -> Answer {
        Answer::new(status, "text/plain", "moved").with("location", location)
    }
    pub fn with(mut self, k: &str, v: &str) -> Answer {
        self.headers.push((k.into(), v.into()));
        self
    }
}

type Handler = dyn Fn(&Asked) -> Answer + Send + Sync;

pub struct Net {
    pub dir: tempfile::TempDir,
    /// The authority's certificate, apart: next to a `.pem` file an agent
    /// is held to listed hosts.
    ca: tempfile::TempDir,
    pub port: u16,
    /// The hosts it answers for, for `SC_TEST_NAMES`.
    pub names: String,
    asked: Arc<Mutex<Vec<Asked>>>,
    connected: Arc<Mutex<Vec<String>>>,
    left: Arc<Mutex<usize>>,
}

fn read_head(s: &mut impl Read) -> Option<String> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).ok()? == 0 || head.len() > 1 << 20 {
            return None;
        }
        head.push(b[0]);
    }
    String::from_utf8(head).ok()
}

impl Net {
    /// Answers for `hosts`; a connection to any other name fails, as an
    /// unknown name does.
    pub fn start(
        hosts: &[&str],
        handler: impl Fn(&Asked) -> Answer + Send + Sync + 'static,
    ) -> Net {
        let dir = tempfile::tempdir().unwrap();
        let mut ca = rcgen::CertificateParams::new(vec![]).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "sc test CA");
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let ca_dir = tempfile::tempdir().unwrap();
        std::fs::write(ca_dir.path().join("ca.pem"), ca_cert.pem()).unwrap();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let names: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(names.clone())
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                der.clone_key(),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked: Arc<Mutex<Vec<Asked>>> = Arc::default();
        let connected: Arc<Mutex<Vec<String>>> = Arc::default();
        let left: Arc<Mutex<usize>> = Arc::default();
        let (a, c, l, handler) = (
            asked.clone(),
            connected.clone(),
            left.clone(),
            Arc::new(handler) as Arc<Handler>,
        );
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let (a, c, l, h, cfg, names) = (
                    a.clone(),
                    c.clone(),
                    l.clone(),
                    handler.clone(),
                    cfg.clone(),
                    names.clone(),
                );
                std::thread::spawn(move || serve(s, &names, cfg, &*h, (&a, &c, &l)));
            }
        });
        Net {
            dir,
            ca: ca_dir,
            port,
            names: hosts.join(" "),
            asked,
            connected,
            left,
        }
    }

    /// How many no longer listen to an answer without end.
    pub fn left(&self) -> usize {
        *self.left.lock().unwrap()
    }

    /// Every request so far.
    pub fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    /// Every `host:port` a program tried to connect to.
    pub fn connected(&self) -> Vec<String> {
        self.connected.lock().unwrap().clone()
    }

    /// The person's own SourceControl folder in this test.
    pub fn home(&self) -> PathBuf {
        self.dir.path().join("sc-home")
    }

    pub fn ca(&self) -> PathBuf {
        self.ca.path().join("ca.pem")
    }

    pub fn access(&self, text: &str) {
        std::fs::create_dir_all(self.home()).unwrap();
        std::fs::write(self.home().join("access"), text).unwrap();
    }

    /// The real `sc`, with this as its internet.
    pub fn sc(&self, dir: &Path) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
        clean(&mut c);
        c.current_dir(dir)
            .env("SC_HOME", self.home())
            .env("SC_PERSON", "tester")
            .env("HTTPS_PROXY", format!("http://127.0.0.1:{}", self.port))
            .env("SSL_CERT_FILE", self.ca())
            .env("SC_TEST_NAMES", &self.names);
        c
    }
}

/// Whether SourceControl's own sandbox works on this computer. Where it must
/// (`SC_TEST_BOX=must`, in CI), a test that would go without it fails.
pub fn boxed() -> bool {
    static SEEN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SEEN.get_or_init(|| {
        let works = cfg!(target_os = "linux")
            && Command::new("bwrap")
                .args(["--unshare-user", "--unshare-pid", "--unshare-net"])
                .args(["--disable-userns", "--ro-bind", "/", "/"])
                .args(["--proc", "/proc", "--dev", "/dev", "true"])
                .output()
                .is_ok_and(|o| o.status.success());
        let must = std::env::var_os("SC_TEST_BOX").is_some_and(|v| v == "must");
        assert!(works || !must, "bubblewrap does not work here");
        works
    })
}

/// What a run needs so that `sc` starts commands for it here.
pub fn commands() -> &'static [&'static str] {
    if boxed() { &[] } else { &["--whole-computer"] }
}

/// Removes what the machine running the tests may have set.
pub fn clean(c: &mut Command) {
    for (k, v) in std::env::vars_os() {
        let n = k.to_string_lossy().to_ascii_uppercase();
        if n.starts_with("SC_")
            || n.ends_with("_PROXY")
            || n.starts_with("SSL_CERT")
            || n.starts_with("GIT_")
            || n.contains("GITHUB")
            || n == "GH_TOKEN"
            || n == sc::started::STARTED_FOR
            // An agent's own session, whose texts a test would print.
            || n.starts_with("CLAUDE")
            || n.starts_with("CCR_")
            || n.starts_with("ANTHROPIC")
            || n.starts_with("AWS_")
            || n.starts_with("CLOUDSDK_")
            || (v.len() > 500 && n != "PATH")
        {
            c.env_remove(&k);
        }
    }
}

fn serve(
    mut s: TcpStream,
    names: &[String],
    cfg: Arc<rustls::ServerConfig>,
    handler: &Handler,
    (asked, connected, left): (&Mutex<Vec<Asked>>, &Mutex<Vec<String>>, &Mutex<usize>),
) {
    let Some(head) = read_head(&mut s) else {
        return;
    };
    let mut first = head.lines().next().unwrap_or("").split(' ');
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    connected.lock().unwrap().push(target.to_string());
    let host = target.rsplit_once(':').map_or(target, |(h, _)| h);
    if method != "CONNECT" || !names.iter().any(|n| n == host) {
        let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n");
        return;
    }
    if s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").is_err() {
        return;
    }
    let Ok(conn) = rustls::ServerConnection::new(cfg) else {
        return;
    };
    let mut tls = rustls::StreamOwned::new(conn, s);
    while let Some(head) = read_head(&mut tls) {
        let mut lines = head.lines();
        let mut first = lines.next().unwrap_or("").split(' ');
        let mut a = Asked {
            host: host.to_string(),
            method: first.next().unwrap_or("").into(),
            path: first.next().unwrap_or("").into(),
            headers: lines
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                .collect(),
            body: vec![],
        };
        if a.headers.get("transfer-encoding").map(String::as_str) == Some("chunked") {
            loop {
                let mut line = Vec::new();
                let mut b = [0u8; 1];
                while !line.ends_with(b"\r\n") {
                    if tls.read(&mut b).unwrap_or(0) == 0 {
                        return;
                    }
                    line.push(b[0]);
                }
                let n = String::from_utf8_lossy(&line);
                let n = usize::from_str_radix(n.trim(), 16).unwrap();
                let mut part = vec![0; n + 2];
                if tls.read_exact(&mut part).is_err() {
                    return;
                }
                if n == 0 {
                    break;
                }
                a.body.extend_from_slice(&part[..n]);
            }
        } else if let Some(n) = a.headers.get("content-length").and_then(|n| n.parse().ok()) {
            a.body = vec![0; n];
            if tls.read_exact(&mut a.body).is_err() {
                return;
            }
        }
        asked.lock().unwrap().push(a.clone());
        let r = handler(&a);
        let mut out = format!("HTTP/1.1 {} X\r\n", r.status);
        for (k, v) in &r.headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some((again, pause)) = &r.drip {
            // No length: the reply lasts as long as the connection.
            out.push_str("connection: close\r\n\r\n");
            let mut ok = tls.write_all(out.as_bytes()).is_ok() && tls.write_all(&r.body).is_ok();
            while ok {
                ok = tls.write_all(again).is_ok() && tls.flush().is_ok();
                std::thread::sleep(*pause);
            }
            *left.lock().unwrap() += 1;
            return;
        }
        out.push_str(&format!("content-length: {}\r\n\r\n", r.body.len()));
        if tls.write_all(out.as_bytes()).is_err()
            || tls.write_all(&r.body).is_err()
            || tls.flush().is_err()
        {
            return;
        }
    }
}

pub fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// Runs and expects success; returns standard output.
pub fn ok(c: &mut Command) -> String {
    let o = c.output().unwrap();
    let (out, err) = text(&o);
    assert!(o.status.success(), "{c:?}\n{out}\n{err}");
    out
}

/// Runs and expects exit code `code`; returns standard error.
pub fn fails(c: &mut Command, code: i32) -> String {
    let o = c.output().unwrap();
    let (out, err) = text(&o);
    assert_eq!(o.status.code(), Some(code), "{c:?}\n{out}\n{err}");
    err
}
