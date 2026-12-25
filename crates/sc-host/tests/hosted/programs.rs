//! `sc-host` and `sc` as programs, on a host machine and people's computers.
#![allow(dead_code)] // each test file uses a part of it

use crate::hosted::LONG;
use sc_host::accounts::AccountError;
use sc_host::db::{self, Db, Tx};
use sc_host::dir::DataDir;
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};

/// The `sc` of this source, whatever this test was started with.
pub fn sc() -> &'static Path {
    static SC: OnceLock<PathBuf> = OnceLock::new();
    SC.get_or_init(|| {
        let done = Command::new(env!("CARGO"))
            .args(["build", "-q", "-p", "sc", "--bin", "sc"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .unwrap();
        assert!(done.success());
        let here = Path::new(env!("CARGO_BIN_EXE_sc-host"));
        here.with_file_name(format!("sc{}", std::env::consts::EXE_SUFFIX))
    })
}

/// `sc queue run` as it works here: in the sandbox where there is one. Where
/// there must be (`SC_TEST_BOX=must`, in CI), a test that would go without fails.
pub fn queue_run<'a>(more: &[&'a str]) -> Vec<&'a str> {
    let why = sc::agent::no_box();
    let must = std::env::var_os("SC_TEST_BOX").is_some_and(|v| v == "must");
    assert!(why.is_none() || !must, "{why:?}");
    let mut all = vec!["queue", "run"];
    all.extend(more);
    if why.is_some() {
        all.push("--whole-computer");
    }
    all
}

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

/// A machine that is a host, and people's computers.
pub struct World {
    pub _tmp: tempfile::TempDir,
    pub root: PathBuf,
    pub port: u16,
    pub more: Vec<(&'static str, String)>,
    pub host: Option<Child>,
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

impl World {
    pub fn new() -> World {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        World {
            _tmp: tmp,
            root,
            port: free_port(),
            more: Vec::new(),
            host: None,
        }
    }

    pub fn host_command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sc-host"));
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("SC_") {
                c.env_remove(k);
            }
        }
        c.env("SC_HOST_DATA", self.root.join("data"))
            .env("SC_HOST_LISTEN", format!("127.0.0.1:{}", self.port))
            .env("SC_HOST_FREE_GB", "0")
            .envs(self.more.iter().map(|(k, v)| (k, v)));
        c
    }

    pub fn try_host(&self, args: &[&str]) -> Output {
        self.host_command().args(args).output().unwrap()
    }

    pub fn host(&self, args: &[&str]) -> String {
        let o = self.try_host(args);
        assert!(o.status.success(), "{args:?}: {}", text(&o));
        String::from_utf8(o.stdout).unwrap()
    }

    /// Starts the host and waits until it listens.
    pub fn run(&mut self) {
        let mut child = self
            .host_command()
            .arg("run")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let mut said = Vec::new();
        loop {
            let Some(Ok(l)) = lines.next() else {
                panic!("it did not start: {said:?}");
            };
            let up = l.ends_with(" ready");
            said.push(l);
            if up {
                break;
            }
        }
        std::thread::spawn(move || for _ in lines {});
        self.host = Some(child);
    }

    pub fn stop(&mut self) {
        if let Some(mut c) = self.host.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    pub fn computer(&self, name: &str) -> Computer {
        let home = self.root.join(name);
        std::fs::create_dir(&home).unwrap();
        Computer {
            home,
            person: name.split('-').next().unwrap().into(),
        }
    }

    pub fn invite(&self, who: &str) -> String {
        let v = self.host(&["--json", "invite", who]);
        let v: Value = serde_json::from_str(&v).unwrap();
        v["invite"].as_str().unwrap().into()
    }

    pub fn db<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Tx<'_>) -> Result<T, AccountError> + Send + 'static,
    ) -> T {
        let d = DataDir::for_command(&self.root.join("data")).unwrap();
        let db = Db::open(&d, db::Settings::default()).unwrap();
        let out = db.write("act", LONG, f).unwrap();
        db.close().unwrap();
        out
    }
}

pub struct Computer {
    pub home: PathBuf,
    pub person: String,
}

impl Computer {
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(sc());
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("SC_") {
                c.env_remove(k);
            }
        }
        c.current_dir(if self.home.join("game/.sc").exists() {
            self.home.join("game")
        } else {
            self.home.clone()
        })
        .env("SC_HOME", self.home.join("settings"))
        .args(["--person", &self.person])
        .args(args);
        c
    }

    /// Starts one that goes on until it is told to end. What it prints goes to
    /// `into`, beside the working copy.
    pub fn start(&self, args: &[&str], into: &str) -> Child {
        let file = std::fs::File::create(self.home.join(into)).unwrap();
        let mut c = self.command(args);
        c.stdin(Stdio::null())
            .stderr(file.try_clone().unwrap())
            .stdout(file);
        c.spawn().unwrap()
    }

    pub fn try_with(&self, env: &[(&str, &str)], stdin: &str, args: &[&str]) -> Output {
        let mut p = self
            .command(args)
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may not want any.
        let _ = p.stdin.take().unwrap().write_all(stdin.as_bytes());
        p.wait_with_output().unwrap()
    }

    pub fn attempt(&self, args: &[&str]) -> Output {
        self.try_with(&[], "", args)
    }

    pub fn sc(&self, args: &[&str]) -> String {
        let o = self.attempt(args);
        assert!(o.status.success(), "{args:?}: {}", text(&o));
        String::from_utf8(o.stdout).unwrap()
    }

    pub fn join(&self, invite: &str) -> Output {
        self.try_with(&[], &format!("{invite}\n"), &["host", "join", "-"])
    }

    pub fn joined(&self, invite: &str) {
        let o = self.join(invite);
        assert!(o.status.success(), "{}", text(&o));
    }

    pub fn known(&self) -> Value {
        let t = std::fs::read(self.home.join("settings/hosts.json")).unwrap();
        serde_json::from_slice(&t).unwrap()
    }

    pub fn devices(&self) -> Vec<Value> {
        serde_json::from_str(&self.sc(&["host", "devices", "studio", "--json"])).unwrap()
    }

    pub fn write(&self, file: &str, text: &str) {
        let at = self.home.join("game").join(file);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }

    pub fn move_away(&self, file: &str) {
        let at = self.home.join("game").join(file);
        std::fs::rename(at, self.home.join("aside")).unwrap();
    }

    pub fn has(&self, file: &str) -> bool {
        self.home.join("game").join(file).exists()
    }

    pub fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.home.join("game").join(file)).unwrap()
    }

    pub fn work(&self, file: &str) {
        let dir = self.home.join("game");
        std::fs::write(dir.join(file), format!("{file} by {}", self.person)).unwrap();
        self.sc(&["commit", "-m", file]);
        self.sc(&["push"]);
    }
}

/// A host called studio, with a repository, and ada, who may push to it.
pub fn studio() -> World {
    let mut w = World::new();
    let at = format!("127.0.0.1:{}", w.port);
    w.host(&["setup", "--name", "studio", "--at", &at]);
    w.host(&["account", "add", "ada"]);
    w.host(&["repository", "add", "game"]);
    w.host(&["grant", "ada", "game", "admin"]);
    w.run();
    w
}
