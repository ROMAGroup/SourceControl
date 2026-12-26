//! What the tests of language servers and of debuggers share: the stand-in
//! (`server.rs`) and a program that is spoken to in lines of JSON.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

/// The stand-in, compiled once.
pub fn stand_in() -> &'static Path {
    static MADE: OnceLock<PathBuf> = OnceLock::new();
    MADE.get_or_init(|| {
        let to = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("stand-in{}", std::env::consts::EXE_SUFFIX));
        // Tests in two programs may do this at once.
        let own = to.with_file_name(format!("stand-in-{}", std::process::id()));
        let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/stand_in/server.rs");
        let rustc = std::env::var_os("RUSTC").unwrap_or("rustc".into());
        let mut c = Command::new(rustc);
        c.args(["--edition=2024", "-o"]).arg(&own).arg(from);
        assert!(c.status().unwrap().success());
        // One that is there already may be running: it is the same.
        if std::fs::rename(&own, &to).is_err() {
            assert!(to.is_file());
        }
        to
    })
}

pub fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).replace('\r', "")
}

pub struct Serve {
    pub child: Child,
    pub to: Option<ChildStdin>,
    from: Receiver<Value>,
    pub seen: Vec<Value>,
    n: u64,
    /// How long it waits for anything.
    pub patience: Duration,
}

impl Serve {
    pub fn start(mut c: Command) -> Serve {
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, from) = channel();
        let out = BufReader::new(child.stdout.take().unwrap());
        std::thread::spawn(move || {
            for l in out.lines().map_while(Result::ok) {
                let _ = tx.send(serde_json::from_str(&l).unwrap());
            }
        });
        Serve {
            to: child.stdin.take(),
            child,
            from,
            seen: vec![],
            n: 0,
            patience: Duration::from_secs(30),
        }
    }
    /// Waits for what `is` right, from what was not looked at yet.
    pub fn wait(&mut self, is: impl Fn(&Value) -> bool) -> Value {
        let until = Instant::now() + self.patience;
        loop {
            if let Some(i) = self.seen.iter().position(&is) {
                return self.seen.remove(i);
            }
            let left = until.saturating_duration_since(Instant::now());
            match self.from.recv_timeout(left) {
                Ok(v) => self.seen.push(v),
                Err(_) => panic!("it did not come; there was {:#?}", self.seen),
            }
        }
    }
    pub fn ask(&mut self, what: &str, mut v: Value) -> Value {
        self.n += 1;
        let n = self.n;
        v["id"] = json!(n);
        v["do"] = what.into();
        writeln!(self.to.as_mut().unwrap(), "{v}").unwrap();
        self.wait(|v| v["id"] == n)
    }
}

impl Drop for Serve {
    fn drop(&mut self) {
        self.to.take();
        let _ = self.child.wait();
    }
}

/// Whether a program with this number runs.
pub fn runs(id: &str) -> bool {
    if cfg!(windows) {
        let mut c = Command::new("tasklist");
        c.args(["/FI", &format!("PID eq {id}"), "/NH"]);
        text(&c.output().unwrap().stdout).contains(id)
    } else {
        let mut c = Command::new("ps");
        let o = c.args(["-o", "stat=", "-p", id]).output().unwrap();
        let s = text(&o.stdout);
        !s.trim().is_empty() && !s.contains('Z')
    }
}

pub fn gone(id: &str) -> bool {
    let until = Instant::now() + Duration::from_secs(20);
    while runs(id) {
        if Instant::now() > until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

pub fn noted(log: &str, what: &str) -> String {
    let l = log.lines().rev().find_map(|l| l.strip_prefix(what));
    l.unwrap_or_else(|| panic!("no {what:?} in {log}"))
        .trim()
        .into()
}
