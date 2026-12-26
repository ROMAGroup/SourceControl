//! A program that is spoken to in messages over its input and output, as
//! language servers and debug adapters are: started in the sandbox or
//! without one, marked and guarded as a command is (T448, T474), with
//! nothing that waits without a limit.

use crate::boxed::{self, Boxed, Limits};
use crate::language::wire;
use crate::running::{Guard, Running};
use crate::{jobs, started};
use serde_json::Value;
use std::ffi::OsString;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Messages that wait for a program to read them.
const UNSENT: usize = 256;

/// What to start.
pub struct How<'a> {
    /// The program and its arguments.
    pub argv: Vec<OsString>,
    /// All its variables.
    pub vars: Vec<(OsString, OsString)>,
    /// Where it starts.
    pub folder: &'a Path,
    /// The project, or an agent's copy of it.
    pub work: &'a Path,
    /// Its sandbox, if it gets one.
    pub limits: Option<&'a Limits>,
    /// For whom, and a folder of its own.
    pub whose: boxed::For<'a>,
    /// The variable that marks what it starts, and `sc`'s own command that
    /// ends all of that when `sc` was killed.
    pub mark: &'static str,
    /// See `mark`.
    pub guard: [&'static str; 2],
    /// Longest message that is taken from it.
    pub longest: usize,
}

/// One that was started.
pub struct Speaker {
    /// Messages to it.
    pub to: SyncSender<Value>,
    /// Dropped before the box: it ends the programs.
    pub running: Running,
    held: Option<Boxed>,
    stderr: Arc<Mutex<Vec<u8>>>,
}

impl Speaker {
    /// One that never says anything, and hears nothing.
    #[cfg(test)]
    pub fn silent() -> io::Result<Speaker> {
        let mut c = started::program(std::env::current_exe()?);
        c.args(["--exact", "no test has this name"])
            .stdout(Stdio::null());
        Ok(Speaker {
            to: sync_channel(1).0,
            running: Running::marked(&mut c, "SC_SILENT", "x", None)?,
            held: None,
            stderr: Arc::default(),
        })
    }

    /// Starts it. `heard` gets every message, `None` at the end; it says
    /// whether to go on. It runs in a thread of its own.
    pub fn start(
        how: How,
        mut heard: impl FnMut(io::Result<Option<Value>>) -> bool + Send + 'static,
    ) -> io::Result<Speaker> {
        let dir = how.whose.dir;
        let longest = how.longest;
        let program = how.argv[0].clone();
        let mut held = None;
        let mut c = if let Some(limits) = how.limits {
            let plain = |s: OsString| {
                s.into_string().map_err(|s| {
                    io::Error::other(format!("{s:?} is not text, so it cannot be told on"))
                })
            };
            let argv = how
                .argv
                .into_iter()
                .map(plain)
                .collect::<io::Result<Vec<_>>>()?;
            let vars = how
                .vars
                .into_iter()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect();
            let mut b = limits.program(argv, how.work, how.folder, vars, how.whose)?;
            let c = std::mem::replace(&mut b.command, started::program(""));
            held = Some(b);
            c
        } else {
            let mut c = started::program(&how.argv[0]);
            c.args(&how.argv[1..])
                .current_dir(how.folder)
                .env_clear()
                .envs(how.vars)
                .stdin(Stdio::piped());
            started::tell(&mut c, how.whose.by.agent.as_deref());
            c
        };
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut salt = [0u8; 12];
        getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
        let mark = crate::crypto::hex(&salt);
        let mut g = started::program(std::env::current_exe()?);
        g.args(how.guard).arg(&mark).current_dir(dir);
        let guard = Some(Guard::start(&mut g)?);
        let mut running = Running::marked(&mut c, how.mark, &mark, guard).map_err(|e| {
            io::Error::other(format!("{} does not start: {e}", program.to_string_lossy()))
        })?;
        drop(c);

        let (order, mut to): (Vec<u8>, Box<dyn Write + Send>) = match &mut held {
            #[cfg(unix)]
            Some(b) => b.talk()?,
            _ => (
                vec![],
                Box::new(running.child.stdin.take().expect("its input")),
            ),
        };
        let (send, from_us) = sync_channel::<Value>(UNSENT);
        std::thread::spawn(move || {
            if to.write_all(&order).is_err() {
                return;
            }
            while let Ok(m) = from_us.recv() {
                if wire::write(&mut to, &m).is_err() {
                    return;
                }
            }
        });
        let mut from = BufReader::new(running.child.stdout.take().expect("its output"));
        std::thread::spawn(move || {
            loop {
                let m = wire::read(&mut from, longest);
                let go_on = matches!(m, Ok(Some(_)));
                if !heard(m) || !go_on {
                    return;
                }
            }
        });
        let stderr = Arc::new(Mutex::new(vec![]));
        let mut err = running.child.stderr.take().expect("its errors");
        let kept = stderr.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = err.read(&mut buf) {
                let Ok(mut k) = kept.lock() else { return };
                k.extend_from_slice(&buf[..n]);
                let more = k.len().saturating_sub(4096);
                k.drain(..more);
            }
        });
        Ok(Speaker {
            to: send,
            running,
            held,
            stderr,
        })
    }

    /// How it ended, if it has or does so in a moment.
    pub fn ended(&mut self) -> Option<ExitStatus> {
        let until = Instant::now() + Duration::from_millis(500);
        loop {
            match self.running.child.try_wait() {
                Ok(None) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                s => return s.ok().flatten(),
            }
        }
    }

    /// Ends it, and gives what it printed last or why its sandbox did not
    /// start.
    pub fn last_words(&mut self) -> String {
        let well = matches!(self.running.child.try_wait(), Ok(Some(x)) if x.success());
        self.running.end();
        if let Some(w) = self.held.as_mut().and_then(|b| b.not_started(well)) {
            return w;
        }
        let all = self.stderr.lock().map(|k| k.clone()).unwrap_or_default();
        jobs::plain(&String::from_utf8_lossy(&all))
    }

    /// Gives it `last` to do and half a second for it, and ends it.
    pub fn end(mut self, last: Vec<Value>) {
        for m in last {
            let _ = self.to.try_send(m);
        }
        let until = Instant::now() + Duration::from_millis(500);
        while Instant::now() < until {
            if !matches!(self.running.child.try_wait(), Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.running.end();
    }
}
