//! A program and everything it starts, ended together (T177). `sc agent
//! run` uses it for the harness: whatever way a run ends, nothing of it goes
//! on working.
//!
//! - The program leads a process group of its own (Unix), and what it starts
//!   is in that group. On Linux a process that left the group is still known
//!   by a variable in its environment.
//! - Dropping [`Running`] ends them, so an error on the way out cannot leave
//!   them behind.
//! - When `sc` itself is stopped, even by force, no code of it runs. A small
//!   second `sc` ([`Guard`]) notices, because the pipe between them closes,
//!   and ends them.
//!
//! A program that leaves the group and cleans its environment on purpose, or
//! that leaves the group on macOS, or whose parent is gone on Windows,
//! escapes this. Only a sandbox would hold it.

use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

/// Names the run in the environment of all its programs.
pub const MARK: &str = "SC_AGENT_RUN";
/// How long programs get to stop by themselves.
#[cfg(unix)]
const GRACE: Duration = Duration::from_secs(5);

/// A started program that ends, with what it started, when this is dropped.
pub struct Running {
    /// The program itself.
    pub child: Child,
    run: String,
    guard: Option<Guard>,
    ended: bool,
}

/// Makes `c` start apart from this program's own group, so Ctrl-C in a
/// terminal reaches this program only.
fn apart(c: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP
        c.creation_flags(0x200);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = c;
}

impl Running {
    /// Starts `c` as the program of `run`, watched over by `guard`.
    pub fn start(c: &mut Command, run: &str, mut guard: Option<Guard>) -> io::Result<Running> {
        apart(c);
        c.env(MARK, run);
        // On an error the guard is told so, by being dropped.
        let child = c.spawn()?;
        if let Some(g) = &mut guard {
            g.watch(child.id());
        }
        Ok(Running {
            child,
            run: run.into(),
            guard,
            ended: false,
        })
    }

    /// Ends the program and what it started: politely first.
    pub fn end(&mut self) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        let id = self.child.id();
        let child = &mut self.child;
        end_all(Some(id), &self.run, &mut || {
            let _ = child.try_wait();
        });
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(g) = &mut self.guard {
            g.ended();
        }
    }

    /// The guard, to keep it while the run's work is brought home.
    pub fn guard(&mut self) -> Option<Guard> {
        self.guard.take()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.end();
    }
}

/// A second `sc` that ends the run's programs when this one is gone without
/// having dropped this.
pub struct Guard {
    child: Child,
    to: Option<std::process::ChildStdin>,
}

impl Guard {
    /// Starts `c`, which must end up in [`stand_guard`].
    pub fn start(c: &mut Command) -> io::Result<Guard> {
        apart(c);
        let mut child = c
            // It must outlive a run this program is itself part of.
            .env_remove(MARK)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let to = child.stdin.take();
        Ok(Guard { child, to })
    }

    fn watch(&mut self, id: u32) {
        if let Some(to) = &mut self.to {
            let _ = writeln!(to, "{id}").and_then(|()| to.flush());
        }
    }

    /// The program has ended: its number may soon be another program's.
    fn ended(&mut self) {
        if let Some(to) = &mut self.to {
            let _ = to.write_all(b"ended\n").and_then(|()| to.flush());
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(mut to) = self.to.take() {
            let _ = to.write_all(b"done\n");
        }
        let _ = self.child.wait();
    }
}

/// What the second `sc` does: waits, then ends the programs of `run` if the
/// first `sc` went away without saying it was done. True when it did.
pub fn stand_guard(run: &str, mut from: impl Read) -> bool {
    let mut said = Vec::new();
    // An error reads as the end: the other side is gone either way.
    let _ = (&mut from).take(64).read_to_end(&mut said);
    let said = String::from_utf8_lossy(&said);
    if said.ends_with("done\n") {
        return false;
    }
    let id = said.lines().next().and_then(|l| l.parse::<u32>().ok());
    let id = id.filter(|_| !said.contains("ended\n"));
    end_all(id, run, &mut || {});
    true
}

/// Ends the group led by `leader` and every program marked with `run`.
/// `reap` is called while waiting, so a child of ours does not count as
/// running once it stopped.
#[cfg(unix)]
fn end_all(leader: Option<u32>, run: &str, reap: &mut dyn FnMut()) {
    use rustix::process::{Pid, Signal, kill_process, kill_process_group, test_kill_process_group};
    let group = leader
        .and_then(|l| i32::try_from(l).ok())
        .filter(|l| *l > 1)
        .and_then(Pid::from_raw);
    let each = |s: Signal| {
        if let Some(g) = group {
            let _ = kill_process_group(g, s);
        }
        for p in marked(run) {
            if let Some(p) = Pid::from_raw(p) {
                let _ = kill_process(p, s);
            }
        }
    };
    let mut left = || {
        reap();
        !marked(run).is_empty()
            || group.is_some_and(|g| {
                in_group(g.as_raw_nonzero().get())
                    .unwrap_or_else(|| test_kill_process_group(g).is_ok())
            })
    };
    each(Signal::TERM);
    let until = Instant::now() + GRACE;
    while left() {
        if Instant::now() > until {
            // Again and again: one may start another just as it is ended.
            for _ in 0..50 {
                each(Signal::KILL);
                if !left() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(windows)]
fn end_all(leader: Option<u32>, _run: &str, _reap: &mut dyn FnMut()) {
    if let Some(l) = leader {
        let _ = crate::started::program("taskkill")
            .args(["/T", "/F", "/PID", &l.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

#[cfg(not(any(unix, windows)))]
fn end_all(_leader: Option<u32>, _run: &str, _reap: &mut dyn FnMut()) {}

/// Process ids in `/proc`, where there is one.
#[cfg(unix)]
fn processes() -> Option<Vec<i32>> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let v: Vec<i32> = std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    (!v.is_empty()).then_some(v)
}

/// The state letter and the group of a process.
#[cfg(unix)]
fn stat(id: i32) -> Option<(char, i32)> {
    let s = std::fs::read_to_string(format!("/proc/{id}/stat")).ok()?;
    // The name before it may hold anything, a `)` too.
    let mut f = s[s.rfind(')')? + 1..].split_whitespace();
    let state = f.next()?.chars().next()?;
    Some((state, f.nth(1)?.parse().ok()?))
}

/// Whether a program of the group still runs; one that ended and that nobody
/// has asked after does not count. `None` where this cannot be seen.
#[cfg(unix)]
fn in_group(group: i32) -> Option<bool> {
    Some(
        processes()?
            .into_iter()
            .filter_map(stat)
            .any(|(state, g)| g == group && !matches!(state, 'Z' | 'X')),
    )
}

/// Running programs that carry the mark of `run`.
#[cfg(unix)]
fn marked(run: &str) -> Vec<i32> {
    let want = format!("{MARK}={run}");
    let me = std::process::id();
    processes()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| u32::try_from(*p) != Ok(me))
        .filter(|p| {
            let mut env = Vec::new();
            std::fs::File::open(format!("/proc/{p}/environ"))
                .and_then(|f| f.take(4 << 20).read_to_end(&mut env))
                .is_ok()
                && env.split(|b| *b == 0).any(|v| v == want.as_bytes())
        })
        .filter(|p| stat(*p).is_some_and(|(s, _)| !matches!(s, 'Z' | 'X')))
        .collect()
}
