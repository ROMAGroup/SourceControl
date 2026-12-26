//! A program and everything it starts, ended together (T177). `sc agent
//! run` uses it for the harness, and every command `sc` runs (`jobs`) for
//! itself: whatever way it ends, nothing of it goes on working.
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
//! - Windows has no such groups. There the program is put in a job object,
//!   which holds all it starts from then on, also when the program itself is
//!   gone. Windows ends everything in it when the last handle to it closes,
//!   and only this `sc` has one: so also when `sc` is stopped by force.
//!
//! A program that leaves the group and cleans its environment on purpose,
//! that leaves the group on macOS, or that asks Windows to start it outside
//! the job, escapes this. Only a sandbox would hold it. So does, on Windows,
//! one that is started and left alone in the moment before its parent is in
//! the job.

use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

/// Names the run in the environment of all its programs.
pub const MARK: &str = "SC_AGENT_RUN";
/// Names one command (`jobs`) in the environment of its programs.
pub const JOB_MARK: &str = "SC_JOB";
/// How long programs get to stop by themselves.
#[cfg(unix)]
const GRACE: Duration = Duration::from_secs(5);

/// A started program that ends, with what it started, when this is dropped.
pub struct Running {
    /// The program itself.
    pub child: Child,
    /// `NAME=value` in the environment of all its programs.
    mark: String,
    guard: Option<Guard>,
    ended: bool,
    /// It leads a group of its own.
    apart: bool,
    /// Holds all of them; closing it ends them.
    #[cfg(windows)]
    job: Option<win32job::Job>,
}

/// A job object that ends what is in it when it is closed, with `child` in
/// it. `None` where Windows refuses: `taskkill` is then all there is.
#[cfg(windows)]
pub(crate) fn hold(child: &Child) -> Option<win32job::Job> {
    hold_with(child, true)
}

/// The same, which nothing in it may leave unless `leave`.
#[cfg(windows)]
pub(crate) fn hold_with(child: &Child, leave: bool) -> Option<win32job::Job> {
    use std::os::windows::io::AsRawHandle;
    let mut limits = win32job::ExtendedLimitInfo::new();
    limits.limit_kill_on_job_close();
    if leave {
        limits.limit_breakaway_ok();
    }
    let job = win32job::Job::create_with_limit_info(&limits).ok()?;
    job.assign_process(child.as_raw_handle() as isize).ok()?;
    Some(job)
}

/// What keeps a program from outliving this one on Windows, while it is there.
pub(crate) struct Held {
    #[cfg(windows)]
    _job: Option<win32job::Job>,
}

/// Starts a program that ends with this one on Windows, also when this one is
/// stopped by force. Elsewhere it notices its closed pipes, and who must wait
/// for it has a lock ([`crate::lockfile::Held::with_children`]).
pub(crate) fn start(c: &mut Command) -> io::Result<(Child, Held)> {
    let child = c.spawn()?;
    let held = Held {
        #[cfg(windows)]
        _job: hold(&child),
    };
    Ok((child, held))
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
        c.creation_flags(NEW_GROUP);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = c;
}

/// `CREATE_NEW_PROCESS_GROUP`
#[cfg(windows)]
const NEW_GROUP: u32 = 0x200;

/// Starts another `sc` that must outlive the run or the command this one may
/// be part of: it says how something ended, or puts it in order.
pub(crate) fn outliving(c: &mut Command) -> io::Result<Child> {
    apart(c);
    c.env_remove(MARK).env_remove(JOB_MARK);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_BREAKAWAY_FROM_JOB: `hold` allows it. A job that is not
        // ours may not, and refuses the whole start.
        c.creation_flags(NEW_GROUP | 0x0100_0000);
        if let Ok(c) = c.spawn() {
            return Ok(c);
        }
        c.creation_flags(NEW_GROUP);
    }
    c.spawn()
}

/// Keeps what this program starts from holding its input and output open.
/// On Windows a new program gets every handle that was handed to this one,
/// asked for or not: whoever reads this one's output to its end would wait
/// for a command in the background too. So these are changed for copies that
/// are not passed on. Call it first, before other threads.
pub fn keep_own_output() {
    #[cfg(windows)]
    {
        use filedescriptor::{FileDescriptor, StdioDescriptor as D};
        use std::os::windows::io::AsRawHandle;
        let (i, o, e) = (io::stdin(), io::stdout(), io::stderr());
        let raw = [i.as_raw_handle(), o.as_raw_handle(), e.as_raw_handle()];
        let was = [
            FileDescriptor::redirect_stdio(&i, D::Stdin),
            FileDescriptor::redirect_stdio(&o, D::Stdout),
            FileDescriptor::redirect_stdio(&e, D::Stderr),
        ];
        for (n, w) in was.into_iter().enumerate() {
            // Two of them can be one, which is closed once.
            if raw[..n].contains(&raw[n]) {
                std::mem::forget(w);
            }
        }
    }
}

impl Running {
    /// Starts `c` as the program of `run`, watched over by `guard`.
    pub fn start(c: &mut Command, run: &str, guard: Option<Guard>) -> io::Result<Running> {
        Running::marked(c, MARK, run, guard)
    }

    /// The same with a mark of another name.
    pub fn marked(
        c: &mut Command,
        name: &str,
        value: &str,
        guard: Option<Guard>,
    ) -> io::Result<Running> {
        apart(c);
        let mut r = Running::here(c, name, value, guard)?;
        r.apart = true;
        Ok(r)
    }

    /// The same in this program's own group, for one that reads what a
    /// person types: a terminal gives that to one group only. What it starts
    /// is known by its mark alone, so not on macOS.
    pub fn here(
        c: &mut Command,
        name: &str,
        value: &str,
        mut guard: Option<Guard>,
    ) -> io::Result<Running> {
        c.env(name, value);
        // On an error the guard is told so, by being dropped.
        let child = c.spawn()?;
        #[cfg(windows)]
        let job = hold(&child);
        if let Some(g) = &mut guard {
            g.watch(child.id());
        }
        Ok(Running {
            child,
            mark: format!("{name}={value}"),
            guard,
            ended: false,
            apart: false,
            #[cfg(windows)]
            job,
        })
    }

    /// Ends the program and what it started: politely first.
    pub fn end(&mut self) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        // The group of a program that leads none is not its number.
        let id = (self.apart || cfg!(windows)).then(|| self.child.id());
        let child = &mut self.child;
        end_all(id, &self.mark, &mut || {
            let _ = child.try_wait();
        });
        #[cfg(windows)]
        drop(self.job.take());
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
        c.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = outliving(c)?;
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

/// What the second `sc` does: waits, then ends the programs marked
/// `name=value` if the first `sc` went away without saying it was done. True
/// when it did.
pub fn stand_guard(name: &str, value: &str, mut from: impl Read) -> bool {
    let mut said = Vec::new();
    // An error reads as the end: the other side is gone either way.
    let _ = (&mut from).take(64).read_to_end(&mut said);
    let said = String::from_utf8_lossy(&said);
    if said.ends_with("done\n") {
        return false;
    }
    let id = said.lines().next().and_then(|l| l.parse::<u32>().ok());
    let id = id.filter(|_| !said.contains("ended\n"));
    end_all(id, &format!("{name}={value}"), &mut || {});
    true
}

/// Ends the group led by `leader` and every program with `mark`.
/// `reap` is called while waiting, so a child of ours does not count as
/// running once it stopped.
#[cfg(unix)]
fn end_all(leader: Option<u32>, mark: &str, reap: &mut dyn FnMut()) {
    use rustix::process::{Pid, Signal, kill_process, kill_process_group, test_kill_process_group};
    let group = leader
        .and_then(|l| i32::try_from(l).ok())
        .filter(|l| *l > 1)
        .and_then(Pid::from_raw);
    let each = |s: Signal| {
        if let Some(g) = group {
            let _ = kill_process_group(g, s);
        }
        for p in marked(mark) {
            if let Some(p) = Pid::from_raw(p) {
                let _ = kill_process(p, s);
            }
        }
    };
    let mut left = || {
        reap();
        !marked(mark).is_empty()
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
fn end_all(leader: Option<u32>, _mark: &str, _reap: &mut dyn FnMut()) {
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
fn end_all(_leader: Option<u32>, _mark: &str, _reap: &mut dyn FnMut()) {}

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

/// Running programs that carry `mark`.
#[cfg(unix)]
fn marked(want: &str) -> Vec<i32> {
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

#[cfg(test)]
mod tests {
    /// No git of a pull goes on after `sc` was stopped: each is started by
    /// [`super::start`], wherever git is called.
    #[test]
    fn t177_every_git_is_started_so_that_it_ends_with_sc() {
        for text in [include_str!("github/fetch.rs"), include_str!("repo/git.rs")] {
            let ours = text.split("mod tests {").next().unwrap();
            assert!(ours.contains("running::start("));
            for other in [".spawn()", ".output()"] {
                assert!(!ours.contains(other), "{other}");
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn t177_what_is_started_so_ends_when_nobody_holds_it() {
        let mut c = crate::started::program("ping");
        c.args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null());
        let (mut child, held) = super::start(&mut c).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        // As when this program is gone: its handles are closed.
        drop(held);
        let t = std::time::Instant::now();
        child.wait().unwrap();
        assert!(t.elapsed().as_secs() < 30);
    }
}
