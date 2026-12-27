//! A runner: this computer runs agents for people elsewhere, who start them
//! through a host's own sign-in (docs/runs.md, threats T460 on).
//!
//! It signs in to the host like everyone, from the inside out, so nothing
//! here listens. This program has that sign-in, and never opens anything that
//! is in a repository. Other programs do ([`Order`]), three for each run, one
//! after the other: [`copy`] fetches the branch, one opens the run as `sc agent
//! open` does, and [`bring`] takes the work to the host. They are in a control
//! group of their own ([`group`]) and in a folder of their own ([`IN`]); the
//! runner's settings are not there for them, and nothing below that folder is
//! read, written or removed by name here once one of them was there: a link in
//! it could lead to anything of the runner's. [`tidy`] does it instead. The first and the last have the run's pass,
//! which is good for that run alone; the one in the middle has nothing.
//! Commands of the agent start in the sandbox or not at all. This program
//! passes the messages on, and ends a run when its time, its room or the word
//! of the host is gone.

use crate::host::Client;
use crate::hosts::Known;
use crate::remote::{Remote, RemoteError};
use crate::repo::{By, Repo};
use crate::started;
use crate::sync::{Ask, FaultKind, RunEnd, RunNext, RunOrder, RunOrders, SAID};
use crate::text::plain;
use crate::{access, boxed};
use access::Access;
use group::Group;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

pub mod group;
mod notes;
use notes::Held;
pub use notes::Notes;

type Result<T> = std::result::Result<T, RemoteError>;

/// Without a word from the host for so long, every run ends: nobody could
/// take one back any more.
const ALONE: Duration = Duration::from_secs(120);
/// Every how many seconds the size of a run's folder is taken.
const SIZES: u64 = 15;
/// How long a run that was told to end has for it.
const ENDING: Duration = Duration::from_secs(480);

fn bad(m: impl Into<String>) -> RemoteError {
    RemoteError::Setup(m.into())
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- what its owner says ----

/// The file in `~/.sc` in which the owner of a runner sets its limits.
pub const FILE: &str = "runner";

/// What its owner gives the runs there besides. Nothing, unless they say so, and
/// nobody else has a say in it: neither the host nor whoever starts a run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Given {
    /// Language servers that they may start (T614).
    pub language: Vec<String>,
    /// They may debug programs (T615).
    pub debug: bool,
}

impl Given {
    /// The tools that a run has for that.
    fn tools(&self) -> Vec<String> {
        let all = [
            ("language", !self.language.is_empty()),
            ("debug", self.debug),
        ];
        let on = all.into_iter().filter(|(_, on)| *on);
        on.map(|(n, _)| n.to_string()).collect()
    }
}

/// What each run may take of this computer, by the word of its owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Settings {
    /// Runs at once.
    pub at_once: u32,
    /// Longest one lasts, in minutes.
    pub minutes: u32,
    /// Memory of all its programs together.
    pub memory_gb: u64,
    /// Processes and threads.
    pub processes: u64,
    /// What its folder may take on the disk.
    pub disk_gb: u64,
    /// What stays free there, whatever runs.
    pub free_gb: u64,
    /// Go on where memory and processes cannot be limited.
    pub without_limits: bool,
    /// Go on as the system's root user: in a container of its own, say.
    pub as_root: bool,
    /// Go on where the programs that handle a repository can see the runner's
    /// sign-in.
    pub sees_sign_in: bool,
    /// How many days the work of a run is kept that nobody may have any more.
    pub keep_days: u64,
    /// A host runs on this computer too, and all of its data, copies and keys
    /// are in these places: its owner says so.
    pub beside_host: Vec<PathBuf>,
    /// What its runs get besides.
    pub given: Given,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            at_once: 4,
            minutes: 240,
            memory_gb: 4,
            processes: 1000,
            disk_gb: 10,
            free_gb: 5,
            without_limits: false,
            as_root: false,
            sees_sign_in: false,
            keep_days: 7,
            beside_host: vec![],
            given: Given::default(),
        }
    }
}

impl Settings {
    /// Reads `NAME VALUE` lines; what is not named stays as it usually is.
    pub fn parse(text: &str) -> std::result::Result<Settings, String> {
        let mut s = Settings::default();
        for (i, l) in text.lines().enumerate() {
            let l = l.split('#').next().unwrap_or_default().trim();
            if l.is_empty() {
                continue;
            }
            let (name, value) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            let value = value.trim();
            let number = |most: u64| {
                let n = value.parse::<u64>().ok().filter(|n| (1..=most).contains(n));
                n.ok_or_else(|| format!("line {}: {name} takes 1 to {most}", i + 1))
            };
            let yes = || match value {
                "yes" => Ok(true),
                "no" => Ok(false),
                _ => Err(format!("line {}: {name} takes yes or no", i + 1)),
            };
            match name {
                "at-once" => s.at_once = number(32)? as u32,
                "minutes" => s.minutes = number(1440)? as u32,
                "memory-gb" => s.memory_gb = number(4096)?,
                "processes" => s.processes = number(100_000)?,
                "disk-gb" => s.disk_gb = number(100_000)?,
                "free-gb" => s.free_gb = number(100_000)?,
                "without-limits" => s.without_limits = yes()?,
                "as-root" => s.as_root = yes()?,
                "sees-sign-in" => s.sees_sign_in = yes()?,
                "keep-days" => s.keep_days = number(365)?,
                "beside-host" if value.starts_with('/') => s.beside_host.push(value.into()),
                "beside-host" => {
                    return Err(format!("line {}: {name} takes a whole path", i + 1));
                }
                "debug" => s.given.debug = yes()?,
                "language" => {
                    if value.is_empty() {
                        return Err(format!("line {}: {name} takes names", i + 1));
                    }
                    let known = crate::language::servers::known();
                    for n in value.split_whitespace() {
                        if !known.iter().any(|s| s.name == n) {
                            let all: Vec<_> = known.iter().map(|s| &s.name[..]).collect();
                            return Err(format!(
                                "line {}: {name} takes names of language servers: {}",
                                i + 1,
                                all.join(", ")
                            ));
                        }
                        s.given.language.push(n.into());
                    }
                }
                _ => return Err(format!("line {}: there is no {name:?}", i + 1)),
            }
        }
        Ok(s)
    }

    /// The owner's, from [`FILE`].
    pub fn load() -> Result<Settings> {
        let p = home()?.join(FILE);
        match fs::read_to_string(&p) {
            Ok(t) => Settings::parse(&t).map_err(|e| bad(format!("{}: {e}", p.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(bad(format!("{}: {e}", p.display()))),
        }
    }
}

fn home() -> Result<PathBuf> {
    access::home().map_err(|e| bad(e.to_string()))
}

/// Why this computer cannot be a runner as it is; empty if it can.
pub fn missing(s: &Settings) -> Vec<String> {
    let mut why = Vec::new();
    if let Some(w) = boxed::cannot() {
        why.push(format!(
            "there is no sandbox, and an agent that someone starts from elsewhere never runs without one: {w}"
        ));
    }
    why.extend(not_root(s, is_root()));
    why.extend(not_seen(s));
    if cfg!(target_os = "linux") && !crate::net::knows_own() {
        why.push("this system does not say which addresses it has (/proc/net/fib_trie), so they cannot be closed to a run".into());
    }
    why.extend(beside(s));
    if why.is_empty()
        && !s.sees_sign_in
        && let Err(e) = hidden()
    {
        why.push(format!(
            "the programs that handle a repository could see this runner's sign-in to the host: {e}. `sees-sign-in yes` in ~/.sc/{FILE} goes on with that"
        ));
    }
    if !s.without_limits
        && let Err(e) = group::ours()
    {
        why.push(format!(
            "the memory and processes of a run cannot be limited here: {e}. `without-limits yes` in ~/.sc/{FILE} goes on without; then one run can take all that this computer has"
        ));
    }
    why
}

/// Why it does not start as root, unless its owner says so.
fn not_root(s: &Settings, root: bool) -> Option<String> {
    (root && !s.as_root).then(|| format!(
        "this is the system's root user, and nothing can be hidden from that one for sure, this runner's sign-in neither: run it as a user of its own, who can read nothing else (docs/runs.md). To try it in a container that has nothing else in it, `as-root yes` in ~/.sc/{FILE} goes on with that"
    ))
}

/// Why it does not start where a run gets more, and nothing of the runner's is
/// hidden from it: a debugger is shown the folders around it.
fn not_seen(s: &Settings) -> Option<String> {
    (s.sees_sign_in && s.given.debug).then(|| format!(
        "`sees-sign-in yes` and `debug yes` in ~/.sc/{FILE} do not go together: a debugger is shown the folders around it, and this runner's sign-in could be there"
    ))
}

/// What its owner let go of in [`FILE`], as far as it is so here.
pub fn without(s: &Settings) -> Vec<String> {
    let mut v = Vec::new();
    if s.as_root && is_root() {
        v.push("it is the system's root user (`as-root yes`): a program that gets out of its sandbox could get at the sign-in to the host".into());
    }
    if s.sees_sign_in {
        v.push("the programs that handle a repository can read the sign-in to the host (`sees-sign-in yes`)".into());
    }
    if s.without_limits
        && let Err(e) = group::ours()
    {
        v.push(format!("memory and processes are not limited: {e}"));
    }
    v
}

#[cfg(unix)]
fn is_root() -> bool {
    rustix::process::getuid().is_root()
}
#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

/// Whether our settings can be hidden from the programs of a run.
fn hidden() -> std::result::Result<(), String> {
    let e = |e: String| e;
    let hide = home().map_err(|x| e(x.to_string()))?;
    let keep = hide.join("runner-runs");
    own_folder(&keep).map_err(|x| e(x.to_string()))?;
    let whole = |p: &Path| p.canonicalize().map_err(|x| x.to_string());
    boxed::not_apart(&whole(&hide)?, &whole(&keep)?).map_or(Ok(()), Err)
}

/// Where a host usually keeps what it has, by docs/host-setup.md.
const HOSTS: &[&str] = &["/var/lib/sc-host", "/etc/sc-host"];
/// Whoever may speak to one of these can do anything on this computer.
#[cfg(unix)]
const MASTERS: &[&str] = &[
    "/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/run/lxd.socket",
    "/run/incus/unix.socket",
];

/// Whether there is a host on this computer, as far as anybody can see it.
fn host_here() -> bool {
    let program = |e: &fs::DirEntry| {
        fs::read_to_string(e.path().join("comm")).is_ok_and(|c| c.trim() == "sc-host")
    };
    std::env::var_os("SC_HOST_DATA").is_some()
        || HOSTS.iter().any(|p| Path::new(p).exists())
        || fs::read_dir("/proc").is_ok_and(|d| d.flatten().any(|e| program(&e)))
}

/// Why this computer, which has a host as well, or may have, cannot be a runner.
/// Nothing is believed that can be tried.
fn beside(s: &Settings) -> Vec<String> {
    let mut why = Vec::new();
    if s.beside_host.is_empty() {
        if host_here() {
            why.push(format!(
                "a host (sc-host) is on this computer, with everybody's sign-in: a runner is best on another. If it has to be here, name each place with its data, copies of it and keys in ~/.sc/{FILE}: `beside-host /var/lib/sc-host`, a line each (docs/runs.md)"
            ));
        }
        return why;
    }
    let usual = HOSTS.iter().map(PathBuf::from).filter(|p| p.exists());
    for p in s.beside_host.iter().cloned().chain(usual) {
        if fs::read_dir(&p).is_ok() || fs::File::open(&p).is_ok() {
            why.push(format!(
                "this user can read {}, which is the host's: run it as another one",
                p.display()
            ));
        }
        if same_disk(&p) {
            why.push(format!(
                "the runs would be on the same disk as {}, and could fill it: give ~/.sc/runner-runs a disk (or a file system) of its own",
                p.display()
            ));
        }
    }
    let sudo = started::program("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if sudo.is_ok_and(|s| s.success()) {
        why.push("this user can become root without a password, and so read all that the host has: take that away".into());
    }
    #[cfg(unix)]
    for m in MASTERS {
        if std::os::unix::net::UnixStream::connect(m).is_ok() {
            why.push(format!(
                "this user may use {m}, and so read all that the host has: take that away"
            ));
        }
    }
    why
}

/// Whether the folders of runs are on one file system with `p`, or with the
/// first folder above it that can be asked. Yes, if nobody can tell.
fn same_disk(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let of = |p: &Path| {
            p.ancestors()
                .find_map(|p| fs::metadata(p).ok())
                .map(|m| m.dev())
        };
        let runs = home().ok().map(|h| h.join("runner-runs"));
        runs.and_then(|r| of(&r)) == of(p)
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        true
    }
}

/// Makes `d` and what it is in, open to nobody else.
fn own_folder(d: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(d)
}

// ---- the way to the host ----

/// A conversation with a joined host that goes on over many connections.
pub struct Line {
    name: String,
    client: Option<(Client, Instant)>,
    rt: tokio::runtime::Runtime,
}

/// A connection is replaced after so long, so that a renewed sign-in is used.
const FRESH: Duration = Duration::from_secs(3600);

impl Line {
    /// To the joined host `name`.
    pub fn to(name: &str) -> Result<Line> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| bad(e.to_string()))?;
        Ok(Line {
            name: name.into(),
            client: None,
            rt,
        })
    }

    /// Asks once. After a connection that broke, the next one is new.
    pub fn ask<T: crate::heard::Answer>(&mut self, ask: &Ask) -> Result<T> {
        let r = self.ask_unless(ask, None);
        r.unwrap_or_else(|| Err(bad("nobody waited for the answer")))
    }

    /// The same, or `None` as soon as `over` is told: then the connection goes
    /// too, since the answer could still come on it.
    fn ask_unless<T: crate::heard::Answer>(
        &mut self,
        ask: &Ask,
        over: Option<&Notify>,
    ) -> Option<Result<T>> {
        let kept = self.client.take().filter(|(_, t)| t.elapsed() < FRESH);
        let name = self.name.clone();
        let asked = async {
            let mut c = match kept {
                Some(c) => c,
                None => match crate::remote::signed_in(&name).await {
                    Ok(c) => (c, Instant::now()),
                    Err(e) => return (Err(e), None),
                },
            };
            match c.0.ask(ask).await {
                Ok(t) => (Ok(t), Some(c)),
                // It said no; the connection goes on.
                Err(e @ crate::host::HostError::Fault(_)) => {
                    let e = RemoteError::from(e);
                    let on = !matches!(&e, RemoteError::Host(crate::host::HostError::Fault(f))
                        if matches!(f.kind, FaultKind::SignIn | FaultKind::Stopping));
                    (Err(e), on.then_some(c))
                }
                Err(e) => (Err(e.into()), None),
            }
        };
        let (r, kept) = self.rt.block_on(async {
            tokio::select! {
                (r, kept) = asked => (Some(r), kept),
                () = async {
                    match over {
                        Some(o) => o.notified().await,
                        None => std::future::pending().await,
                    }
                } => (None, None),
            }
        });
        self.client = kept;
        r
    }

    /// Asks until there is an answer or `on` says that it is enough: what may
    /// be asked again, since the host does it once.
    pub fn ask_on<T: crate::heard::Answer>(
        &mut self,
        ask: &Ask,
        on: impl FnMut() -> bool,
    ) -> Result<T> {
        let r = self.ask_on_unless(ask, on, None);
        r.unwrap_or_else(|| Err(bad("nobody waited for the answer")))
    }

    /// The same, or `None` as soon as `over` is told.
    fn ask_on_unless<T: crate::heard::Answer>(
        &mut self,
        ask: &Ask,
        mut on: impl FnMut() -> bool,
        over: Option<&Notify>,
    ) -> Option<Result<T>> {
        let mut pause = Duration::from_millis(200);
        loop {
            let e = match self.ask_unless(ask, over)? {
                Ok(t) => return Some(Ok(t)),
                Err(e) => e,
            };
            let Some(least) = e.again().filter(|_| on()) else {
                return Some(Err(e));
            };
            std::thread::sleep(pause.max(least));
            pause = (pause * 2).min(Duration::from_secs(10));
        }
    }
}

/// A name for one [`Ask::RunStart`], so that it counts once however often it
/// is asked.
pub fn attempt() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| bad("the system gave no random bytes"))?;
    Ok(crate::crypto::hex(&b))
}

// ---- one run ----

/// What the `sc` of one run is told first, on its input.
#[derive(Serialize, Deserialize)]
pub struct Order {
    /// The host, as the runner calls it.
    pub host: String,
    /// The way there, with the run's pass: for those that go there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<Known>,
    /// The run's id here, and the end of its branch's name.
    pub id: String,
    /// What the host said.
    pub order: RunOrder,
    /// What the runner's owner gives it.
    #[serde(default)]
    pub given: Given,
}

/// What it is told later, a line each.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tell {
    /// A message of the harness, and its number.
    Say(u64, String),
    /// End it, and bring its work to its branch.
    End(String),
}

/// What it says itself, a line each.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Told {
    /// It is open: what the project says of itself.
    Began(String),
    /// The answer to a message.
    Answer(u64, String),
    /// From this byte on, its transcript is this.
    Noted(u64, String),
    /// It is over.
    Over(RunEnd),
}

/// What the threads of a runner share about one run.
struct Live {
    child: Mutex<Option<Child>>,
    /// `None` once nothing more is said.
    to: Mutex<Option<ChildStdin>>,
    group: Option<Group>,
    dir: PathBuf,
    /// How its programs are started.
    apart: Apart,
    until: Instant,
    /// It was told to end, then.
    ending: Mutex<Option<(Instant, String)>>,
    /// It was ended without waiting for it; nothing of it goes to the host.
    killed: Mutex<Option<Killed>>,
}

#[derive(Clone)]
struct Killed {
    why: String,
    /// What was done stays here, for the runner's owner.
    keep: bool,
}

impl Live {
    fn tell(&self, t: &Tell) -> io::Result<()> {
        let mut line = serde_json::to_vec(t).map_err(io::Error::other)?;
        line.push(b'\n');
        match locked(&self.to).as_mut() {
            Some(to) => to.write_all(&line).and_then(|()| to.flush()),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    /// Its work comes home first.
    fn end(&self, why: &str) {
        let mut e = locked(&self.ending);
        if e.is_none() {
            *e = Some((Instant::now(), why.into()));
            let _ = self.tell(&Tell::End(why.into()));
        }
    }

    /// Now, whatever it does. `keep`: what it did is for the runner's owner.
    fn kill(&self, why: &str, keep: bool) {
        let why = why.into();
        locked(&self.killed).get_or_insert(Killed { why, keep });
        self.clear();
    }

    /// Ends every program of it that is still there.
    fn clear(&self) {
        // With this it ends its commands itself; those in no group would
        // outlive it otherwise.
        drop(locked(&self.to).take());
        if let Some(g) = &self.group {
            g.kill();
        }
        let until = Instant::now() + Duration::from_secs(10);
        while self.group.is_none() && self.goes_on() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        if let Some(c) = locked(&self.child).as_mut() {
            // Only while the first program is there it is known what is below
            // it ([`into`]).
            if matches!(c.try_wait(), Ok(None)) {
                kill_below(c.id());
            }
            let _ = c.kill();
            let _ = c.wait();
        }
        // By force it ends without a word to its commands, and each of them has
        // a program of its own that looks after it.
        if self.group.is_none() {
            self.apart.tidy(&self.dir, false);
        }
    }

    fn goes_on(&self) -> bool {
        let mut c = locked(&self.child);
        c.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }

    /// Starts `sc agent runner STEP` for it, and says `first` to it. Gives what
    /// it says.
    fn start(&self, step: &str, first: &Order) -> Result<impl BufRead + use<>> {
        let io = |e: io::Error| bad(e.to_string());
        let mut c = started::program(&self.apart.me);
        // That one waits until it is in its group, and stays above the rest.
        c.args(["agent", "runner", "into", "--"]);
        c.args(self.apart.line(&self.dir, step)?);
        self.apart.set(&mut c, &self.dir);
        started::tell(&mut c, Some(&first.order.wish.agent));
        let errors = fs::File::create(self.dir.join(ERRORS)).map_err(io)?;
        c.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(errors);
        let mut line = b"+".to_vec();
        serde_json::to_writer(&mut line, first).map_err(|e| bad(e.to_string()))?;
        line.push(b'\n');

        let mut here = locked(&self.child);
        if locked(&self.killed).is_some() {
            return Err(bad("it was ended"));
        }
        let mut child = c.spawn().map_err(io)?;
        let (to, from) = (child.stdin.take(), child.stdout.take());
        let id = child.id();
        *here = Some(child);
        drop(here);
        // It does nothing before it hears what: by then it is in its group, and
        // with it all that it starts.
        if let Some(g) = &self.group {
            g.add(id).map_err(io)?;
        }
        *locked(&self.to) = to;
        match locked(&self.to).as_mut() {
            Some(to) => to.write_all(&line).and_then(|()| to.flush()).map_err(io)?,
            None => return Err(bad("it was ended")),
        }
        Ok(BufReader::new(from.ok_or_else(|| bad("it says nothing"))?))
    }

    /// Why the last one of those ended, by its own words.
    fn last_words(&self) -> RemoteError {
        // It may be as long as the disk allows.
        let end = |f: &mut fs::File| {
            let long = f.seek(io::SeekFrom::End(0))?;
            f.seek(io::SeekFrom::Start(long.saturating_sub(8 << 10)))?;
            let mut said = Vec::new();
            f.take(8 << 10).read_to_end(&mut said).map(|_| said)
        };
        let said = fs::File::open(self.dir.join(ERRORS)).and_then(|mut f| end(&mut f));
        let said = String::from_utf8_lossy(&said.unwrap_or_default()).into_owned();
        let last = said.trim().lines().last();
        bad(plain(last.unwrap_or("it ended without a word"), 400))
    }
}

/// Ends the programs that `pid` started, those that they started, and so on,
/// until there is none; for ten seconds at most.
#[cfg(target_os = "linux")]
fn kill_below(pid: u32) {
    use rustix::process::{Pid, Signal, kill_process};
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let all = below(pid);
        if all.is_empty() || Instant::now() > until {
            return;
        }
        for id in all {
            let _ = Pid::from_raw(id).map(|id| kill_process(id, Signal::KILL));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The programs below `pid` that did not end yet.
#[cfg(target_os = "linux")]
fn below(pid: u32) -> Vec<i32> {
    let mut by_parent: HashMap<i32, Vec<(i32, bool)>> = HashMap::new();
    for p in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(id) = p.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        let stat = fs::read_to_string(p.path().join("stat")).unwrap_or_default();
        if let Some((up, over)) = parent_of(&stat) {
            by_parent.entry(up).or_default().push((id, over));
        }
    }
    let (mut all, mut todo) = (vec![], vec![pid as i32]);
    while let Some(up) = todo.pop() {
        for (id, over) in by_parent.remove(&up).unwrap_or_default() {
            todo.push(id);
            all.extend((!over).then_some(id));
        }
    }
    all
}
#[cfg(not(target_os = "linux"))]
fn kill_below(_pid: u32) {}

/// Who started a program, and whether it is over, by its `/proc/ID/stat`:
/// `ID (NAME) STATE PARENT ...`, and a name may have anything in it.
#[cfg(target_os = "linux")]
fn parent_of(stat: &str) -> Option<(i32, bool)> {
    let words: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    // One whose first thread has ended says `Z` as well, while others go on.
    let threads = words.get(17).and_then(|n| n.parse().ok()).unwrap_or(0);
    let over = matches!(words.first(), Some(&("Z" | "X"))) && threads < 2;
    Some((words.get(1)?.parse().ok()?, over))
}

/// How this program starts another one for a run.
#[derive(Clone)]
struct Apart {
    /// This program.
    me: PathBuf,
    /// The runner's settings, which that one is not to see.
    hide: Option<PathBuf>,
}

impl Apart {
    fn new(s: &Settings) -> Result<Apart> {
        let io = |e: io::Error| bad(e.to_string());
        let hide = match s.sees_sign_in {
            true => None,
            false => Some(home()?.canonicalize().map_err(io)?),
        };
        let me = std::env::current_exe().map_err(io)?;
        Ok(Apart { me, hide })
    }

    /// The command line of `sc agent runner STEP` for the run in `dir`.
    fn line(&self, dir: &Path, step: &str) -> Result<Vec<OsString>> {
        let mut v = match &self.hide {
            Some(hide) => boxed::apart(hide, &dir.join(IN)).map_err(bad)?,
            None => vec![],
        };
        v.push(self.me.clone().into());
        v.extend(["agent", "runner", step].map(Into::into));
        Ok(v)
    }

    /// Where it is, and with what: what programs need to start, and nothing
    /// that belongs to the runner.
    fn set(&self, c: &mut Command, dir: &Path) {
        let inside = dir.join(IN);
        let (give, _) = crate::env::inherited("basic", std::env::vars_os());
        c.current_dir(&inside).env_clear().envs(give);
        c.env(access::HOME, inside.join(OWN));
        // It has a `/tmp`, and can write nowhere else (`boxed::apart`).
        if self.hide.is_some() {
            for k in ["TMPDIR", "TMP", "TEMP"] {
                c.env_remove(k);
            }
        }
    }

    /// Ends the commands that a run in `dir` left; with `clear` also takes away
    /// what nobody wants of it ([`tidy`]). A minute at most.
    fn tidy(&self, dir: &Path, clear: bool) {
        self.tidy_in(Duration::from_secs(60), dir, clear);
    }

    fn tidy_in(&self, most: Duration, dir: &Path, clear: bool) {
        let step = if clear { "clear" } else { "end" };
        let Ok(line) = self.line(dir, step) else {
            return;
        };
        let mut c = started::program(&line[0]);
        c.args(&line[1..]);
        self.set(&mut c, dir);
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let Ok(mut c) = c.spawn() else { return };
        let until = Instant::now() + most;
        while matches!(c.try_wait(), Ok(None)) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        if matches!(c.try_wait(), Ok(None)) {
            kill_below(c.id());
        }
        let _ = c.kill();
        let _ = c.wait();
    }
}

/// `sc agent runner end` and `clear`, in a run's folder: ends its commands, and
/// with `clear` removes what each run has anew, and what its commands kept for
/// themselves.
pub fn tidy(clear: bool) -> Result<()> {
    let ended = crate::jobs::stop_all().map_err(|e| bad(e.to_string()));
    if clear {
        clear_in(Path::new("."));
    }
    ended
}

fn clear_in(inside: &Path) {
    remove(&inside.join(COPY));
    let agents = fs::read_dir(inside.join(OWN).join("agents"));
    for its in agents.into_iter().flatten().flatten() {
        for d in ["repo", "cache", "tmp"] {
            remove(&its.path().join(d));
        }
    }
}

/// The first thing that is started for a step of a run: hears that it is in
/// its group, then starts `command` and ends as that does. Whatever is left of
/// it then ends too: Linux puts each program whose own starter is gone below
/// this one, whatever it did to get away. That needs no control group, and no
/// list that the run could have changed.
#[cfg(target_os = "linux")]
pub fn into(command: &[OsString]) -> io::Result<u8> {
    use rustix::process::{Pid, WaitOptions, getpid, set_child_subreaper, wait};
    use std::os::fd::AsFd;
    let Some((program, args)) = command.split_first() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    // One letter and no more: the rest is for what comes after.
    let mut b = [0u8];
    let input = std::io::stdin().as_fd().try_clone_to_owned()?;
    fs::File::from(input).read_exact(&mut b)?;
    // (Any of its own would do; the number itself is not looked at.)
    set_child_subreaper(Some(getpid()))?;
    let its = started::program(program).args(args).spawn()?;
    let first = Pid::from_child(&its);
    let code = loop {
        // Those that came here from below are waited for as well, or they
        // would stay as numbers until the end.
        match wait(WaitOptions::empty()) {
            Ok(Some((p, s))) if p == first => {
                let signal = s.terminating_signal().map(|n| 128 + n);
                break s.exit_status().or(signal).unwrap_or(1);
            }
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    };
    kill_below(std::process::id());
    Ok(u8::try_from(code).unwrap_or(1))
}

/// In a run's folder: all that its programs see of it. What is beside it is
/// the runner's.
const IN: &str = "in";
/// In that one: its own settings.
const OWN: &str = "home";
/// In a run's folder: what its programs write as errors.
const ERRORS: &str = "errors.log";

/// Everything a runner has under way.
#[derive(Default)]
struct All {
    runs: Mutex<HashMap<i64, Option<Arc<Live>>>>,
    stopping: AtomicBool,
}

impl All {
    fn each(&self, mut f: impl FnMut(i64, &Live)) {
        let all: Vec<_> = locked(&self.runs)
            .iter()
            .filter_map(|(id, l)| Some((*id, l.clone()?)))
            .collect();
        all.iter().for_each(|(id, l)| f(*id, l));
    }

    /// Does `f` with the run `id`, if it is there. Nobody else waits for that:
    /// to end one can take a while, and the others have limits too.
    fn with(&self, id: i64, f: impl FnOnce(&Live)) {
        let run = locked(&self.runs).get(&id).cloned().flatten();
        if let Some(l) = run {
            f(&l);
        }
    }

    /// Ends those that the host says are to end.
    fn told(&self, o: &RunOrders) {
        for gone in &o.over {
            self.with(gone.run, |l| l.kill("the host ended it", !gone.discard));
        }
        for (id, why) in &o.end {
            self.with(*id, |l| l.end(why));
        }
    }

    /// Takes no more, and ends those there are.
    fn stop(&self) {
        self.stopping.store(true, SeqCst);
        self.each(|_, l| l.end("the runner is being stopped"));
    }
}

/// The folder in which this computer keeps what its runs need.
fn place(host: &str) -> Result<PathBuf> {
    Ok(home()?.join("runner-runs").join(host))
}

/// Takes runs from the joined host `name` until it is asked to stop. `tell`
/// hears what its owner may want to know.
pub fn work(name: &str, s: &Settings, tell: &(dyn Fn(&str) + Sync)) -> Result<()> {
    let why = missing(s);
    if !why.is_empty() {
        return Err(bad(why.join("\n")));
    }
    without(s).iter().for_each(|w| tell(w));
    let base = place(name)?;
    own_folder(&base).map_err(|e| bad(format!("{}: {e}", base.display())))?;
    let lock = fs::File::create(base.join("lock")).map_err(|e| bad(e.to_string()))?;
    if lock.try_lock().is_err() {
        return Err(bad(format!("a runner for {name} is at work here already")));
    }
    let apart = Apart::new(s)?;
    // Of one that was stopped by force: the host gave those up.
    let (runs, kept) = (base.join("runs"), base.join(KEPT));
    group::clear(name);
    own_folder(&runs).map_err(|e| bad(e.to_string()))?;
    for old in fs::read_dir(&runs).into_iter().flatten().flatten() {
        keep(
            &old.path(),
            &kept,
            "the runner was stopped by force",
            &apart,
        );
    }
    clear_kept(&kept, s);

    let all = Arc::new(All::default());
    let heard = Mutex::new(Instant::now());
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let watch = scope.spawn(|| {
            for n in 1u64.. {
                if done.load(SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
                let quiet = locked(&heard).elapsed();
                look_after(&all, s, &runs, quiet, n.is_multiple_of(SIZES));
                if n.is_multiple_of(3600) {
                    clear_kept(&kept, s);
                }
            }
        });
        let r = take(name, s, tell, &all, &heard, &runs, scope);
        // Whatever stopped it: no run outlives this.
        all.stopping.store(true, SeqCst);
        if r.is_err() {
            all.each(|_, l| l.kill("the runner stopped", true));
        }
        while !locked(&all.runs).is_empty() {
            std::thread::sleep(Duration::from_millis(100));
        }
        done.store(true, SeqCst);
        let _ = watch.join();
        r
    })
}

/// Ends what took too much, or too long, or what nobody can take back.
fn look_after(all: &All, s: &Settings, runs: &Path, quiet: Duration, sizes: bool) {
    let mut low = !enough(runs, s.free_gb << 30);
    if low && let Some(kept) = runs.parent().map(|b| b.join(KEPT)) {
        // Before one that works.
        while low && let Some(d) = oldest(&kept) {
            remove(&d);
            low = !enough(runs, s.free_gb << 30);
            if d.exists() {
                break;
            }
        }
    }
    all.each(|_, l| {
        let ending = locked(&l.ending).as_ref().map(|e| e.0);
        if quiet > ALONE {
            l.kill("the host cannot be reached", true);
        } else if ending.is_some_and(|t| t.elapsed() > ENDING) {
            l.kill("it did not end in time", true);
        } else if low {
            l.kill("the disk of the runner is nearly full", false);
        } else if ending.is_none() {
            if Instant::now() > l.until {
                l.end("its time was up");
            } else if sizes && size(&l.dir, s.disk_gb << 30) > s.disk_gb << 30 {
                l.kill(
                    &format!("it took more than {} GB of disk", s.disk_gb),
                    false,
                );
            }
        }
    });
}

/// Whether `least` bytes are free there, and room for more files.
#[cfg(unix)]
fn enough(at: &Path, least: u64) -> bool {
    let Ok(v) = rustix::fs::statvfs(at) else {
        return true;
    };
    // Some file systems have no such count.
    v.f_bavail * v.f_frsize >= least && (v.f_files == 0 || v.f_favail >= v.f_files / 50)
}
#[cfg(not(unix))]
fn enough(_at: &Path, _least: u64) -> bool {
    true
}

/// What is in `dir`, in bytes on the disk; stops counting past `most`.
fn size(dir: &Path, most: u64) -> u64 {
    let (mut sum, mut todo) = (0u64, vec![dir.to_path_buf()]);
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(d).into_iter().flatten().flatten() {
            // An empty file takes room as well, and there is no end of them.
            sum += 4 << 10;
            let Ok(m) = e.metadata() else { continue };
            // Not through a link: `metadata` of an entry is of the link.
            if m.is_dir() {
                todo.push(e.path());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                sum += m.blocks() * 512;
            }
            #[cfg(not(unix))]
            {
                sum += m.len();
            }
        }
        if sum > most {
            break;
        }
    }
    sum
}

/// Beside the folders of runs: work that nobody else may have any more, since
/// the right to it was taken away, or that could not be brought home.
const KEPT: &str = "kept";
/// In one of those: whose it was.
const ABOUT: &str = "about.txt";
/// Most of them.
const MOST_KEPT: usize = 50;

/// Moves the folder of a run there.
fn keep(dir: &Path, kept: &Path, why: &str, apart: &Apart) {
    apart.tidy(dir, true);
    let when = crate::repo::utc_time(crate::repo::now());
    let about = dir.join(ABOUT);
    let what = fs::read_to_string(&about).unwrap_or_default();
    let _ = fs::write(&about, format!("{what}ended {when}: {why}\n"));
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    let to = kept.join(format!("{}-{name}", crate::repo::now()));
    let moved = own_folder(kept).and_then(|()| fs::rename(dir, &to));
    if moved.is_err() {
        remove(dir);
    }
}

/// Those there are, the oldest first.
fn all_kept(kept: &Path) -> Vec<(u64, PathBuf)> {
    let mut all: Vec<_> = fs::read_dir(kept)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let when = e.file_name().to_str()?.split_once('-')?.0.parse().ok()?;
            Some((when, e.path()))
        })
        .collect();
    all.sort();
    all
}

fn oldest(kept: &Path) -> Option<PathBuf> {
    all_kept(kept).into_iter().next().map(|(_, p)| p)
}

fn clear_kept(kept: &Path, s: &Settings) {
    let all = all_kept(kept);
    let since = crate::repo::now().saturating_sub(s.keep_days * 24 * 3600);
    let many = all.len().saturating_sub(MOST_KEPT);
    for (i, (when, p)) in all.iter().enumerate() {
        if *when < since || i < many {
            remove(p);
        }
    }
}

/// The work that is kept here of runs for every host, for the runner's owner:
/// each folder, and whose it was.
pub fn kept() -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    for h in fs::read_dir(home()?.join("runner-runs"))
        .into_iter()
        .flatten()
        .flatten()
    {
        for (_, p) in all_kept(&h.path().join(KEPT)) {
            let about = fs::read_to_string(p.join(ABOUT)).unwrap_or_default();
            out.push((p, about));
        }
    }
    Ok(out)
}

/// Removes a run's folder, whatever an agent closed in it.
fn remove(dir: &Path) {
    if fs::remove_dir_all(dir).is_err() && dir.exists() {
        crate::agent::open_up(dir);
        // Folders in folders without end are more than the standard library
        // takes, and an agent can make them.
        if fs::remove_dir_all(dir).is_err() && cfg!(unix) {
            let mut c = started::program("rm");
            let _ = c
                .args(["-rf", "--"])
                .arg(dir)
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn take<'s, 'e: 's>(
    name: &'e str,
    s: &'e Settings,
    tell: &'e (dyn Fn(&str) + Sync),
    all: &'e Arc<All>,
    heard: &'e Mutex<Instant>,
    runs: &'e Path,
    scope: &'s std::thread::Scope<'s, 'e>,
) -> Result<()> {
    let stop = stop_asked(all.clone());
    let mut line = Line::to(name)?;
    let mut said_away = false;
    // For the host: the lock says that the one before this is over.
    let (here, at) = (attempt()?, place(name)?.join("here"));
    let mut after = fs::read_to_string(&at).ok();
    fs::write(&at, &here).map_err(|e| bad(e.to_string()))?;
    loop {
        if stop.try_recv().is_ok() {
            tell("asked to stop: the runs here end, and their work goes to their branches");
        }
        let stopping = all.stopping.load(SeqCst);
        if stopping {
            // One that began since, too.
            all.stop();
        }
        let have: Vec<i64> = locked(&all.runs).keys().copied().collect();
        if stopping && have.is_empty() {
            return Ok(());
        }
        let room = match stopping {
            true => 0,
            false => s.at_once.saturating_sub(have.len() as u32),
        };
        let ask = Ask::RunTake {
            here: here.clone(),
            after: after.clone(),
            room,
            minutes: s.minutes,
            have,
        };
        let o: RunOrders = match line.ask(&ask) {
            Ok(o) => o,
            Err(e) => {
                let Some(least) = e.again() else {
                    return Err(e);
                };
                if !said_away {
                    tell(&format!("the host cannot be reached: {e}; trying again"));
                    said_away = true;
                }
                std::thread::sleep(least.max(Duration::from_secs(2)));
                continue;
            }
        };
        if std::mem::take(&mut said_away) {
            tell("the host is there again");
        }
        *locked(heard) = Instant::now();
        after = None;
        all.told(&o);
        // The same until it is done; without this it would ask without a pause.
        if o.take.is_none() && !(o.end.is_empty() && o.over.is_empty()) {
            std::thread::sleep(Duration::from_secs(1));
        }
        if let Some(o) = o.take {
            let id = o.run;
            locked(&all.runs).insert(id, None);
            tell(&format!(
                "run {id}: for {} in {}",
                plain(&o.person, 64),
                plain(&o.repository, 64)
            ));
            let its = here.clone();
            scope.spawn(move || {
                let dir = runs.join(id.to_string());
                let (end, stays) = one((name, &its), s, all, &o, &dir);
                tell(&format!(
                    "run {id}: {}, {}",
                    end.outcome,
                    plain(&end.words, 200)
                ));
                match (stays, runs.parent()) {
                    (Some(why), Some(base)) => match Apart::new(s) {
                        Ok(a) => keep(&dir, &base.join(KEPT), &why, &a),
                        Err(_) => remove(&dir),
                    },
                    _ => remove(&dir),
                }
                let over = Ask::RunOver {
                    here: its,
                    run: id,
                    end,
                };
                let until = Instant::now() + ALONE;
                let _ = Line::to(name).and_then(|mut l| {
                    l.ask_on::<serde_json::Value>(&over, || Instant::now() < until)
                });
                locked(&all.runs).remove(&id);
            });
        }
    }
}

/// Hears when the system asks this program to stop. The runs under way end at
/// once then: [`take`] may be waiting for the host.
fn stop_asked(all: Arc<All>) -> mpsc::Receiver<()> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let Ok(rt) = rt else { return };
        rt.block_on(async {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let term = signal(SignalKind::terminate());
                let Ok(mut term) = term else { return };
                tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
            }
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
        });
        all.stop();
        let _ = tx.send(());
    });
    rx
}

fn end(outcome: &str, words: impl Into<String>) -> RunEnd {
    RunEnd {
        outcome: outcome.into(),
        words: words.into(),
        commit: None,
    }
}

/// One run from its order to its end, by the runner `here` of the host `name`;
/// and why what it did stays here, if it does.
fn one(
    (name, here): (&str, &str),
    s: &Settings,
    all: &All,
    o: &RunOrder,
    dir: &Path,
) -> (RunEnd, Option<String>) {
    let live = match room(name, s, o, dir) {
        Ok(l) => Arc::new(l),
        Err(e) => return (end("failed", format!("it could not begin: {e}")), None),
    };
    locked(&all.runs).insert(o.run, Some(live.clone()));
    let (mut opened, gone) = (false, Cell::new(false));
    let r = begin(name, s, o, &live).and_then(|(from, more)| {
        opened = true;
        speak((name, here), o, &live, &from, more, &gone)
    });
    // Nothing of it goes on, however this ended.
    live.clear();
    // A host that ended it refuses what the run asks, and says on the other
    // line why, and whether its work is to go: which of them is first is luck.
    // (Whoever ended its program has said so there before.)
    let until = Instant::now() + Duration::from_secs(5);
    while r.is_err()
        && opened
        && !gone.get()
        && locked(&live.killed).is_none()
        && Instant::now() < until
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    let killed = locked(&live.killed).clone();
    if let Some(g) = &live.group {
        g.remove();
    }
    match (killed, r) {
        (Some(k), _) => {
            let where_ = match k.keep && opened {
                true => "its work is on no branch; the runner's owner has it for a while",
                false => "its work was not kept",
            };
            let stays = (k.keep && opened).then(|| k.why.clone());
            (end("stopped", format!("{}; {where_}", k.why)), stays)
        }
        (None, Ok(e)) => (e, None),
        (None, Err(e)) => (end("failed", e.to_string()), opened.then(|| e.to_string())),
    }
}

/// What the agents of this run may reach: what the runner's owner says for this
/// repository, or else for all, and never the host or this computer, whatever
/// they are called.
fn limits_of(name: &str, o: &RunOrder, host: &Known) -> Result<String> {
    let its = home()?.join("runner-access").join(name).join(&o.repository);
    let mut text = String::new();
    for f in [its, home()?.join(access::ACCESS_FILE)] {
        match fs::read_to_string(&f) {
            Ok(t) => {
                Access::parse(&t).map_err(|e| bad(format!("{}: {e}", f.display())))?;
                text = t;
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(bad(format!("{}: {e}", f.display()))),
        }
    }
    text.push('\n');
    text.push_str("deny-ip own\n");
    let mut ips = Vec::new();
    for (h, port) in host.way()?.at {
        ips.extend(
            (h.as_str(), port)
                .to_socket_addrs()
                .into_iter()
                .flatten()
                .map(|a| a.ip()),
        );
        // An address is no name of a host, and is in the list above.
        let l = format!("deny-host {h}\n");
        if h.parse::<IpAddr>().is_err() && Access::parse(&l).is_ok() {
            text.push_str(&l);
        }
    }
    ips.sort();
    ips.dedup();
    for ip in ips {
        text.push_str(&format!("deny-ip {ip}\n"));
    }
    Access::parse(&text).map_err(bad)?;
    Ok(text)
}

/// A folder and a group of its own for a run.
fn room(name: &str, s: &Settings, o: &RunOrder, dir: &Path) -> Result<Live> {
    let io = |e: io::Error| bad(e.to_string());
    let own = dir.join(IN).join(OWN);
    own_folder(&own).map_err(io)?;
    let host = crate::hosts::find(name)?
        .ok_or_else(|| bad(format!("the host {name} is not joined here any more")))?;
    fs::write(own.join(access::ACCESS_FILE), limits_of(name, o, &host)?).map_err(io)?;
    let mut closed = match fs::read_to_string(home()?.join("closed")) {
        Ok(t) => t + "\n",
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(io(e)),
    };
    for p in &s.beside_host {
        closed.push_str(&format!("{}\n", p.display()));
    }
    fs::write(own.join("closed"), closed).map_err(io)?;
    let about = format!(
        "run {} for {} in {}\nbranch {}, as {}\n",
        o.run, o.person, o.repository, o.branch, o.wish.agent
    );
    fs::write(dir.join(ABOUT), about).map_err(io)?;
    let group = match group::ours() {
        Ok(()) => Some(Group::new(&format!("{name}-{}", o.run), s).map_err(io)?),
        Err(_) if s.without_limits => None,
        Err(e) => return Err(bad(e)),
    };
    let left = Duration::from_millis(u64::try_from(o.left).unwrap_or(0));
    Ok(Live {
        child: Mutex::default(),
        to: Mutex::default(),
        group,
        dir: dir.canonicalize().map_err(io)?,
        apart: Apart::new(s)?,
        until: Instant::now() + left,
        ending: Mutex::default(),
        killed: Mutex::default(),
    })
}

/// What a program of the run is told first; with `pass`, also the way to the
/// host and the run's own sign-in there.
fn told_first(name: &str, o: &RunOrder, pass: bool) -> Result<Order> {
    let at = match pass {
        false => None,
        true => {
            let k = crate::hosts::find(name)?
                .ok_or_else(|| bad(format!("the host {name} is not joined here any more")))?;
            // For a host that asks for a certificate of the client as well.
            let read =
                |f: &Path| fs::read_to_string(f).map_err(|e| bad(format!("{}: {e}", f.display())));
            let certificate = match &k.client {
                None => None,
                Some((cert, key)) => Some((read(cert)?, read(key)?)),
            };
            Some(Known {
                token: o.pass.clone(),
                next: None,
                client: None,
                certificate,
                ..k
            })
        }
    };
    Ok(Order {
        host: name.into(),
        at,
        id: branch_id(&o.branch)?,
        order: RunOrder {
            pass: String::new(),
            ..o.clone()
        },
        given: Given::default(),
    })
}

/// Does one step of a run that goes to the host with its pass.
fn step(what: &str, name: &str, o: &RunOrder, live: &Live) -> Result<()> {
    let first = told_first(name, o, true)?;
    let mut said = live.start(what, &first)?;
    let _ = io::copy(&mut said, &mut io::sink());
    let done = locked(&live.child).as_mut().map(Child::wait);
    match done.is_some_and(|d| d.is_ok_and(|d| d.success())) {
        true => Ok(()),
        false => Err(live.last_words()),
    }
}

/// What a run gets, as it is written `now`: what its owner takes back is gone
/// from the next run on. The rest goes on as when this runner began, so neither
/// may see the sign-in where a run debugs.
fn given_now(began: &Settings, now: Settings) -> Result<Given> {
    let as_it_is = Settings {
        given: now.given.clone(),
        ..began.clone()
    };
    match not_seen(&now).or_else(|| not_seen(&as_it_is)) {
        Some(why) => Err(bad(format!(
            "{why}. Start this runner again after a change"
        ))),
        None => Ok(now.given),
    }
}

/// What the program that has a run's tools says.
struct Heard {
    from: mpsc::Receiver<Told>,
    /// It said its last word, or is gone.
    over: Arc<Notify>,
}

/// Brings the repository, and starts the program that has the run's tools.
/// Both in its group: what is in a repository is somebody else's as well.
fn begin(name: &str, s: &Settings, o: &RunOrder, live: &Live) -> Result<(Heard, Vec<String>)> {
    let mut first = told_first(name, o, false)?;
    first.given = given_now(s, Settings::load()?)?;
    step("copy", name, o, live)?;
    let more = first.given.tools();
    let mut from = live.start("one", &first)?;
    // Told before it was there.
    if let Some((_, why)) = locked(&live.ending).clone() {
        let _ = live.tell(&Tell::End(why));
    }
    let (tx, rx) = mpsc::channel();
    let over = Arc::new(Notify::new());
    let tell = over.clone();
    std::thread::spawn(move || {
        loop {
            let mut l = Vec::new();
            // Our own program writes this, so a line is as long as it is.
            match from.read_until(b'\n', &mut l) {
                Ok(1..) => {}
                _ => break,
            }
            let Ok(t) = serde_json::from_slice(&l) else {
                break;
            };
            let last = matches!(t, Told::Over(_));
            if tx.send(t).is_err() || last {
                break;
            }
        }
        drop(tx);
        tell.notify_one();
    });
    Ok((Heard { from: rx, over }, more))
}

/// In [`IN`]: the repository as the run got it. Its agent works in another copy.
pub const COPY: &str = "copy";

/// The first step of a run, in its folder: the branch it starts from.
pub fn copy(first: &Order) -> Result<()> {
    let o = &first.order;
    let by = By {
        person: Some(o.person.clone()),
        ..By::default()
    };
    let to = std::env::current_dir().map_err(|e| bad(e.to_string()))?;
    let url = url(&first.host, o);
    remote(first)?.clone_branch(&url, &to.join(COPY), &o.from, &by)?;
    Ok(())
}

/// The last step, in its folder, when nothing else of the run is there any
/// more: its branch goes to the host.
pub fn bring(first: &Order) -> Result<()> {
    let here = std::env::current_dir().map_err(|e| bad(e.to_string()))?;
    let repo = Repo::open(&here.join(COPY))?;
    remote(first)?.push(&repo, &first.order.branch)?;
    Ok(())
}

fn remote(first: &Order) -> Result<Remote> {
    let k = first
        .at
        .clone()
        .ok_or_else(|| bad("it was not told the way to the host"))?;
    Remote::known(&url(&first.host, &first.order), &first.host, k)
}

fn url(host: &str, o: &RunOrder) -> String {
    format!("{}{host}/{}", crate::remote::SCHEME, o.repository)
}

/// `claude-r7` of `agent/claude-r7`, which is what a run's branch looks like
/// here: any other would be one of the project's.
fn branch_id(branch: &str) -> Result<String> {
    let id = branch
        .strip_prefix("agent/")
        .filter(|id| crate::ring::is_name(id));
    id.map(Into::into)
        .ok_or_else(|| bad("the host names a branch that is none of an agent's"))
}

/// Passes messages on until the run is over, then brings its work to the host.
fn speak(
    (name, here): (&str, &str),
    o: &RunOrder,
    live: &Live,
    Heard { from, over }: &Heard,
    more: Vec<String>,
    is_gone: &Cell<bool>,
) -> Result<RunEnd> {
    // Its program is.
    let gone = || {
        is_gone.set(true);
        live.last_words()
    };
    let facts = match from.recv().map_err(|_| gone())? {
        Told::Began(b) => b,
        Told::Over(e) => return Ok(e),
        Told::Answer(..) | Told::Noted(..) => return Err(gone()),
    };
    let mut line = Line::to(name)?;
    let on = || locked(&live.killed).is_none();
    let run = o.run;
    let _: serde_json::Value = line.ask_on(
        &Ask::RunBegan {
            here: here.into(),
            run,
            facts,
            more,
        },
        on,
    )?;
    // The run goes on also where the host keeps none.
    let note = |line: &mut Line, at, text| {
        let here = here.into();
        let ask = Ask::RunNoted {
            here,
            run,
            at,
            text,
        };
        line.ask_on::<serde_json::Value>(&ask, on).is_ok()
    };
    let mut held = Held::default();
    let (mut done, mut text) = (0, String::new());
    loop {
        // Told to end, it says so by itself.
        loop {
            match from.try_recv() {
                Ok(Told::Noted(at, t)) => held.put(at, &t, |at, t| note(&mut line, at, t)),
                Ok(Told::Over(e)) => {
                    held.end(|at, t| note(&mut line, at, t));
                    return home_with(name, o, live, e);
                }
                Err(mpsc::TryRecvError::Disconnected) => return Err(gone()),
                _ => break,
            }
        }
        let ask = Ask::RunWork {
            here: here.into(),
            run,
            done,
            text: text.clone(),
        };
        let asked = Instant::now();
        // Nobody waits for the host when there is nobody to tell.
        let Some(next) = line.ask_on_unless(&ask, on, Some(over)) else {
            continue;
        };
        let next: RunNext = next?;
        let (n, said) = match next.next {
            Some((n, _)) if n < done => {
                return Err(bad("the host asked for something that was over"));
            }
            // The same again: it was started anew, and has it now.
            Some((n, said)) if n > done => (n, said),
            _ => {
                // It answers at once when the run is to end.
                if asked.elapsed() < Duration::from_secs(1) {
                    std::thread::sleep(Duration::from_millis(200));
                }
                continue;
            }
        };
        if live.tell(&Tell::Say(n, said)).is_err() {
            return Err(gone());
        }
        loop {
            match from.recv().map_err(|_| gone())? {
                Told::Noted(at, t) => held.put(at, &t, |at, t| note(&mut line, at, t)),
                Told::Answer(m, a) if m == n => {
                    (done, text) = (n, a);
                    break;
                }
                // `finish`: the harness hears of it from the host.
                Told::Over(e) => {
                    held.end(|at, t| note(&mut line, at, t));
                    return home_with(name, o, live, e);
                }
                _ => return Err(gone()),
            }
        }
        if text.len() > SAID {
            text = too_long(&text);
        }
    }
}

/// Pushes the run's branch, if there is something on it. Before that everything
/// of the run ends: nothing changes any more what is brought.
fn home_with(name: &str, o: &RunOrder, live: &Live, mut e: RunEnd) -> Result<RunEnd> {
    live.clear();
    if e.commit.is_none() {
        return Ok(e);
    }
    match step("bring", name, o, live) {
        Ok(()) => Ok(e),
        Err(why) => {
            e.commit = None;
            Err(bad(format!("its work did not get to the host: {why}")))
        }
    }
}

/// In place of the answer `text`, that it is too long.
fn too_long(text: &str) -> String {
    let id = serde_json::from_str::<serde_json::Value>(text)
        .map_or(serde_json::Value::Null, |v| v["id"].clone());
    let why = "This answer is too long to be sent: ask for less at once.";
    serde_json::json!({
        "jsonrpc": "2.0", "id": id,
        "result": { "content": [{ "type": "text", "text": why }], "isError": true },
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T462: root starts none unless its owner wrote so.
    #[test]
    fn t462_root_is_refused_unless_the_owner_says_so() {
        let s = |t: &str| Settings::parse(t).unwrap();
        assert!(not_root(&s(""), true).is_some());
        assert!(not_root(&s("sees-sign-in yes\nwithout-limits yes"), true).is_some());
        assert!(not_root(&s("as-root yes"), true).is_none());
        assert!(not_root(&s(""), false).is_none());
    }

    /// T615: off unless its owner turns it on, and never where the runner's
    /// sign-in could be seen.
    #[test]
    fn t615_debugging_is_off_until_the_owner_turns_it_on() {
        let s = |t: &str| Settings::parse(t).unwrap();
        assert!(!s("").given.debug && s("debug yes").given.debug);
        assert!(Settings::parse("debug").is_err());
        assert!(not_seen(&s("debug yes\nsees-sign-in yes")).is_some());
        assert!(not_seen(&s("debug yes")).is_none());
        assert!(not_seen(&s("sees-sign-in yes")).is_none());
        // The runner goes on as it began, and the file was changed since.
        let now = |began: &str, now: &str| given_now(&s(began), s(now)).map(|g| g.debug).ok();
        assert_eq!(now("", "debug yes"), Some(true));
        assert_eq!(now("debug yes", ""), Some(false));
        assert_eq!(now("sees-sign-in yes", "debug yes"), None);
        assert_eq!(now("", "sees-sign-in yes\ndebug yes"), None);
        assert_eq!(now("sees-sign-in yes", "language gopls"), Some(false));
    }

    /// T614: only servers that `sc` knows, each by its name, and none at first.
    #[test]
    fn t614_language_servers_are_named_one_by_one() {
        let of = |t: &str| Settings::parse(t).map(|s| s.given.language);
        assert_eq!(of("").unwrap(), [""; 0]);
        let two = of("language gopls\nlanguage rust-analyzer clangd").unwrap();
        assert_eq!(two, ["gopls", "rust-analyzer", "clangd"]);
        for bad in [
            "language",
            "language   # gopls",
            "language all",
            "language *",
            "language gopls zls",
            "language /bin/sh",
        ] {
            assert!(of(bad).unwrap_err().contains("line 1"), "{bad}");
        }
    }

    #[test]
    fn t467_limits_are_read_whole_or_not_at_all() {
        let s = Settings::parse("# mine\nat-once 2\n memory-gb   8 # each\n\n").unwrap();
        assert_eq!((s.at_once, s.memory_gb, s.minutes), (2, 8, 240));
        assert!(
            !s.without_limits && !s.as_root && !s.sees_sign_in,
            "only when it is said"
        );
        for bad in [
            "at-once 0",
            "at-once 33",
            "at-once -1",
            "at-once two",
            "minutes 1441",
            "at-once",
            "without-limits",
            "without-limits true",
            "memory 8",
            "memory-gb 8 GB",
            "beside-host data",
            "beside-host",
            "sees-sign-in",
        ] {
            assert!(Settings::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn t461_a_run_goes_to_an_agents_branch_or_nowhere() {
        assert_eq!(branch_id("agent/claude-r7").unwrap(), "claude-r7");
        for bad in [
            "main",
            "agent/",
            "agent/..",
            "agent/a/b",
            "agent/../main",
            "xagent/a",
        ] {
            assert!(branch_id(bad).is_err(), "{bad}");
        }
    }

    /// Starts a program that does nothing, in place of this one.
    fn nothing() -> Apart {
        Apart {
            me: "/bin/true".into(),
            hide: None,
        }
    }

    /// To end a run takes up to ten seconds, and the others have limits that are
    /// looked at meanwhile: whoever works on one run holds up none of them.
    #[test]
    fn t468_who_ends_one_run_does_not_hold_up_the_others() {
        let live = || {
            Arc::new(Live {
                child: Mutex::default(),
                to: Mutex::default(),
                group: None,
                dir: PathBuf::new(),
                apart: Apart {
                    me: PathBuf::new(),
                    hide: None,
                },
                until: Instant::now(),
                ending: Mutex::default(),
                killed: Mutex::default(),
            })
        };
        let (over, ends) = (live(), live());
        let runs = [
            (1, Some(over.clone())),
            (2, Some(ends.clone())),
            // One that has not begun.
            (3, None),
        ];
        let all = All {
            runs: Mutex::new(runs.into()),
            stopping: AtomicBool::new(false),
        };
        // 4 is not there.
        let gone = |run| crate::sync::RunGone {
            run,
            discard: false,
        };
        let orders = RunOrders {
            take: None,
            over: [3, 4, 1].map(gone).into(),
            end: [3, 4, 2].map(|run| (run, "enough".to_owned())).into(),
        };
        // To end either it has to say something to it, and here it can't yet.
        let holds = [&over, &ends].map(|l| locked(&l.to));
        std::thread::scope(|s| {
            let telling = s.spawn(|| all.told(&orders));
            let at_work = |is: &dyn Fn() -> bool| {
                let until = Instant::now() + Duration::from_secs(60);
                while !is() && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(1));
                }
                // Whoever looks after the others gets their list at once.
                (is(), all.runs.try_lock().is_ok(), telling.is_finished())
            };
            let [first, second] = holds;
            let one = at_work(&|| locked(&over.killed).is_some());
            drop(first);
            // What it was told is held while it is being told.
            let two = at_work(&|| ends.ending.try_lock().is_err());
            drop(second);
            assert_eq!([one, two], [(true, true, false); 2]);
        });
        assert!(locked(&ends.ending).as_ref().unwrap().1 == "enough");
        // Those that end because the runner does, and those over their limits.
        let mut n = 0;
        all.each(|id, _| {
            n += id;
            assert!(all.runs.try_lock().is_ok());
        });
        assert_eq!(n, 3);
    }

    /// Nothing of a run is there any more when its work is brought: not even
    /// a program that said it was done, and stayed.
    #[cfg(unix)]
    #[test]
    fn t468_all_of_a_run_ends_before_its_work_is_brought() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join(IN)).unwrap();
        let mut stays = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let to = stays.stdin.take();
        let live = Live {
            child: Mutex::new(Some(stays)),
            to: Mutex::new(to),
            group: None,
            dir: t.path().into(),
            apart: nothing(),
            until: Instant::now(),
            ending: Mutex::default(),
            killed: Mutex::default(),
        };
        let o = RunOrder {
            run: 7,
            repository: "game".into(),
            branch: "agent/claude-r7".into(),
            from: "main".into(),
            person: "ada".into(),
            pass: "none".into(),
            left: 0,
            wish: serde_json::from_str(r#"{"task":"x","agent":"claude"}"#).unwrap(),
        };
        let e = RunEnd {
            commit: Some("a".repeat(64)),
            ..end("done", "")
        };
        // No such host was joined, so it ends there.
        assert!(home_with("no-such-host-anywhere", &o, &live, e).is_err());
        assert!(!live.goes_on());
        // Its last words are the end of what it wrote.
        let long = format!("{}\nthe last\n", "x".repeat(100_000));
        fs::write(t.path().join(ERRORS), long).unwrap();
        assert!(live.last_words().to_string().contains("the last"));
    }

    /// The program that ends what a run left can itself be held up: it, and
    /// what it started, are ended after a while, and the runner goes on.
    #[cfg(target_os = "linux")]
    #[test]
    fn t468_a_clean_up_that_hangs_is_ended() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join(IN)).unwrap();
        let (me, ids) = (t.path().join("hangs"), t.path().join("ids"));
        let script = format!(
            // One that it started, and one that this one started.
            "#!/bin/sh\nsetsid sh -c 'sleep 600 & echo $! > \"$0\"; wait' '{0}.below' &\n\
             while ! [ -s '{0}.below' ]; do sleep 0.01; done\n\
             echo $$ $! $(cat '{0}.below') $1 $2 $3 > '{0}'\nsleep 600\n",
            ids.display()
        );
        fs::write(&me, script).unwrap();
        fs::set_permissions(&me, fs::Permissions::from_mode(0o700)).unwrap();
        let apart = Apart { me, hide: None };
        let began = Instant::now();
        // (Time enough to start it, on a slow computer too.)
        apart.tidy_in(Duration::from_secs(3), t.path(), true);
        let took = began.elapsed();
        assert!(took >= Duration::from_secs(3), "it hangs: {took:?}");
        assert!(took < Duration::from_secs(50), "{took:?}");
        let said = fs::read_to_string(ids).unwrap();
        let (ids, step) = said.trim().split_once(" agent ").unwrap();
        assert_eq!((step, ids.split(' ').count()), ("runner clear", 3));
        for id in ids.split(' ') {
            let state = || fs::read_to_string(format!("/proc/{id}/stat")).unwrap_or_default();
            let over = |s: String| s.is_empty() || s.contains(") Z ");
            assert!(over(state()), "{}", state());
        }
    }

    /// T468: a program goes on until its last thread has ended.
    #[cfg(target_os = "linux")]
    #[test]
    fn t468_a_program_without_its_first_thread_goes_on() {
        let stat = |state: &str, threads: u32| {
            format!("7 (a) Z 1 (b)) {state} 5 7 7 0 -1 4 0 0 0 0 0 0 0 0 20 0 {threads} 0 9 0")
        };
        assert_eq!(parent_of(&stat("S", 1)), Some((5, false)));
        assert_eq!(parent_of(&stat("Z", 1)), Some((5, true)));
        assert_eq!(parent_of(&stat("X", 0)), Some((5, true)));
        assert_eq!(parent_of(&stat("Z", 2)), Some((5, false)));
        assert_eq!(parent_of(""), None);
        // Where the system says how many: this test has a thread of its own.
        let me = fs::read_to_string("/proc/self/stat").unwrap();
        let n: u32 = me
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(17)
            .unwrap()
            .parse()
            .unwrap();
        let all = fs::read_dir("/proc/self/task").unwrap().count();
        assert!(n > 1 && n.abs_diff(all as u32) < 8, "{n} {all}");
    }

    /// What is kept goes after its days, and the oldest when there are many.
    #[test]
    fn t463_work_that_is_kept_does_not_stay_for_ever() {
        let t = tempfile::tempdir().unwrap();
        let (run, kept) = (t.path().join("7"), t.path().join(KEPT));
        let its = |d: &Path| d.join(IN).join(OWN).join("agents/claude-r7");
        for d in ["repo", "cache", "tmp", "work"] {
            fs::create_dir_all(its(&run).join(d)).unwrap();
        }
        fs::create_dir_all(run.join(IN).join(COPY)).unwrap();
        clear_in(&run.join(IN));
        fs::write(run.join(ABOUT), "run 7 for ada in game\n").unwrap();
        keep(&run, &kept, "the host ended it", &nothing());
        let s = Settings::default();
        clear_kept(&kept, &s);
        let all = all_kept(&kept);
        assert!(!run.exists() && all.len() == 1);
        let left: Vec<_> = fs::read_dir(its(&all[0].1)).unwrap().collect();
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(its(&all[0].1).join("work").exists());
        assert!(!all[0].1.join(IN).join(COPY).exists());
        let about = fs::read_to_string(all[0].1.join(ABOUT)).unwrap();
        assert!(about.contains("for ada in game") && about.contains("the host ended it"));
        let old = crate::repo::now() - 8 * 24 * 3600;
        fs::create_dir(kept.join(format!("{old}-3"))).unwrap();
        clear_kept(&kept, &s);
        assert_eq!(all_kept(&kept), all);
        for i in 0..MOST_KEPT as u64 {
            fs::create_dir(kept.join(format!("{}-{i}", all[0].0 + 1))).unwrap();
        }
        clear_kept(&kept, &s);
        assert_eq!(all_kept(&kept).len(), MOST_KEPT);
        assert!(!all[0].1.exists());
    }

    #[cfg(unix)]
    #[test]
    fn t467_what_a_run_takes_is_counted_and_goes_whatever_it_is() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("run");
        fs::create_dir_all(d.join("a/b")).unwrap();
        fs::write(d.join("a/b/f"), vec![1u8; 1 << 20]).unwrap();
        // Not what a link leads to, and no round without end.
        fs::write(t.path().join("else"), vec![1u8; 4 << 20]).unwrap();
        symlink(t.path().join("else"), d.join("link")).unwrap();
        symlink(&d, d.join("a/round")).unwrap();
        let n = size(&d, u64::MAX);
        assert!((1 << 20..2 << 20).contains(&n), "{n}");
        for i in 0..2000 {
            fs::write(d.join(format!("a/{i}")), b"").unwrap();
        }
        assert!(size(&d, u64::MAX) >= n + (2000 << 12), "empty ones count");
        // Closed ones are opened, and what is elsewhere stays.
        fs::set_permissions(d.join("a/b"), fs::Permissions::from_mode(0o000)).unwrap();
        remove(&d);
        assert!(!d.exists() && t.path().join("else").exists());
    }
}
