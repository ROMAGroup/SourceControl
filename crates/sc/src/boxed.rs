//! A sandbox for the commands SourceControl itself starts for an agent: its
//! `run` and `task` tools, setting up, and the builds and tests that judge
//! its work (docs/environment.md, T233 to T237). They run what the agent
//! wrote, as the person, so they get the same limits as the commands the
//! harness starts (`agent::Reach`), also when no harness is there to hold
//! them.
//!
//! On Linux it is bubblewrap, as Claude Code uses it there. The command sees
//! the whole computer read only, but not the folders that are closed to it;
//! it writes in its copy, the run's own cache and what the person named; it
//! has processes and a network of its own. What it asks of the network goes
//! through one socket to this program ([`Net`]), which opens https to named
//! hosts and nothing else.
//!
//! The tests of what waits in the landing queue run in it too ([`Walls`],
//! T210): nobody may have read them.
//!
//! For Windows there is half of one, which holds only what is written
//! ([`Walls::writes_only`]) and which only a person can choose.
//!
//! Elsewhere there is none yet ([`cannot`]). `jobs` then starts no command
//! that has limits, and the queue does not start: nothing is run without
//! them instead.

#[cfg(windows)]
mod low;

use crate::access::Access;
use crate::access::clean_line;
#[cfg(unix)]
use crate::access::{Outside, host_matches};
use crate::agent::Reach;
use crate::repo::By;
use crate::started;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

/// What a boxed command is started with, handed to [`inside`] over its
/// input, a socket: not in the arguments, which every program on the computer can
/// read, and not in the environment of the sandbox's own program, which
/// would load what a variable like `LD_PRELOAD` names before anything holds
/// it.
#[derive(Serialize, Deserialize)]
struct Order {
    /// For the shell, unless `program` says what to start.
    command: String,
    /// A program and its arguments.
    #[serde(default)]
    program: Vec<String>,
    /// What comes after this order is the program's input.
    #[serde(default)]
    talks: bool,
    folder: PathBuf,
    env: Vec<(String, String)>,
    /// There is a socket to the network.
    net: bool,
}

/// Where the socket is, in the box.
const SOCKET: &str = "/run/sc/net";
/// Where programs put passing files that may be large: on the disk, unlike
/// the box's `/tmp`.
const TMP: &str = "/var/tmp";
/// Sockets of services that act for whoever reaches them, as root or as the
/// person: hidden, because a file system that is read only does not stop
/// anyone from talking to one. The network's own are in another namespace.
const SERVICES: &[&str] = &[
    "/run",
    "/tmp",
    TMP,
    "/var/lib/incus",
    "/var/lib/lxd",
    "/var/snap/lxd",
];
/// Of those: programs on NixOS.
const NOT_SERVICES: &[&str] = &["/run/current-system"];

/// Variables of the person's that would lead a command around the network it
/// was given, or to a service that is closed to it.
const GONE: &[&str] = &[
    "dbus_session_bus_address",
    "docker_host",
    "gpg_agent_info",
    "ssh_agent_pid",
    "ssh_auth_sock",
    "wsl_interop",
    "xdg_runtime_dir",
];

/// Whether a command does without this variable: one of [`GONE`], or a proxy
/// by any program's name for it (`npm_config_noproxy`, `YARN_HTTPS_PROXY`).
fn gone(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    GONE.contains(&n.as_str()) || n.ends_with("_proxy") || n.ends_with("_noproxy")
}

/// What Java is started with: it reads no `HTTPS_PROXY`, and Maven goes by
/// Java's proxy only when told to (the name differs between Maven 3 and 4).
/// `was` is what was set, of which a proxy does not count here.
#[cfg(any(unix, test))]
fn java(was: &str, port: u16) -> String {
    let proxy =
        |w: &&str| !(w.starts_with("-Dhttp") && (w.contains(".proxy") || w.contains(".nonProxy")));
    let mut v: Vec<String> = was
        .split_whitespace()
        .filter(proxy)
        .map(Into::into)
        .collect();
    for k in ["http", "https"] {
        v.push(format!("-D{k}.proxyHost=127.0.0.1"));
        v.push(format!("-D{k}.proxyPort={port}"));
    }
    for k in ["connector", "transport"] {
        v.push(format!("-Daether.{k}.http.useSystemProperties=true"));
    }
    v.join(" ")
}

/// The program that makes the box.
fn program() -> Option<PathBuf> {
    let own = crate::access::home().ok();
    let path = std::env::var_os("PATH").unwrap_or_default();
    [RUNNERS, "/usr/bin", "/bin", "/usr/local/bin"]
        .iter()
        .map(PathBuf::from)
        .chain(std::env::split_paths(&path))
        .filter(|d| d.is_absolute() && own.as_ref().is_none_or(|o| !d.starts_with(o)))
        .map(|d| d.join("bwrap"))
        .find(|p| is_program(p))
}

/// Where the runner's service has it under a name of its own, which Ubuntu can
/// be told to let do more (docs/runs.md). The service puts it there for itself:
/// everybody else finds an empty file there, or none.
const RUNNERS: &str = "/usr/local/libexec/sc-runner";

fn is_program(p: &Path) -> bool {
    #[cfg(unix)]
    let may_start = |m: &std::fs::Metadata| {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o111 != 0
    };
    #[cfg(not(unix))]
    let may_start = |_: &std::fs::Metadata| true;
    p.metadata()
        .is_ok_and(|m| m.is_file() && m.len() > 0 && may_start(&m))
}

/// Arguments that every box has, before those about files.
const APART: &[&str] = &[
    "--unshare-user",
    "--unshare-pid",
    "--unshare-net",
    "--unshare-ipc",
    "--unshare-uts",
    "--unshare-cgroup-try",
    "--cap-drop",
    "ALL",
    "--die-with-parent",
    // Or it could type into the person's terminal.
    "--new-session",
    "--ro-bind",
    "/",
    "/",
    "--dev",
    "/dev",
    "--proc",
    "/proc",
];
/// Settings of the whole kernel. bubblewrap closes these itself, but not for
/// root: root without any rights left still owns the files, and one of them
/// names a program that the kernel starts, outside every sandbox.
const KERNEL: &[&str] = &[
    "/proc/acpi",
    "/proc/bus",
    "/proc/driver",
    "/proc/fs",
    "/proc/irq",
    "/proc/mtrr",
    "/proc/scsi",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

/// No sandbox inside this one: whoever makes one is nearly root in it, and
/// reaches parts of the kernel that others do not. Since bubblewrap 0.8; an
/// older one goes without, as no such sandbox can undo what this one hides.
const NOT_AGAIN: &str = "--disable-userns";

/// Why commands cannot be boxed on this computer, if they cannot.
pub fn cannot() -> Option<String> {
    maker().err()
}

/// The program that makes boxes here, as it is started; or why there is none.
fn maker() -> Result<Vec<PathBuf>, String> {
    static SEEN: std::sync::OnceLock<Result<Vec<PathBuf>, String>> = std::sync::OnceLock::new();
    SEEN.get_or_init(look).clone()
}

fn look() -> Result<Vec<PathBuf>, String> {
    if !cfg!(target_os = "linux") {
        return Err(format!(
            "SourceControl has no sandbox of its own on {} yet",
            match std::env::consts::OS {
                "macos" => "macOS",
                "windows" => "Windows",
                o => o,
            }
        ));
    }
    let Some(p) = program() else {
        return Err("its sandbox needs bubblewrap (`bwrap`), which is not installed here".into());
    };
    let mut why = String::new();
    for way in [vec![p.clone(), NOT_AGAIN.into()], vec![p]] {
        let out = started::program(&way[0])
            .args(&way[1..])
            .args(APART)
            .args(["--", "/bin/sh", "-c", ":"])
            .env_clear()
            .stdin(Stdio::null())
            .output();
        match out {
            Ok(o) if o.status.success() => return Ok(way),
            Ok(o) => {
                why = format!(
                    "bubblewrap does not work here: {}",
                    clean_line(String::from_utf8_lossy(&o.stderr).trim())
                );
            }
            Err(e) => return Err(format!("bubblewrap does not start here: {e}")),
        }
    }
    Err(why)
}

/// A command ready to start in its box.
pub struct Boxed {
    /// Start this, drop it, and [`Boxed::tell`] it what to do.
    pub command: Command,
    order: Vec<u8>,
    /// The other end of its input.
    #[cfg(unix)]
    line: std::os::unix::net::UnixStream,
    net: Option<Net>,
    /// What is closed, and what is open in that.
    closed: Vec<PathBuf>,
    kept: Vec<PathBuf>,
    open: Vec<PathBuf>,
    /// Only what it writes is held.
    half: bool,
    /// Ends all it started, when that is closed.
    #[cfg(windows)]
    job: Option<win32job::Job>,
}

/// Who a boxed command is for, for the record of what it reached.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct For<'a> {
    /// The agent and its person.
    pub by: By,
    /// The run.
    pub run: Option<String>,
    /// The job's own folder, which the command cannot see.
    pub dir: &'a Path,
}

/// The limits that `f` holds. Whoever starts a command that has some must
/// not go on without them.
pub fn limits(f: &Path) -> io::Result<Limits> {
    let why = |e: io::Error| {
        io::Error::other(format!(
            "the limits of this agent's commands cannot be read, so none is started: {e}"
        ))
    };
    let raw = std::fs::read(f).map_err(why)?;
    let to = serde_json::from_slice(&raw).map_err(|e| why(io::Error::other(e)))?;
    let dir = f.parent().unwrap_or(Path::new("/")).to_path_buf();
    let me = std::env::current_exe()?;
    Ok(Limits { to, dir, me })
}

/// [`Reach`] and the folder it is kept in, which holds the run's copies.
#[derive(Clone)]
pub struct Limits {
    to: Reach,
    dir: PathBuf,
    /// The `sc` that starts the command, in the box.
    me: PathBuf,
}

/// What the checks and audits of a landing queue may reach, wherever each
/// works.
#[derive(Clone)]
pub struct Walls {
    to: Reach,
    by: By,
    me: PathBuf,
    /// They hold only what is written.
    half: Option<Half>,
}

/// For [`Walls::writes_only`]: where the copies are, and the folders that
/// nothing may be written to.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone)]
struct Half {
    bench: PathBuf,
    keep: Vec<PathBuf>,
}

/// Why commands cannot be held to writing in their copy, if they cannot: that
/// is for Windows, where nothing better is there yet.
pub fn cannot_hold_writes() -> Option<String> {
    #[cfg(windows)]
    return low::cannot();
    #[cfg(not(windows))]
    Some("that is for Windows only".into())
}

impl Walls {
    /// `by` runs the queue; `me` is the `sc` to start in the box.
    pub fn new(to: Reach, by: By, me: PathBuf) -> Walls {
        Walls {
            to,
            by,
            me,
            half: None,
        }
    }

    /// The commands, which work in `bench`, can write only where they may;
    /// what they read and reach is not held. `keep`: folders, or files, that
    /// they must not change ([`Walls::no_longer`] says whether that holds).
    pub fn writes_only(mut self, bench: &Path, keep: &[PathBuf]) -> Walls {
        // Beside a file is as good as in it.
        let mut keep: Vec<PathBuf> = (keep.iter())
            .filter_map(|p| match p.is_dir() {
                true => Some(p.clone()),
                false => p.parent().filter(|d| d.is_dir()).map(Path::to_path_buf),
            })
            .collect();
        keep.sort();
        keep.dedup();
        self.half = Some(Half {
            bench: bench.into(),
            keep,
        });
        self
    }

    /// Why no box can be made any more, though one could before.
    pub fn no_longer(&self) -> Option<String> {
        #[cfg(windows)]
        if let Some(h) = &self.half {
            return low::holds_not(&h.bench, &h.keep);
        }
        look().err()
    }

    /// Around the copy `work` in `dir`, a folder that nothing else uses. The
    /// folders `write` are open to be changed too.
    pub fn around(&self, dir: &Path, work: &Path, write: &[PathBuf]) -> io::Result<Cell> {
        let to = self.to.at(dir, work, write)?;
        #[cfg(windows)]
        if self.half.is_some() {
            for d in to.write.iter().chain([&to.work, &dir.join(LOW_TMP)]) {
                std::fs::create_dir_all(d)?;
                low::open(d)?;
            }
        }
        Ok(Cell {
            limits: Limits {
                to,
                dir: dir.to_path_buf(),
                me: self.me.clone(),
            },
            by: self.by.clone(),
            half: self.half.is_some(),
        })
    }
}

/// A box for the commands of one test, one after another.
pub struct Cell {
    limits: Limits,
    by: By,
    half: bool,
}

/// Its temporary folder, where only writing is held.
#[cfg(windows)]
const LOW_TMP: &str = "tmp";

impl Cell {
    /// `command` in the copy, with `env` and with `own`: variables that `sc`
    /// itself has for it.
    pub fn command(
        &self,
        command: &str,
        env: Vec<(String, String)>,
        own: Vec<(String, String)>,
    ) -> io::Result<Boxed> {
        let mut l = self.limits.clone();
        l.to.env.extend(own);
        #[cfg(windows)]
        if self.half {
            return l.low(command, env);
        }
        debug_assert!(!self.half, "only on Windows");
        let whose = For {
            by: self.by.clone(),
            run: None,
            dir: &l.dir,
        };
        l.command(command, &l.to.work, &l.to.work, env, whose)
    }
}

/// The start of a command line for a program of ours that handles somebody
/// else's files, and that has boxes of its own to make: this computer to read,
/// but in the folder `hide` nothing except `keep`. It writes there, and in a
/// `/tmp` of its own. In a user namespace of its own, so that it cannot look
/// into programs outside either; and without rights in that one, or as root it
/// could take off what hides the folder. The one it keeps is what root's boxes
/// in it need to begin. Root itself stays root in `/proc/sys`, and could have
/// the system start something from there: nothing is hidden from it for sure,
/// and a cover on it would leave no room for boxes in this one.
/// It has to end by itself when its input does: killed with us
/// (`--die-with-parent`), it could not end what it started.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn apart(hide: &Path, keep: &Path) -> Result<Vec<std::ffi::OsString>, String> {
    let way = maker()?;
    let mut v: Vec<std::ffi::OsString> = vec![way[0].clone().into()];
    v.extend(["--unshare-user", "--cap-drop", "ALL"].map(Into::into));
    if is_root() {
        v.extend(["--cap-add", SETFCAP].map(Into::into));
    }
    v.extend(["--ro-bind", "/", "/", "--dev", "/dev"].map(Into::into));
    v.extend(["--dev-bind", "/proc", "/proc", "--tmpfs", "/tmp"].map(Into::into));
    // Or it would be gone from there.
    if let Ok(me) = std::env::current_exe()
        && me.starts_with("/tmp")
    {
        v.extend(["--ro-bind".into(), me.clone().into(), me.into()]);
    }
    v.push("--tmpfs".into());
    v.push(hide.into());
    v.extend(["--bind".into(), keep.into(), keep.into(), "--".into()]);
    Ok(v)
}

/// Without it nobody may map root into a new user namespace.
const SETFCAP: &str = "CAP_SETFCAP";

#[cfg(unix)]
fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}
#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

/// Tries what `$1` hides, from inside: says which rights there are, and then
/// what is seen there once somebody tried to take the cover off.
const TRY: &str = r#"umount -l "$1" 2>/dev/null
while read -r name is; do
    case $name in CapEff:) echo "$is" ;; esac
done < /proc/self/status
cd "$1" && for f in * .[!.]*; do [ -e "$f" ] && echo "$f"; done; :"#;

/// Whether [`TRY`] said that the cover stays on, with `keep` below it.
fn covered(said: &str, hide: &Path, keep: &Path) -> bool {
    let mut lines = said.lines();
    let rights = lines.next().and_then(|r| u64::from_str_radix(r, 16).ok());
    let first = keep.strip_prefix(hide).ok().and_then(|p| p.iter().next());
    // 31 is CAP_SETFCAP.
    rights.is_some_and(|r| r & !(1 << 31) == 0) && lines.eq(first.and_then(|f| f.to_str()))
}

/// Why a box cannot be made inside [`apart`], or why that hides nothing.
pub(crate) fn not_apart(hide: &Path, keep: &Path) -> Option<String> {
    let (v, way) = match (apart(hide, keep), maker()) {
        (Ok(v), Ok(way)) => (v, way),
        (Err(why), _) | (_, Err(why)) => return Some(why),
    };
    // With what the programs of a run find their own tools.
    let path = std::env::var_os("PATH").unwrap_or_default();
    let run = |c: &mut std::process::Command| {
        let c = c.env_clear().env("PATH", &path).stdin(Stdio::null());
        let o = c.output();
        let o = o.map_err(|e| e.to_string())?;
        match o.status.success() {
            true => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
            false => Err(clean_line(String::from_utf8_lossy(&o.stderr).trim())),
        }
    };
    let apart = || {
        let mut c = started::program(&v[0]);
        c.args(&v[1..]);
        c
    };
    let mut inner = apart();
    inner.args(&way).args(APART);
    if let Err(why) = run(inner.args(["--", "/bin/sh", "-c", ":"])) {
        return Some(format!(
            "a sandbox cannot be made in another one here: {why}"
        ));
    }
    let said = match run(apart().args(["/bin/sh", "-c", TRY, "sh"]).arg(hide)) {
        Ok(said) => said,
        Err(why) => return Some(why),
    };
    let stays = covered(&said, hide, keep);
    (!stays).then(|| "what hides it can be taken off from inside".into())
}

/// One place in the box.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Is {
    Closed,
    Read,
    Write,
}

impl Limits {
    /// Limits that nothing else uses, for what works in the folder `dir`.
    pub(crate) fn new(to: Reach, dir: &Path) -> io::Result<Limits> {
        Ok(Limits {
            to,
            dir: dir.to_path_buf(),
            me: std::env::current_exe()?,
        })
    }

    /// The same without a network, for `program`, which is shown to it.
    pub fn offline(mut self, program: &Path) -> Limits {
        self.to.hosts.clear();
        self.to.show(program);
        self
    }

    /// The same with `program` and the folders `more` shown to it.
    pub(crate) fn showing(mut self, program: &Path, more: &[PathBuf]) -> Limits {
        self.to.show(program);
        more.iter().for_each(|p| self.to.show(p));
        self
    }

    /// Which of the person's own files a program in it can see, for who has
    /// to judge what it says of one: the nearest place around `p` decides.
    pub fn sees(&self) -> impl Fn(&Path) -> bool + use<> {
        let mut at: Vec<(PathBuf, Is)> = vec![];
        let mut add = |p: &Path, is| at.extend(p.canonicalize().ok().map(|p| (p, is)));
        self.to.closed().for_each(|p| add(p, Is::Closed));
        self.to.read.iter().for_each(|p| add(p, Is::Read));
        self.to.write.iter().for_each(|p| add(p, Is::Write));
        add(&self.to.work, Is::Write);
        at.sort_by_key(|(p, is)| (p.components().count(), *is));
        move |p| {
            let Ok(p) = p.canonicalize() else {
                return false;
            };
            let near = at.iter().rev().find(|(a, _)| p.starts_with(a));
            near.is_none_or(|(_, is)| *is != Is::Closed)
        }
    }

    /// `command` in the copy, able to write only there.
    #[cfg(windows)]
    fn low(&self, command: &str, env: Vec<(String, String)>) -> io::Result<Boxed> {
        let mut c = low::shell(&self.dir, command)?;
        c.current_dir(low::plain(&self.to.work));
        c.env_clear();
        // (Windows takes `Path` and `PATH` for one: the last one counts.)
        let env = env
            .into_iter()
            .filter(|(k, _)| !gone(k) && !crate::env::own_variable(k));
        c.envs(env).envs(self.to.env.iter().cloned());
        let tmp = low::plain(&self.dir).join(LOW_TMP);
        for k in ["TMP", "TEMP", "TMPDIR"] {
            c.env(k, &tmp);
        }
        started::tell(&mut c, None);
        Ok(Boxed {
            command: c,
            order: vec![],
            net: None,
            closed: vec![],
            kept: vec![],
            open: vec![],
            half: true,
            job: None,
        })
    }

    /// `command` in `folder` of the copy `work`, with `env`.
    pub fn command(
        &self,
        command: &str,
        work: &Path,
        folder: &Path,
        env: Vec<(String, String)>,
        whose: For,
    ) -> io::Result<Boxed> {
        self.start((command, vec![]), work, folder, env, whose)
    }

    /// `program`, with its arguments, which hears what is written after
    /// [`Boxed::talk`].
    pub fn program(
        &self,
        program: Vec<String>,
        work: &Path,
        folder: &Path,
        env: Vec<(String, String)>,
        whose: For,
    ) -> io::Result<Boxed> {
        self.start(("", program), work, folder, env, whose)
    }

    fn start(
        &self,
        (command, program): (&str, Vec<String>),
        work: &Path,
        folder: &Path,
        env: Vec<(String, String)>,
        whose: For,
    ) -> io::Result<Boxed> {
        let way = maker().map_err(|why| io::Error::other(no_box(&why)))?;
        let me = self.me.as_path();
        let mut c = started::program(&way[0]);
        c.args(&way[1..]).args(APART);
        for p in KERNEL {
            c.args(["--ro-bind-try", p, p]);
        }
        for a in self.places(work, me)? {
            c.arg(a);
        }
        let agent = whose.by.agent.clone();
        let net = if self.to.hosts.is_empty() {
            None
        } else {
            let n = Net::open(&self.to, whose)?;
            c.arg("--ro-bind").arg(&n.path).arg(SOCKET);
            Some(n)
        };
        c.args(["--chdir", "/", "--"]).arg(me);
        c.args(["jobs", "inside"]);
        // Nothing of the command's own: see [`Order`].
        c.env_clear().current_dir("/");
        #[cfg(unix)]
        let line = {
            let (line, its) = std::os::unix::net::UnixStream::pair()?;
            c.stdin(std::os::fd::OwnedFd::from(its));
            line
        };
        let mut env: Vec<_> = env
            .into_iter()
            .filter(|(k, _)| !gone(k))
            .filter(|(k, _)| !crate::env::own_variable(k))
            .filter(|(k, _)| !["TMPDIR", "TMP", "TEMP"].contains(&k.as_str()))
            .filter(|(k, _)| !self.to.env.iter().any(|(n, _)| n == k))
            .collect();
        env.extend(self.to.env.iter().cloned());
        env.push(("TMPDIR".into(), TMP.into()));
        // The `sc` in the box is started with nothing: it could not tell.
        let agent = started::name(agent.as_deref()).to_string();
        env.push((started::STARTED_FOR.into(), agent));
        let order = Order {
            command: command.into(),
            talks: !program.is_empty(),
            program,
            folder: folder.into(),
            env,
            net: net.is_some(),
        };
        let json = serde_json::to_vec(&order).map_err(io::Error::other)?;
        Ok(Boxed {
            command: c,
            order: [format!("{}\n", json.len()).as_bytes(), &json].concat(),
            #[cfg(unix)]
            line,
            net,
            closed: self.to.deny.clone(),
            kept: self.to.kept.clone(),
            open: [
                &self.to.read[..],
                &self.to.write,
                std::slice::from_ref(&self.to.work),
            ]
            .concat(),
            half: false,
            #[cfg(windows)]
            job: None,
        })
    }

    /// The box's files as arguments: what is closed, and what is open again
    /// in that. The outer places come first, so the nearest one counts.
    fn places(&self, work: &Path, me: &Path) -> io::Result<Vec<std::ffi::OsString>> {
        let work = if work.starts_with(&self.to.work) {
            &self.to.work
        } else if work.starts_with(&self.dir) {
            // Where its work and what the branch gained are tried together.
            work
        } else {
            return Err(io::Error::other(format!(
                "{} is no copy of this agent's",
                work.display()
            )));
        };
        let own = crate::repo::for_git(&self.dir.canonicalize()?);
        let mut at: Vec<(PathBuf, Is)> = vec![];
        let mut links: Vec<(PathBuf, PathBuf)> = vec![];
        let closed = self.to.closed().map(PathBuf::as_path);
        for p in closed.chain(SERVICES.iter().map(Path::new)) {
            if let Ok(p) = really(p, &mut links) {
                at.push((p, Is::Closed));
            }
        }
        let read = self.to.read.iter().map(PathBuf::as_path);
        for p in read.chain(NOT_SERVICES.iter().map(Path::new)).chain([me]) {
            if let Ok(p) = really(p, &mut links) {
                at.push((p, Is::Read));
            }
        }
        for p in &self.to.write {
            if p.starts_with(&self.dir) && !p.exists() {
                std::fs::create_dir_all(p)?;
            }
            at.push((really(p, &mut links)?, Is::Write));
        }
        at.push((really(work, &mut links)?, Is::Write));
        at.sort_by_key(|(p, is)| (p.components().count(), p.clone(), *is));
        at.dedup();

        let mut v: Vec<std::ffi::OsString> = vec![];
        let hidden = |p: &Path, at: &[(PathBuf, Is)]| {
            // The nearest place around it decides.
            at.iter()
                .rev()
                .find(|(a, _)| p.starts_with(a) && p != a)
                .is_some_and(|(_, is)| *is == Is::Closed)
        };
        let services: Vec<_> = SERVICES
            .iter()
            .filter_map(|p| Path::new(p).canonicalize().ok())
            .collect();
        // Inside those, with nothing opened again around it.
        let gone = |p: &Path| {
            at.iter()
                .rev()
                .filter(|(a, _)| p.starts_with(a) && p != a)
                .take_while(|(_, is)| *is == Is::Closed)
                .any(|(a, _)| services.contains(a))
        };
        for (i, (p, is)) in at.iter().enumerate() {
            let same = at.get(i + 1).is_some_and(|(n, _)| n == p);
            match is {
                // It is opened again as a whole.
                Is::Closed if same => {}
                // Not there at all, then: closing it would show its name. (A
                // home stays, if empty: programs expect to have one.)
                Is::Closed if gone(p) => {}
                Is::Closed if Path::new(TMP) == p => {
                    // A folder nobody but this program can swap for a link.
                    let on_disk = own.join("tmp");
                    std::fs::create_dir_all(&on_disk)?;
                    if on_disk.symlink_metadata()?.is_symlink() {
                        return Err(io::Error::other(format!(
                            "{} is a link, and nothing here makes one: look where it leads, and delete it",
                            on_disk.display()
                        )));
                    }
                    v.extend(["--bind".into(), on_disk.into(), p.into()]);
                }
                Is::Closed if p.is_dir() => v.extend(["--tmpfs".into(), p.into()]),
                Is::Closed => v.extend(["--ro-bind".into(), "/dev/null".into(), p.into()]),
                Is::Read if same => {}
                Is::Read => v.extend(["--ro-bind".into(), p.into(), p.into()]),
                Is::Write => v.extend(["--bind".into(), p.into(), p.into()]),
            }
        }
        links.sort();
        links.dedup();
        for (l, to) in links {
            // One on the read-only disk is there still.
            if hidden(&l, &at) && !at.iter().any(|(p, _)| *p == l) {
                v.extend(["--symlink".into(), to.into(), l.into()]);
            }
        }
        // Its own repository's data, where the copy is the person's folder:
        // the tools that write it run outside.
        for n in [".sc", ".git"] {
            let p = work.join(n);
            if !self.to.work.starts_with(&self.dir) && p.exists() {
                v.extend(["--ro-bind".into(), p.clone().into(), p.into()]);
            }
        }
        Ok(v)
    }
}

/// `p` without links, and every link on the way with where it leads.
fn really(p: &Path, links: &mut Vec<(PathBuf, PathBuf)>) -> io::Result<PathBuf> {
    let end = p.canonicalize()?;
    let mut at = PathBuf::new();
    for part in p.components() {
        at.push(part);
        if at.is_symlink() {
            let to = at.canonicalize()?;
            links.push((std::mem::replace(&mut at, to.clone()), to));
        }
    }
    Ok(end)
}

/// What the program in the box says over its socket before it starts the
/// command.
#[cfg(unix)]
const HERE: &[u8] = b"+";

/// What to say when there is no box: why, and what a person can do.
pub fn no_box(why: &str) -> String {
    format!(
        "no command is started for this agent, because it could reach all that your account can: {why}. A person can start the run with --whole-computer to allow that"
    )
}

impl Boxed {
    /// [`Boxed::tell`] for one that was started as `child`, also where only
    /// what it writes is held.
    pub fn go(&mut self, child: &mut std::process::Child) -> io::Result<()> {
        #[cfg(windows)]
        if self.half {
            self.job = Some(low::go(child)?);
            return Ok(());
        }
        #[cfg(not(windows))]
        let _ = child;
        self.tell()
    }

    /// Tells the started box what to run. On a thread: a socket holds little,
    /// and a box that does not start reads nothing.
    pub fn tell(&mut self) -> io::Result<()> {
        let order = std::mem::take(&mut self.order);
        #[cfg(unix)]
        {
            let mut line = self.line.try_clone()?;
            std::thread::spawn(move || {
                let _ = line.write_all(&order);
                let _ = line.shutdown(std::net::Shutdown::Write);
            });
        }
        #[cfg(not(unix))]
        drop(order);
        Ok(())
    }

    /// For a [`Limits::program`]: what to write first, and where. What is
    /// written after it is the program's input.
    #[cfg(unix)]
    pub fn talk(&mut self) -> io::Result<(Vec<u8>, Box<dyn Write + Send>)> {
        let to = self.line.try_clone()?;
        Ok((std::mem::take(&mut self.order), Box::new(to)))
    }

    /// The command ended: so does what it left running, where the box did not
    /// see to that.
    pub fn end(&mut self) {
        #[cfg(windows)]
        drop(self.job.take());
    }

    /// Why the command itself did not start, once the box has ended: no
    /// fault of what it would have done. `well`: the box ended as if all was
    /// well, which counts only when [`inside`] said that it was there.
    #[cfg(unix)]
    pub fn not_started(&mut self, well: bool) -> Option<String> {
        let mut said = vec![];
        let wait = std::time::Duration::from_secs(1);
        let _ = self.line.set_read_timeout(Some(wait));
        // An error is what there is of it.
        let _ = (&mut self.line).take(4096).read_to_end(&mut said);
        let why = said.strip_prefix(HERE);
        let why_not = String::from_utf8_lossy(why.unwrap_or(&said));
        if !why_not.is_empty() {
            return Some(clean_line(&why_not));
        }
        // One that failed on its way there says so by itself.
        (well && why.is_none())
            .then(|| "the sandbox ended without a word that the command was started in it".into())
    }

    /// There is no box here.
    #[cfg(not(unix))]
    pub fn not_started(&mut self, _well: bool) -> Option<String> {
        None
    }

    /// What the command, which failed, asked for in vain, each with what a
    /// person can do about it. `said`: the end of what it printed.
    pub fn missing(&self, said: &str) -> Vec<String> {
        if self.half {
            let said = said.to_ascii_lowercase();
            let no = ["access is denied", "os error 5)", "permission denied"];
            // Git Bash's programs share something with others of them that
            // run, and it is closed here.
            if said.contains("fatal error - ntcreatedirectoryobject") {
                return vec!["(The programs of Git Bash, `sh` and `test` among them, do not start with `--writes-only` while others of them run on this computer. Give the check a command that Windows or the project has.)".into()];
            }
            return match no.iter().any(|w| said.contains(w)) {
                true => vec!["(It can change only its copy, its temporary folder and its caches here. When it needs more, a person starts the lander with `--whole-computer`.)".into()],
                false => vec![],
            };
        }
        let refused = self.net.as_ref().map(Net::refused).unwrap_or_default();
        let mut v = missing(&refused, self.net.is_some(), said);
        v.extend(self.unwritten(said));
        v.extend(self.unseen(said));
        v
    }

    /// What it could not change. A tool that keeps its own files next to
    /// itself, as Flutter does, is named with the folder; of any other place
    /// only that it asked, because the agent may have written those words.
    fn unwritten(&self, said: &str) -> Option<String> {
        let l = said.lines().rev().find(|l| {
            let l = l.to_ascii_lowercase();
            ["read-only file system", "erofs", "os error 30"]
                .iter()
                .any(|w| l.contains(w))
        })?;
        let l: String = clean_line(l.trim()).chars().take(300).collect();
        let tool = |p: &Path| {
            let open = self.open.iter().any(|o| p.starts_with(o) && p != o);
            let system = ["/opt", "/usr/lib", "/usr/local", "/usr/share"];
            !self.is_closed(p) && (open || system.iter().any(|s| p.starts_with(s)))
        };
        let folder = words(&l)
            .map(Path::new)
            .filter(|p| p.is_absolute() && tool(p))
            // The first may be the program that says so.
            .last()
            .and_then(|p| if p.is_dir() { Some(p) } else { p.parent() })
            // Not the whole tool, nor programs that the person starts.
            .filter(|p| tool(p) && !p.ends_with("bin") && !p.ends_with("sbin"));
        let how = match folder {
            Some(p) => format!(
                "It wrote in a tool's own folder. To let it: `--write {}` when the run is started, better in a copy of the tool for agents",
                p.display()
            ),
            None => {
                "It wrote outside its copy. To let it: `--write FOLDER` when the run is started"
                    .into()
            }
        };
        Some(format!("{how}. How: {RECIPE}. It said: {l}"))
    }

    fn is_closed(&self, p: &Path) -> bool {
        self.closed.iter().any(|c| p.starts_with(c)) && !self.open.iter().any(|o| p.starts_with(o))
    }

    /// Programs and files that are there, or may be, where it cannot look.
    fn unseen(&self, said: &str) -> Option<String> {
        for l in said.lines().rev().take(200) {
            let l = clean_line(l);
            let before = [": command not found", ": not found"]
                .iter()
                .find_map(|w| l.trim_end().strip_suffix(w));
            if let Some(name) = before.and_then(|b| b.rsplit([' ', ':']).next())
                && !name.is_empty()
                && !name.contains('/')
                && let Some(p) = std::env::split_paths(&std::env::var_os("PATH")?)
                    .filter(|d| d.is_absolute())
                    .find_map(|d| d.join(name).canonicalize().ok())
                && self.is_closed(&p)
            {
                let top = p.parent()?;
                let top = if top.ends_with("bin") {
                    top.parent()?
                } else {
                    top
                };
                return Some(format!(
                    "Its program {name} is in {}, which is closed to it. To open it: `--see {0}` when the run is started, and `--write` for a folder in it that the program changes",
                    top.display()
                ));
            }
            if l.contains("No such file or directory")
                && let Some(p) = words(&l)
                    .map(Path::new)
                    .find(|p| self.kept.iter().any(|s| p.starts_with(s)))
            {
                return Some(format!(
                    "It looked for {}, where this computer keeps secrets of its own. That is closed on purpose",
                    p.display()
                ));
            }
            // Without a look whether it is there: that would tell.
            if l.contains("No such file or directory")
                && let Some(p) = words(&l)
                    .map(Path::new)
                    .find(|p| p.is_absolute() && self.is_closed(p))
            {
                return Some(format!(
                    "It looked for {}, which is in a folder that is closed to it, whether there is one or not. To open a folder: `--see FOLDER` when the run is started",
                    p.display()
                ));
            }
        }
        None
    }
}

/// What to read when a tool writes in its own folder.
const RECIPE: &str = "https://github.com/ROMAGroup/SourceControl/blob/main/docs/environment.md#a-tool-that-writes-in-its-own-folder";

/// The words of a message, without what stands around a path in one.
fn words(l: &str) -> impl Iterator<Item = &str> {
    l.split(|c: char| c.is_whitespace() || "'\"`:(),‘’".contains(c))
}

/// What a program says when it knew the address, from `/etc/hosts` for one,
/// and there was no way there.
const CONNECTS: [&str; 3] = [
    "Could not connect to server",
    "Couldn't connect to server",
    "connect ENETUNREACH",
];

fn missing(refused: &[(String, String)], net: bool, said: &str) -> Vec<String> {
    let mut v: Vec<String> = refused
        .iter()
        .take(8)
        .map(|(host, why)| {
            format!(
                "It asked for {host}, which is closed to it ({why}). To open it: `host {host}` in your access file (`sc reach` names it)"
            )
        })
        .collect();
    // A server on this computer that does not answer is no matter of the
    // network's.
    let near = |l: &str| {
        CONNECTS.iter().any(|w| l.contains(w))
            && ["127.", "localhost", "::1"].iter().any(|h| l.contains(h))
    };
    let line = |words: &[&str]| {
        said.lines()
            .rev()
            .find(|l| words.iter().any(|w| l.contains(w)) && !near(l))
            .map(|l| clean_line(l.trim()).chars().take(200).collect::<String>())
    };
    let mut add = |words: &[&str], what: &str| {
        if let Some(l) = line(words) {
            v.push(format!("{what} It said: {l}"));
        }
    };
    add(
        &[
            "docker daemon",
            "docker.sock",
            "podman.sock",
            "containerd.sock",
        ],
        "It asked for containers, which act for your whole account. To let it: `--whole-computer` when the run is started.",
    );
    add(
        &[
            "No usable sandbox",
            "user namespaces",
            "unshare failed",
            "Failed to move to new namespace",
        ],
        "It makes a sandbox of its own, which this one does not allow. To let it: `--whole-computer` when the run is started, or its own switch to go without.",
    );
    add(
        &["Author identity unknown", "dubious ownership in"],
        "It needs your Git settings, which it cannot read. To open them, if they hold no key: `--see ~/.gitconfig` when the run is started.",
    );
    if refused.is_empty() {
        add(
            &[
                "Could not resolve host",
                "Temporary failure in name resolution",
                "Network is unreachable",
                "getaddrinfo ENOTFOUND",
                "getaddrinfo EAI_AGAIN",
                "no such host",
                CONNECTS[0],
                CONNECTS[1],
                CONNECTS[2],
            ],
            if net {
                "It went to the network by itself. Only https to the package registries and the hosts you listed is open, and only through the proxy that HTTPS_PROXY names; a program that ignores it needs `--whole-computer`."
            } else {
                "The network is closed to this run (`web off`). To open the package registries: `web listed` in your access file (`sc reach` names it)."
            },
        );
    }
    v
}

/// The network of one boxed command: https to named hosts.
struct Net {
    path: PathBuf,
    #[cfg(unix)]
    shared: std::sync::Arc<Shared>,
}

/// Longest list of hosts that were asked for and refused.
#[cfg(unix)]
const REFUSED_MAX: usize = 100;
/// Most connections at once.
#[cfg(unix)]
const AT_ONCE: usize = 256;

#[cfg(unix)]
struct Shared {
    out: Outside,
    hosts: Vec<String>,
    no_hosts: Vec<String>,
    refused: std::sync::Mutex<Vec<(String, String)>>,
    open: std::sync::atomic::AtomicUsize,
    over: std::sync::atomic::AtomicBool,
}

#[cfg(unix)]
impl Shared {
    /// Whether the run may reach `host`.
    fn allows(&self, host: &str) -> Result<(), String> {
        let on = |l: &[String]| l.iter().any(|p| host_matches(p, host));
        if on(&self.no_hosts) {
            return Err("it is on your deny-host list".into());
        }
        if on(&self.hosts) {
            return Ok(());
        }
        Err("it is no package registry and you did not list it".into())
    }

    fn serve(&self, mut from: std::os::unix::net::UnixStream) -> io::Result<()> {
        use std::time::Duration;
        from.set_read_timeout(Some(Duration::from_secs(30)))?;
        let head = crate::net::head(&mut from)?;
        let mut w = head.split(' ');
        let (how, to) = (w.next().unwrap_or(""), w.next().unwrap_or(""));
        let mut no = |status: &str, why: &str| {
            let why = clean_line(why);
            let n = why.len() + 1;
            write!(
                from,
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: {n}\r\n\r\n{why}\n"
            )
        };
        if how != "CONNECT" {
            return no(
                "403 Forbidden",
                "SourceControl's sandbox opens https only, not http",
            );
        }
        let Some(host) = to.strip_suffix(":443") else {
            return no(
                "403 Forbidden",
                "SourceControl's sandbox opens port 443 only",
            );
        };
        // Its connection is on record before it is made.
        let (there, sent) = match self.out.tunnel("command", host, &|h| self.allows(h)) {
            Ok(x) => x,
            Err(e) => {
                let host = clean_line(host);
                let why = match self.allows(&host) {
                    Err(w) => w,
                    Ok(()) => e.to_string(),
                };
                let refused = matches!(
                    e,
                    crate::access::AccessError::Net(
                        crate::net::NetError::NotAllowed(_) | crate::net::NetError::Refused(_)
                    )
                );
                let text = format!("SourceControl's sandbox: {host}: {why}");
                if !refused {
                    return no("502 Bad Gateway", &text);
                }
                let mut r = self.refused.lock().expect("no panic holds it");
                if r.len() < REFUSED_MAX && !r.iter().any(|(h, _)| *h == host) {
                    r.push((host, why));
                }
                drop(r);
                return no("403 Forbidden", &text);
            }
        };
        from.set_read_timeout(None)?;
        from.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
        let (mut a, mut b) = (from.try_clone()?, there.try_clone()?);
        let up = std::thread::spawn(move || {
            let _ = io::copy(&mut a, &mut b);
            let _ = b.shutdown(std::net::Shutdown::Write);
        });
        let (mut a, mut b) = (there, from);
        let got = io::copy(&mut a, &mut b).unwrap_or(0);
        let _ = b.shutdown(std::net::Shutdown::Both);
        let _ = a.shutdown(std::net::Shutdown::Both);
        let _ = up.join();
        let _ = self.out.ended(sent, "ok", None, got, None);
        Ok(())
    }
}

/// The rule for hosts is the run's own list; this makes the requests count as
/// an agent's, which are all on record, and says which addresses are closed.
#[cfg_attr(not(unix), allow(dead_code))]
fn limits_of(to: &Reach) -> Access {
    Access {
        deny_ips: to.no_ips.clone(),
        deny_own: to.no_own,
        ..Access::default()
    }
}

impl Net {
    #[cfg(unix)]
    fn open(to: &Reach, whose: For) -> io::Result<Net> {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::Ordering::SeqCst;
        let access = Some(limits_of(to));
        let out = Outside::new(&whose.by, access, whose.run, true).map_err(io::Error::other)?;
        let path = whose.dir.join("net");
        // A socket's address holds about a hundred letters, and a home
        // folder may be longer.
        let dir = std::fs::File::open(whose.dir)?;
        let l = UnixListener::bind(format!("/proc/self/fd/{}/net", dir.as_raw_fd()))?;
        let shared = std::sync::Arc::new(Shared {
            out,
            hosts: to.hosts.clone(),
            no_hosts: to.no_hosts.clone(),
            refused: Default::default(),
            open: Default::default(),
            over: Default::default(),
        });
        let s = shared.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                if s.over.load(SeqCst) {
                    break;
                }
                let Ok(c) = c else {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                };
                if s.open.fetch_add(1, SeqCst) >= AT_ONCE {
                    s.open.fetch_sub(1, SeqCst);
                    continue;
                }
                let s = s.clone();
                std::thread::spawn(move || {
                    let _ = s.serve(c);
                    s.open.fetch_sub(1, SeqCst);
                });
            }
        });
        Ok(Net { path, shared })
    }

    #[cfg(not(unix))]
    fn open(_to: &Reach, _whose: For) -> io::Result<Net> {
        Err(io::Error::other("there is no sandbox here"))
    }

    fn refused(&self) -> Vec<(String, String)> {
        #[cfg(unix)]
        return self
            .shared
            .refused
            .lock()
            .expect("no panic holds it")
            .clone();
        #[cfg(not(unix))]
        vec![]
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            self.shared
                .over
                .store(true, std::sync::atomic::Ordering::SeqCst);
            // Its thread waits for one more.
            if let Some(d) = self.path.parent()
                && let Ok(d) = std::fs::File::open(d)
            {
                use std::os::fd::AsRawFd;
                let at = format!("/proc/self/fd/{}/net", d.as_raw_fd());
                let _ = std::os::unix::net::UnixStream::connect(at);
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Has the system end this program, and what it starts, before the programs of
/// `sc` around the box when memory runs out. It ends the largest first, and of
/// many small ones that is `sc`, with all else that it does. Done in here,
/// before anything starts: from outside, what the box had started by then would
/// keep its place. (And before nobody may look at this program any more, or
/// the file is not ours.)
#[cfg(target_os = "linux")]
fn first_to_go() {
    let at = "/proc/self/oom_score_adj";
    let now = std::fs::read_to_string(at)
        .ok()
        .and_then(|t| t.trim().parse().ok());
    if now.is_some_and(|n: i32| n < 500) {
        let _ = std::fs::write(at, "500");
    }
}

/// What the `sc` in the box does: starts the command that comes over its
/// input, passes its connections on to the socket, and ends as it ends.
/// What is left running then ends with the box.
pub fn inside() -> io::Result<ExitCode> {
    #[cfg(target_os = "linux")]
    first_to_go();
    // The command, which is of the same user, must not reach the socket in
    // here and say that it did not start.
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    // Not through a buffer: what follows is for the program.
    let mut input = own_input()?;
    let mut length = vec![];
    while length.last() != Some(&b'\n') && length.len() < 20 {
        let mut b = [0u8];
        input.read_exact(&mut b)?;
        length.push(b[0]);
    }
    let length = String::from_utf8_lossy(&length).trim().parse::<u64>();
    let mut raw = vec![];
    (&mut input)
        .take(length.map_err(io::Error::other)?)
        .read_to_end(&mut raw)?;
    let o: Order = serde_json::from_slice(&raw).map_err(io::Error::other)?;
    let mut c = match o.program.split_first() {
        None => started::shell(&o.command),
        Some((p, args)) => {
            let mut c = started::program(p);
            c.args(args);
            c
        }
    };
    #[cfg(unix)]
    let options = {
        let was = o.env.iter().find(|(k, _)| k == "JAVA_TOOL_OPTIONS");
        was.map(|(_, v)| v.clone()).unwrap_or_default()
    };
    c.current_dir(&o.folder)
        .env_clear()
        .envs(o.env)
        .stdin(if o.talks {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    #[cfg(unix)]
    if o.net {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = l.local_addr()?.port();
        let at = format!("http://127.0.0.1:{port}");
        c.env("JAVA_TOOL_OPTIONS", java(&options, port));
        for k in ["https_proxy", "http_proxy", "all_proxy"] {
            c.env(k, &at).env(k.to_ascii_uppercase(), &at);
        }
        // The box's own: a test's server, not the computer's.
        for k in ["no_proxy", "NO_PROXY"] {
            c.env(k, "localhost,127.0.0.1,::1");
        }
        std::thread::spawn(move || {
            for a in l.incoming().flatten() {
                std::thread::spawn(move || pass(a));
            }
        });
    }
    #[cfg(unix)]
    let mut line = {
        use std::os::fd::AsFd;
        std::os::unix::net::UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?)
    };
    // Before the command is there, which could end this program first.
    #[cfg(unix)]
    let _ = line.write_all(HERE);
    let child = c.spawn();
    let mut child = match child {
        Ok(c) => {
            #[cfg(unix)]
            line.shutdown(std::net::Shutdown::Write)?;
            c
        }
        Err(e) => {
            let why = match o.program.first() {
                None => format!("the command does not start in {}: {e}", o.folder.display()),
                Some(p) => format!(
                    "{p} does not start in the sandbox, which shows it the project, the system and usual places for tools: {e}"
                ),
            };
            #[cfg(unix)]
            line.write_all(why.as_bytes())?;
            return Err(io::Error::new(e.kind(), why));
        }
    };
    if let Some(mut to) = child.stdin.take() {
        // Its own pipe, not the socket: over that it could say that it was
        // never started.
        std::thread::spawn(move || {
            // As it comes: `io::copy` waits for more before it hands on.
            let mut b = vec![0u8; 64 << 10];
            while let Ok(n @ 1..) = input.read(&mut b) {
                if to.write_all(&b[..n]).is_err() {
                    break;
                }
            }
        });
    }
    let s = child.wait()?;
    #[cfg(unix)]
    if let Some(n) = std::os::unix::process::ExitStatusExt::signal(&s) {
        return Ok(ExitCode::from(128u8.saturating_add(n as u8)));
    }
    Ok(ExitCode::from(s.code().map_or(1, |c| c as u8)))
}

/// This program's input, read as it comes.
#[cfg(unix)]
fn own_input() -> io::Result<std::fs::File> {
    use std::os::fd::AsFd;
    Ok(io::stdin().as_fd().try_clone_to_owned()?.into())
}

#[cfg(not(unix))]
fn own_input() -> io::Result<io::Stdin> {
    Ok(io::stdin())
}

/// Joins a connection in the box with one of the socket's.
#[cfg(unix)]
fn pass(a: std::net::TcpStream) -> io::Result<()> {
    use std::net::Shutdown;
    let b = std::os::unix::net::UnixStream::connect(SOCKET)?;
    let (mut a2, mut b2) = (a.try_clone()?, b.try_clone()?);
    let up = std::thread::spawn(move || {
        let _ = io::copy(&mut a2, &mut b2);
        let _ = b2.shutdown(Shutdown::Write);
    });
    let (mut a, mut b) = (a, b);
    let _ = io::copy(&mut b, &mut a);
    let _ = a.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the runner's service leaves where it has `bwrap` for itself is no
    /// `bwrap` for others.
    #[cfg(unix)]
    #[test]
    fn an_empty_place_is_no_program() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("bwrap");
        for (text, mode, is) in [("", 0o755, false), ("x", 0o444, false), ("x", 0o555, true)] {
            let _ = std::fs::remove_file(&p);
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(is_program(&p), is, "{text:?} {mode:o}");
        }
        assert!(!is_program(d.path()) && !is_program(&d.path().join("none")));
    }

    /// Where the service puts it, where Ubuntu's setting expects it, and where
    /// it is looked for are one place.
    #[test]
    fn the_runners_own_program_has_one_place() {
        for (what, text) in [
            ("service", include_str!("../deploy/sc-runner@.service")),
            ("runner's", include_str!("../deploy/sc-runner.apparmor")),
            ("both", include_str!("../deploy/bwrap.apparmor")),
        ] {
            let mut lines = text.lines().filter(|l| !l.trim_start().starts_with('#'));
            let its = lines.find(|l| l.contains("sc-runner/bwrap")).unwrap();
            let at = format!("{RUNNERS}/bwrap");
            let place = its.split([' ', ':']).any(|w| w == at);
            assert!(place, "{what}: {its}");
        }
    }

    /// A name in `/etc/hosts` needs no looking up, so the words are others.
    /// T467: what is closed to a run is closed to its commands as well.
    #[test]
    fn t467_closed_addresses_are_closed_to_commands() {
        let rules = Access::parse("web listed\ndeny-ip own\ndeny-ip 8.8.4.4\n").unwrap();
        let mut to = Reach::default();
        assert!(!limits_of(&to).deny_own);
        to.open_hosts(&rules);
        let l = limits_of(&to);
        assert!(l.deny_own);
        assert_eq!(l.deny_ips, rules.deny_ips);
    }

    /// T462: what hides a folder stays on, for root as well, and a box can be
    /// made there. Taken off, it is noticed.
    #[cfg(target_os = "linux")]
    #[test]
    fn t462_what_hides_a_folder_cannot_be_taken_off_from_inside() {
        let t = tempfile::tempdir().unwrap();
        let hide = t.path().canonicalize().unwrap();
        let keep = hide.join("runs/7/in");
        std::fs::create_dir_all(&keep).unwrap();
        std::fs::write(hide.join("sign-in"), "x").unwrap();
        for (said, ok) in [
            ("0000000000000000\nruns\n", true),
            ("0000000080000000\nruns\n", true),
            ("0000000000200000\nruns\n", false),
            ("0000000000000000\nruns\nsign-in\n", false),
            ("0000000000000000\n", false),
            ("runs\n", false),
            ("", false),
        ] {
            assert_eq!(covered(said, &hide, &keep), ok, "{said:?}");
        }
        // Some systems allow no box, or none in another one; CI's does.
        let why = cannot().or_else(|| not_apart(&hide, &keep));
        let must = std::env::var_os("SC_TEST_BOX").is_some_and(|v| v == "must");
        if let Some(why) = why {
            assert!(!must && !why.contains("taken off"), "{why}");
            eprintln!("NOT RUN: {why}");
            return;
        }
        // It can write there and nowhere else, where others would find it:
        // not even another `bwrap` for the next one.
        let v = apart(&hide, &keep).unwrap();
        let outside = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let name = outside.path().file_name().unwrap();
        let writes = |at: &Path| {
            let to = at.join(name).join("x");
            let make = "mkdir -p \"${1%/x}\" && : > \"$1\"";
            let mut c = started::program(&v[0]);
            let c = c.args(&v[1..]).args(["sh", "-c", make, "sh"]).arg(&to);
            let ok = c.stderr(Stdio::null()).status().unwrap().success();
            (ok, to.exists())
        };
        assert_eq!(writes(&keep), (true, true));
        for at in ["/usr/bin", "/dev", "/tmp"].map(Path::new) {
            assert!(!writes(at).1, "{}", at.display());
        }
        assert_eq!(writes(outside.path()), (false, false));
    }

    #[test]
    fn t235_a_closed_network_is_named_however_it_is_met() {
        let curl = |host: &str, said: &str| {
            format!("curl: (7) Failed to connect to {host} port 443 after 0 ms: {said}")
        };
        let node = "Error: connect ENETUNREACH 192.0.2.1:443 - Local (0.0.0.0:0)";
        for said in [
            "curl: (6) Could not resolve host: api.example.com".into(),
            curl("api.example.com", "Could not connect to server"),
            curl("api.example.com", "Couldn't connect to server"),
            node.into(),
        ] {
            let closed = missing(&[], false, &said);
            assert!(
                closed.len() == 1 && closed[0].contains("`web off`"),
                "{said}"
            );
            let open = missing(&[], true, &said);
            assert!(open.len() == 1 && open[0].contains("HTTPS_PROXY"), "{said}");
            // The door has said why already.
            let refused = [("api.example.com".into(), "not listed".into())];
            assert_eq!(missing(&refused, true, &said).len(), 1, "{said}");
        }
        for host in ["127.0.0.1", "localhost", "::1"] {
            for net in [true, false] {
                let said = curl(host, "Could not connect to server");
                assert_eq!(missing(&[], net, &said), [""; 0], "{said}");
            }
        }
    }

    #[test]
    fn t235_another_proxy_does_not_count_in_the_box() {
        for n in [
            "NO_PROXY",
            "npm_config_noproxy",
            "YARN_HTTPS_PROXY",
            "Docker_Host",
        ] {
            assert!(gone(n), "{n}");
        }
        for n in ["PROXY_PORT", "NPM_CONFIG_CACHE", "PATH"] {
            assert!(!gone(n), "{n}");
        }
        let was = "-Xmx1g -Dhttps.proxyHost=corp -Dhttps.proxyPort=1 -Dhttp.nonProxyHosts=x -Da=b";
        let s = java(was, 7);
        assert!(
            s.starts_with("-Xmx1g -Da=b -Dhttp.proxyHost=127.0.0.1"),
            "{s}"
        );
        assert!(
            s.contains(" -Dhttps.proxyPort=7 ") && !s.contains("corp"),
            "{s}"
        );
    }
}
