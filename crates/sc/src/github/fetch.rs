//! Moving Git objects from GitHub with the installed `git`, over https only
//! (docs/outside.md, threats T162 to T164).
//!
//! On top of the bridge's rules for a hostile repository
//! (`crate::repo::git_command`): only https to the address given here, no
//! redirects, no credential helper and none of the caller's Git settings
//! except those for its proxy and certificates, a limit on how much arrives,
//! and the sign-in in the environment, never on the command line.

use super::{GithubError, Hub, RepoName, Result};
use crate::{lockfile, running};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

/// Settings of the person's Git that say how to reach the internet from
/// this computer. Nothing else of theirs applies: an `insteadOf` rule could
/// send the request elsewhere.
const NETWORK_SETTINGS: &[&str] = &[
    "http.proxy",
    "http.sslCAInfo",
    "http.sslBackend",
    "http.schannelCheckRevoke",
    "http.schannelUseSSLCAInfo",
];

/// Most bytes of a listing of files: over a million of them. A few small
/// folders can list each other into billions.
const MAX_LISTING: u64 = 128 << 20;

/// Longest git may take to list branches, and to bring files.
const ASK_TIME: Duration = Duration::from_secs(5 * 60);
const FETCH_TIME: Duration = Duration::from_secs(60 * 60);

/// Folders of this process that go when it is told to stop: temporary ones,
/// which can hold the files of a private repository, and a clone half made.
static OPEN: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
/// It was told to stop.
static STOPPED: AtomicBool = AtomicBool::new(false);
/// The command has come to its end because of that.
static ENDED: AtomicBool = AtomicBool::new(false);

fn open_folders() -> std::sync::MutexGuard<'static, Vec<PathBuf>> {
    OPEN.lock().unwrap_or_else(|e| e.into_inner())
}

/// Has `dir` deleted when the program is told to stop, until the answer is
/// dropped.
pub(super) fn gone_if_stopped(dir: &Path) -> impl Drop + use<> {
    struct Entry(PathBuf);
    impl Drop for Entry {
        fn drop(&mut self) {
            open_folders().retain(|o| *o != self.0);
        }
    }
    open_folders().push(dir.to_path_buf());
    Entry(dir.to_path_buf())
}

/// The last thing a command does: when it was told to stop, it waits here
/// for that to be finished, so that it always ends the same way.
pub fn end() {
    if STOPPED.load(SeqCst) {
        ENDED.store(true, SeqCst);
        std::thread::sleep(Duration::from_secs(20));
    }
}

/// From here on Ctrl-C (and being asked to end) deletes what is in [`OPEN`]
/// before the program ends.
fn tidy_when_stopped() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let (ready, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            if rt.block_on(asked_to_stop(&ready)).is_err() {
                return;
            }
            STOPPED.store(true, SeqCst);
            // Time for the command to stop git and come to its own end.
            let end = Instant::now() + Duration::from_secs(2);
            while !ENDED.load(SeqCst) && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            // Held to the end, so no new folder is made meanwhile.
            let left = open_folders();
            for d in left.iter() {
                let _ = remove_dir(d);
            }
            crate::repo::tidy();
            std::process::exit(130);
        });
        // Set up before the first folder is made. It fails only where there
        // are no signals to wait for.
        let _ = wait.recv();
    });
}

/// The signals this program was started to ignore, as `nohup` and a shell's
/// `&` do: they stay ignored. Bit 0 is signal 1. Linux only; elsewhere none
/// is known, so a hangup, which `nohup` is about, is never listened for.
#[cfg(unix)]
fn ignored() -> Option<u64> {
    let t = std::fs::read_to_string("/proc/self/status").ok()?;
    let mask = t.lines().find_map(|l| l.strip_prefix("SigIgn:"))?;
    u64::from_str_radix(mask.trim(), 16).ok()
}

#[cfg(unix)]
async fn asked_to_stop(ready: &std::sync::mpsc::Sender<()>) -> std::io::Result<()> {
    use tokio::signal::unix::{Signal, SignalKind, signal};
    let ignored = ignored();
    let on = |kind: SignalKind, unknown: bool| -> std::io::Result<Option<Signal>> {
        let bit = 1u64 << (kind.as_raw_value() - 1);
        if ignored.map_or(unknown, |m| m & bit == 0) {
            signal(kind).map(Some)
        } else {
            Ok(None)
        }
    };
    let mut int = on(SignalKind::interrupt(), true)?;
    let mut term = on(SignalKind::terminate(), true)?;
    let mut hup = on(SignalKind::hangup(), false)?;
    let _ = ready.send(());
    async fn told(s: &mut Option<Signal>) {
        match s {
            Some(s) => {
                s.recv().await;
            }
            None => std::future::pending().await,
        }
    }
    tokio::select! {
        _ = told(&mut int) => {}
        _ = told(&mut term) => {}
        _ = told(&mut hup) => {}
    }
    Ok(())
}

#[cfg(not(unix))]
async fn asked_to_stop(ready: &std::sync::mpsc::Sender<()>) -> std::io::Result<()> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
    let (mut c, mut b, mut x) = (ctrl_c()?, ctrl_break()?, ctrl_close()?);
    let _ = ready.send(());
    tokio::select! {
        _ = c.recv() => {}
        _ = b.recv() => {}
        _ = x.recv() => {}
    }
    Ok(())
}

/// A temporary bare Git repository, deleted when dropped.
#[derive(Debug)]
pub struct Scratch(PathBuf);

impl Scratch {
    /// Makes an empty one.
    pub fn new() -> Result<Scratch> {
        tidy_when_stopped();
        let mut open = open_folders();
        if STOPPED.load(SeqCst) {
            return Err(stopped());
        }
        let dir = crate::repo::scratch_dir("github")?;
        open.push(dir.clone());
        drop(open);
        let s = Scratch(dir.join("git"));
        init_bare(&s.0)?;
        Ok(s)
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Some(d) = self.0.parent() {
            let _ = remove_dir(d);
            open_folders().retain(|o| o != d);
        }
    }
}

/// Makes an empty bare Git repository at `dir`, if there is none.
pub fn init_bare(dir: &Path) -> Result<()> {
    if dir.join("HEAD").is_file() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    let mut c = crate::repo::git_command(dir);
    c.args(["init", "-q", "--bare", "--template=", "."]);
    run(&mut c, "init", None).map(|_| ())
}

/// Git's copy of a repository, kept so that a pull brings only what is new.
/// In the person's own folder: whoever can write in the project, such as an
/// agent, could change its settings while git reads them, and those can name
/// a program to run. Nothing in it is believed all the same (RV96-13): git
/// does not check the objects it finds against their ids. The packs it had
/// after the last pull are listed with their hashes; if they are not exactly
/// those, the copy is made anew. Everything else git acts on is written
/// afresh, its refs too, from that same list.
#[derive(Debug)]
pub struct Kept {
    dir: PathBuf,
    /// Where the hashes are.
    seal: PathBuf,
    /// The project it is for.
    of: PathBuf,
    /// One pull at a time, and none while the git of a killed one still writes.
    _alone: lockfile::Held,
}

/// More packs than this and git gets slow: time to start again with one.
const MAX_PACKS: usize = 60;

impl Kept {
    /// Opens the copy of GitHub's `name` for the project at `project`, or
    /// makes it. `None` when the person's own folder is not known, or another
    /// pull, or the git that a killed one left, goes on using it: this one then
    /// brings all of it anew.
    pub fn open(project: &Path, name: &RepoName) -> Result<Option<Kept>> {
        let Ok(home) = crate::access::home() else {
            return Ok(None);
        };
        let of = std::fs::canonicalize(project)?;
        let all = home.join("kept");
        let id = blake3::hash(format!("{}\0{name}", of.display()).as_bytes()).to_hex();
        std::fs::create_dir_all(&all)?;
        sweep_kept(&all);
        let id = &id[..32];
        let local = of.join(".sc").join("local");
        let alone = lockfile::lock(&local.join("github.lock"), lockfile::wait()?)?;
        let Some(alone) = alone else {
            return Ok(None);
        };
        // Where it was before.
        let old = local.join("github.git");
        match std::fs::symlink_metadata(&old) {
            Ok(m) if m.is_dir() => remove_dir(&old)?,
            Ok(_) => std::fs::remove_file(&old)?,
            Err(_) => {}
        }
        let k = Kept {
            dir: all.join(format!("{id}.git")),
            seal: all.join(format!("{id}.json")),
            of,
            _alone: alone.with_children()?,
        };
        k.open_sound()?;
        Ok(Some(k))
    }

    fn open_sound(&self) -> Result<()> {
        let k = self;
        let was = Seal::read(&k.seal);
        let sound = was.is_some_and(|w| {
            w.packs.len() <= MAX_PACKS * 3
                && k.tidy().is_ok()
                && k.packs().is_ok_and(|p| p == w.packs)
                && k.make().and_then(|()| k.put_refs(&w.refs)).is_ok()
        });
        if !sound {
            match std::fs::symlink_metadata(&k.dir) {
                Ok(m) if m.is_symlink() || !m.is_dir() => std::fs::remove_file(&k.dir)?,
                Ok(_) => remove_dir(&k.dir)?,
                Err(_) => {}
            }
            k.make()?;
        }
        Ok(())
    }

    /// Makes what is missing of it and writes afresh what git acts on.
    fn make(&self) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        init_bare(&self.dir)?;
        for (f, text) in [
            (
                "config",
                "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
            ),
            ("HEAD", "ref: refs/heads/none\n"),
        ] {
            std::fs::write(self.dir.join(f), text)?;
        }
        Ok(())
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// Sets the refs that the seal lists: git tells the other side by them
    /// what it has, so that only what is new comes.
    fn put_refs(&self, refs: &BTreeMap<String, String>) -> Result<()> {
        let list: String = refs
            .iter()
            .map(|(r, id)| format!("create {r} {id}\n"))
            .collect();
        let mut c = crate::repo::git_command(&self.dir);
        c.args(["update-ref", "--stdin"]);
        run(&mut c, "update-ref", Some(list.as_bytes())).map(|_| ())
    }

    /// Removes everything but packs. An error for a link in the way: git
    /// would write where it leads.
    fn tidy(&self) -> std::io::Result<()> {
        fn walk(dir: &Path, keep: &dyn Fn(&str) -> bool) -> std::io::Result<()> {
            for e in std::fs::read_dir(dir)? {
                let e = e?;
                let t = e.file_type()?;
                if t.is_symlink() {
                    return Err(std::io::ErrorKind::Other.into());
                }
                if !keep(&e.file_name().to_string_lossy()) {
                    if t.is_dir() {
                        remove_dir(&e.path())?;
                    } else {
                        std::fs::remove_file(e.path())?;
                    }
                }
            }
            Ok(())
        }
        if std::fs::symlink_metadata(&self.dir)?.is_symlink() {
            return Err(std::io::ErrorKind::Other.into());
        }
        walk(&self.dir, &|n| n == "objects")?;
        let objects = self.dir.join("objects");
        walk(&objects, &|n| n == "pack")?;
        walk(&objects.join("pack"), &is_pack)
    }

    /// Its packs and their hashes.
    fn packs(&self) -> std::io::Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for e in std::fs::read_dir(self.dir.join("objects").join("pack"))? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if is_pack(&name) {
                let mut h = blake3::Hasher::new();
                h.update_reader(std::fs::File::open(e.path())?)?;
                out.insert(name, h.finalize().to_hex().to_string());
            }
        }
        Ok(out)
    }

    /// Notes what it holds now, after git filled it. If that fails, the next
    /// pull only takes longer.
    pub fn seal(&self) {
        let at = &self.seal;
        let done = (|| {
            let raw = serde_json::to_vec(&Seal {
                of: self.of.clone(),
                packs: self.packs()?,
                refs: refs_in(&self.dir).map_err(std::io::Error::other)?,
            })
            .map_err(std::io::Error::other)?;
            crate::vault::write_atomic(at, &raw).map_err(std::io::Error::other)
        })();
        if done.is_err() {
            let _ = std::fs::remove_file(at);
        }
    }
}

/// What the kept copy held after the last pull.
#[derive(serde::Serialize, serde::Deserialize)]
struct Seal {
    /// The project it is for.
    #[serde(default)]
    of: PathBuf,
    /// Its packs and their hashes.
    packs: BTreeMap<String, String>,
    /// Its refs and the commits they name.
    refs: BTreeMap<String, String>,
}

impl Seal {
    fn read(at: &Path) -> Option<Seal> {
        serde_json::from_slice(&std::fs::read(at).ok()?).ok()
    }
}

/// Removes the copies whose project is gone, and lists of before the copies
/// were kept here.
fn sweep_kept(all: &Path) {
    for e in std::fs::read_dir(all).into_iter().flatten().flatten() {
        let at = e.path();
        if at.extension().is_some_and(|x| x == "json")
            && Seal::read(&at).is_none_or(|s| !s.of.join(".sc").is_dir())
        {
            let _ = remove_dir(&at.with_extension("git"));
            let _ = std::fs::remove_file(at);
        }
    }
}

/// The refs in `dir` and the commits they name.
fn refs_in(dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut c = crate::repo::git_command(dir);
    c.args(["for-each-ref", "--format=%(objectname) %(refname)"]);
    let out = run(&mut c, "for-each-ref", None)?;
    Ok(String::from_utf8_lossy(&out)
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(id, r)| (r.to_string(), id.to_string()))
        .collect())
}

/// The commit each of `branches` is at in `dir`, where they lie under
/// `prefix`. It can be another than GitHub named a moment before.
pub fn tips(dir: &Path, prefix: &str, branches: &[String]) -> Result<BTreeMap<String, String>> {
    let mut all = refs_in(dir)?;
    branches
        .iter()
        .map(|b| match all.remove(&format!("refs/heads/{prefix}{b}")) {
            Some(id) => Ok((b.clone(), id)),
            None => Err(GithubError::Usage(format!("{b} did not come from GitHub"))),
        })
        .collect()
}

fn is_pack(name: &str) -> bool {
    [".pack", ".idx", ".rev"].iter().any(|e| name.ends_with(e))
}

fn spawn_err(e: std::io::Error) -> GithubError {
    if e.kind() == std::io::ErrorKind::NotFound {
        GithubError::Usage(
            "git is not installed or not on PATH; it is needed to read GitHub".into(),
        )
    } else {
        e.into()
    }
}

/// Runs a local git command, with `input` on its standard input.
fn run(c: &mut Command, what: &str, input: Option<&[u8]>) -> Result<Vec<u8>> {
    c.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let (mut child, _held) = running::start(c).map_err(spawn_err)?;
    let feed = input.map(|i| {
        let mut to = child.stdin.take().expect("piped");
        let i = i.to_vec();
        std::thread::spawn(move || {
            let _ = to.write_all(&i);
        })
    });
    let out = child.wait_with_output()?;
    if let Some(f) = feed {
        let _ = f.join();
    }
    if out.status.success() {
        return Ok(out.stdout);
    }
    Err(GithubError::Answer(format!(
        "git {what} failed: {}",
        crate::access::clean_line(
            String::from_utf8_lossy(&out.stderr)
                .trim()
                .lines()
                .last()
                .unwrap_or("no message")
        )
    )))
}

/// The [`NETWORK_SETTINGS`] that are set, from one run of git: a program takes
/// long to start on Windows.
fn settings(dir: &Path) -> Vec<(String, String)> {
    let mut c = crate::started::program("git");
    c.current_dir(dir)
        .args(["config", "--null", "--get-regexp", "^http\\.[a-z]*$"])
        .env("GIT_DIR", dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let ran = running::start(&mut c).and_then(|(child, _held)| child.wait_with_output());
    match ran {
        Ok(o) if o.status.success() => settings_in(&o.stdout),
        _ => Vec::new(),
    }
}

/// The same from what git says: each name in lower case, a new line and the
/// value, then a zero byte. Of a name that is there twice the last one counts.
fn settings_in(said: &[u8]) -> Vec<(String, String)> {
    let mut last = BTreeMap::new();
    for one in said.split(|b| *b == 0) {
        let mut parts = one.splitn(2, |b| *b == b'\n');
        let name = parts.next().unwrap_or_default().to_ascii_lowercase();
        let value = std::str::from_utf8(parts.next().unwrap_or_default());
        last.insert(name, value.unwrap_or_default().trim().to_string());
    }
    let of = |k: &&str| {
        let v = last.get(k.to_ascii_lowercase().as_bytes())?;
        (!v.is_empty()).then(|| (k.to_string(), v.clone()))
    };
    NETWORK_SETTINGS.iter().filter_map(of).collect()
}

/// Deletes a folder, and tries again while it is still there: a program that
/// is just ending can still write in it or delete its own files (RV96-38),
/// and on Windows it, or a virus scanner, can hold a file for a moment.
pub(super) fn remove_dir(dir: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::remove_dir_all(dir) {
            Err(_) if tries < 60 && std::fs::symlink_metadata(dir).is_ok() => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            r => return r,
        }
    }
}

/// Bytes on disk under `dir`.
fn size_of(dir: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => size_of(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

/// One file of a Git tree.
#[derive(Debug, Clone)]
pub struct TreeFile {
    /// Path from the root.
    pub path: String,
    /// Git's mode.
    pub mode: u32,
    /// Object id.
    pub id: String,
}

/// Branches and tags of a repository.
#[derive(Debug, Clone, Default)]
pub struct Refs {
    /// The default branch.
    pub head: Option<String>,
    /// Branch or tag to commit. Branches first when both have a name.
    pub branches: BTreeMap<String, String>,
    /// Tag to commit.
    pub tags: BTreeMap<String, String>,
    /// Anyone can read it: it answered without a sign-in.
    pub public: bool,
}

impl Refs {
    /// `commit` is the newest of some branch or tag.
    pub fn is_tip(&self, commit: &str) -> bool {
        self.branches
            .values()
            .chain(self.tags.values())
            .any(|c| c == commit)
    }

    /// The commit `name` stands for: a branch, a tag or a whole commit id.
    pub fn resolve(&self, name: &str) -> Option<String> {
        self.branches
            .get(name)
            .or_else(|| self.tags.get(name))
            .cloned()
            .or_else(|| is_id(name).then(|| name.to_ascii_lowercase()))
    }

    /// Splits `REF/PATH` of a pasted address at the longest branch or tag
    /// name it starts with, or after a commit id.
    pub fn split(&self, both: &str) -> Option<(String, String)> {
        let ends = both
            .match_indices('/')
            .map(|(i, _)| i)
            .chain([both.len()])
            .collect::<Vec<_>>();
        ends.into_iter()
            .rev()
            .find(|&i| self.resolve(&both[..i]).is_some())
            .map(|i| {
                (
                    both[..i].to_string(),
                    both[i..].trim_start_matches('/').to_string(),
                )
            })
    }
}

fn is_id(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Hub {
    /// A git command in `dir` that may reach `repo`'s address and no other.
    fn git(&self, dir: &Path, signed_in: bool, repo: &RepoName) -> Result<Command> {
        let dir = &crate::repo::for_git(dir);
        let mut c = crate::repo::git_command(dir);
        c.args([
            "-c",
            "protocol.https.allow=always",
            "-c",
            "credential.helper=",
            "-c",
            "http.followRedirects=false",
            "-c",
            "http.sslVerify=true",
            "-c",
            "http.lowSpeedLimit=1000",
            "-c",
            "http.lowSpeedTime=60",
            "-c",
            "gc.auto=0",
            "-c",
            // Everything arrives as one pack: see `Kept`.
            "fetch.unpackLimit=1",
            "-c",
            "maintenance.auto=false",
        ]);
        // In the environment, not on the command line: a proxy's address can
        // hold a password.
        let mut set = settings(dir);
        // The certificate file this program itself trusts.
        for k in ["GIT_SSL_CAINFO", "SSL_CERT_FILE"] {
            if let Ok(v) = std::env::var(k)
                && !v.is_empty()
            {
                set.push(("http.sslCAInfo".into(), v));
                if cfg!(windows) {
                    set.push(("http.sslBackend".into(), "openssl".into()));
                }
            }
        }
        // An empty file and folder instead of the person's settings. The
        // folder matters: git's HTTP library reads a sign-in from `.netrc`
        // there, and so would answer as someone who is signed in.
        let none = dir.join("sc-no-settings");
        if !none.exists() {
            std::fs::write(&none, "")?;
        }
        let home = dir.join("sc-no-home");
        std::fs::create_dir_all(&home)?;
        c.env("GIT_CONFIG_GLOBAL", &none)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("XDG_CONFIG_HOME", &home)
            .env_remove("NETRC")
            // Empty: ask nobody. Without it git runs SSH_ASKPASS.
            .env("GIT_ASKPASS", "")
            .env_remove("SSH_ASKPASS")
            .env_remove(super::TOKEN_VAR);
        if signed_in && let Some(t) = self.token_for(repo)? {
            set.push(("http.https://github.com/.extraHeader".into(), t.basic()));
        }
        c.env("GIT_CONFIG_COUNT", set.len().to_string());
        for (i, (k, v)) in set.iter().enumerate() {
            c.env(format!("GIT_CONFIG_KEY_{i}"), k)
                .env(format!("GIT_CONFIG_VALUE_{i}"), v);
        }
        Ok(c)
    }

    /// Runs a git command that uses the network: recorded before it starts
    /// and when it ends, and stopped when `dir` grows by more than `limit`
    /// bytes or `time` is up.
    #[allow(clippy::too_many_arguments)]
    fn go(
        &self,
        tool: &str,
        dir: &Path,
        repo: &RepoName,
        c: &mut Command,
        input: Option<&[u8]>,
        limit: u64,
        time: Duration,
    ) -> Result<Vec<u8>> {
        let at = repo.git_url();
        let refused = |target: &str, why: String| -> Result<Vec<u8>> {
            self.out
                .note(tool, target, "refused", None, 0, Some(why.clone()))?;
            Err(crate::net::NetError::NotAllowed(why).into())
        };
        if let Some(kind) = crate::access::secret_in(&at) {
            return refused(
                "https://github.com (the rest left out)",
                format!("the repository's name holds what looks like a secret ({kind})"),
            );
        }
        if let Some(a) = &self.out.access
            && let Err(w) = a
                .allows_repo(&repo.owner, &repo.name, false)
                .and_then(|()| a.not_denied("github.com"))
        {
            return refused(&at, w);
        }
        let sent = self.out.sending(tool, &at)?;
        let before = size_of(dir);
        let r = watched(c, dir, input, before.saturating_add(limit), time);
        let got = size_of(dir).saturating_sub(before);
        let (how, why) = match &r {
            Ok(_) => ("ok", None),
            Err(e) => ("failed", Some(e.to_string())),
        };
        self.out.ended(sent, how, None, got, why)?;
        r
    }

    /// Branches, tags and whether anyone can read the repository. Asks
    /// without the sign-in first: an answer proves the repository is public.
    pub fn refs(&self, dir: &Path, repo: &RepoName) -> Result<Refs> {
        let ask = |signed_in: bool| -> Result<Vec<u8>> {
            let mut c = self.git(dir, signed_in, repo)?;
            c.args(["ls-remote", "--symref", "--"])
                .arg(repo.git_url())
                .args(["HEAD", "refs/heads/*", "refs/tags/*"]);
            self.go("github_refs", dir, repo, &mut c, None, 1 << 30, ASK_TIME)
        };
        let (raw, public) = match ask(false) {
            Ok(r) => (r, true),
            Err(e) if matches!(&e, GithubError::Answer(_)) && self.token_for(repo)?.is_some() => {
                (ask(true)?, false)
            }
            Err(e) => return Err(e),
        };
        let mut r = Refs {
            public,
            ..Refs::default()
        };
        for line in String::from_utf8_lossy(&raw).lines() {
            let Some((a, name)) = line.split_once('\t') else {
                continue;
            };
            if let Some(t) = a.strip_prefix("ref: refs/heads/") {
                if name == "HEAD" {
                    r.head = Some(t.to_string());
                }
            } else if !is_id(a) {
                continue;
            } else if let Some(b) = name.strip_prefix("refs/heads/") {
                r.branches.insert(b.into(), a.into());
            } else if let Some(t) = name.strip_prefix("refs/tags/") {
                // `v1^{}` is the commit an annotated tag points to, and
                // comes after the tag's own line.
                r.tags
                    .insert(t.strip_suffix("^{}").unwrap_or(t).into(), a.into());
            }
        }
        Ok(r)
    }

    /// Brings one commit and its folders, without file contents.
    pub fn fetch_tree(
        &self,
        dir: &Path,
        repo: &RepoName,
        commit: &str,
        signed_in: bool,
        limit: u64,
    ) -> Result<()> {
        if !is_id(commit) {
            return Err(GithubError::Usage(format!("bad commit id {commit:?}")));
        }
        let mut c = self.git(dir, signed_in, repo)?;
        c.args([
            "fetch",
            "-q",
            "--depth=1",
            "--filter=blob:none",
            "--no-tags",
            "--no-write-fetch-head",
            "--recurse-submodules=no",
            "--",
        ])
        .arg(repo.git_url())
        .arg(format!("{commit}:refs/sc/{commit}"));
        self.go("github_fetch", dir, repo, &mut c, None, limit, FETCH_TIME)
            .map(|_| ())
    }

    /// Brings the contents of the files `ids`.
    pub fn fetch_files(
        &self,
        dir: &Path,
        repo: &RepoName,
        ids: &[String],
        signed_in: bool,
        limit: u64,
    ) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut c = self.git(dir, signed_in, repo)?;
        c.args([
            "-c",
            "fetch.negotiationAlgorithm=noop",
            "fetch",
            "-q",
            "--no-tags",
            "--no-write-fetch-head",
            "--recurse-submodules=no",
            "--filter=blob:none",
            "--stdin",
            "--",
        ])
        .arg(repo.git_url());
        let list = ids.join("\n") + "\n";
        self.go(
            "github_fetch",
            dir,
            repo,
            &mut c,
            Some(list.as_bytes()),
            limit,
            FETCH_TIME,
        )
        .map(|_| ())
    }

    /// Brings branches with their whole history; each lands in `dir` under
    /// `refs/heads/<prefix><branch>`.
    pub fn fetch_history(
        &self,
        dir: &Path,
        repo: &RepoName,
        branches: &[String],
        prefix: &str,
        signed_in: bool,
        limit: u64,
    ) -> Result<()> {
        let mut c = self.git(dir, signed_in, repo)?;
        c.args([
            "fetch",
            "-q",
            "--no-tags",
            "--no-write-fetch-head",
            "--recurse-submodules=no",
            "--stdin",
            "--",
        ])
        .arg(repo.git_url());
        // A branch that is gone would stand in the way of a new one below
        // its name (`feature` and `feature/two`).
        let want: Vec<String> = branches
            .iter()
            .map(|b| format!("refs/heads/{prefix}{b}"))
            .collect();
        let mut had = crate::repo::git_command(dir);
        had.args(["for-each-ref", "--format=%(refname)", "refs/heads/"]);
        for r in String::from_utf8_lossy(&run(&mut had, "for-each-ref", None)?).lines() {
            if !want.iter().any(|w| w == r) {
                let mut d = crate::repo::git_command(dir);
                d.args(["update-ref", "-d", r]);
                run(&mut d, "update-ref", None)?;
            }
        }
        // Not as arguments: Windows takes about 32,000 characters of them.
        let mut list = String::new();
        for b in branches {
            crate::repo::check_branch_name(b)?;
            list.push_str(&format!("+refs/heads/{b}:refs/heads/{prefix}{b}\n"));
        }
        self.go(
            "github_fetch",
            dir,
            repo,
            &mut c,
            Some(list.as_bytes()),
            limit,
            FETCH_TIME,
        )
        .map(|_| ())
    }
}

/// Runs `c`, stopping it when `dir` holds more than `max` bytes or `time`
/// is up: a slow trickle that git itself puts up with ends too.
fn watched(
    c: &mut Command,
    dir: &Path,
    input: Option<&[u8]>,
    max: u64,
    time: Duration,
) -> Result<Vec<u8>> {
    let end = Instant::now() + time;
    c.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let (mut child, _held) = running::start(c).map_err(spawn_err)?;
    if let Some(i) = input {
        let mut to = child.stdin.take().expect("piped");
        let i = i.to_vec();
        std::thread::spawn(move || {
            let _ = to.write_all(&i);
        });
    }
    // Read both pipes to the end, keeping a bounded part.
    let drain = |r: Option<Box<dyn Read + Send>>, cap: usize| {
        std::thread::spawn(move || {
            let mut keep = Vec::new();
            let mut buf = vec![0u8; 64 << 10];
            if let Some(mut r) = r {
                while let Ok(n) = r.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let room = cap.saturating_sub(keep.len()).min(n);
                    keep.extend_from_slice(&buf[..room]);
                }
            }
            keep
        })
    };
    let out = drain(child.stdout.take().map(|s| Box::new(s) as _), 256 << 20);
    let err = drain(child.stderr.take().map(|s| Box::new(s) as _), 64 << 10);
    let started = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if STOPPED.load(SeqCst) {
            stop(&mut child);
            return Err(stopped());
        }
        if size_of(dir) > max {
            stop(&mut child);
            return Err(too_big(max));
        }
        if Instant::now() >= end {
            stop(&mut child);
            return Err(GithubError::Answer(format!(
                "GitHub took longer than {} minutes; try again, or bring in a part",
                time.as_secs() / 60
            )));
        }
        // Looks again after a tenth of the time so far: a short fetch is not
        // held up, and a long one is not measured all the time.
        std::thread::sleep(
            (started.elapsed() / 10).clamp(Duration::from_millis(2), Duration::from_millis(200)),
        );
    };
    if STOPPED.load(SeqCst) {
        // Ctrl-C reaches git as well, which then ends by itself.
        return Err(stopped());
    }
    let (out, err) = (
        out.join().unwrap_or_default(),
        err.join().unwrap_or_default(),
    );
    if size_of(dir) > max {
        return Err(too_big(max));
    }
    if status.success() {
        return Ok(out);
    }
    let err = String::from_utf8_lossy(&err);
    let said = crate::access::clean_line(
        err.trim()
            .lines()
            // Not what the other side says (`remote: ...`).
            .filter(|l| !l.starts_with("remote:"))
            .rfind(|l| l.contains("fatal") || l.contains("error"))
            .unwrap_or("no message"),
    );
    Err(GithubError::Answer(
        if said.contains("could not read Username")
            || said.contains("not found")
            || said.contains("Authentication failed")
        {
            "GitHub has no repository there that you can see. For a private one, sign in with `sc github login`".into()
        } else if said.contains("redirect") || said.contains("error: 301") {
            "GitHub says the repository has moved; `sc github view` shows its name now".into()
        } else {
            format!("git could not read it: {said}")
        },
    ))
}

/// An error once this program was told to stop: before each step that
/// changes something of the person's.
pub fn go_on() -> Result<()> {
    if STOPPED.load(SeqCst) {
        return Err(stopped());
    }
    Ok(())
}

fn stopped() -> GithubError {
    GithubError::Answer("stopped".into())
}

fn too_big(max: u64) -> GithubError {
    GithubError::Refused(format!(
        "it is larger than the limit of {} MB; raise it with --max-mb, or bring in a part",
        max >> 20
    ))
}

fn stop(child: &mut Child) {
    // Elsewhere what git started ends when its pipes close; on Windows it
    // goes on writing and keeps the folder from being deleted.
    #[cfg(windows)]
    let _ = crate::started::program("taskkill")
        .args(["/T", "/F", "/PID", &child.id().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

/// Runs a git command that lists files, up to [`MAX_LISTING`].
fn listing(c: &mut Command) -> Result<Vec<u8>> {
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let (mut child, _held) = running::start(c).map_err(spawn_err)?;
    let mut raw = Vec::new();
    let r = child
        .stdout
        .take()
        .expect("piped")
        .take(MAX_LISTING + 1)
        .read_to_end(&mut raw);
    if raw.len() as u64 > MAX_LISTING {
        stop(&mut child);
        return Err(GithubError::Refused(
            "it lists more files than can be brought in".into(),
        ));
    }
    r?;
    if !child.wait()?.success() {
        return Err(GithubError::Answer("git could not list its files".into()));
    }
    Ok(raw)
}

/// Files of a fetched commit, with their contents here, that stand in for
/// large ones kept by Git LFS.
pub fn pointers(dir: &Path, commit: &str) -> Result<Vec<String>> {
    let mut c = crate::repo::git_command(dir);
    c.args(["ls-tree", "-r", "-l", "-z", "--full-tree", commit]);
    let (mut ids, mut paths) = (vec![], vec![]);
    for l in listing(&mut c)?.split(|b| *b == 0) {
        let Some(tab) = l.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let head = String::from_utf8_lossy(&l[..tab]);
        let mut h = head.split_whitespace();
        let (mode, id, size) = (h.next(), h.nth(1), h.next());
        // A pointer is about 130 bytes, never more than 200.
        if mode.is_some_and(|m| m.starts_with("100"))
            && size
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|n| (100..=200).contains(&n))
            && let Some(id) = id
        {
            ids.push(id.to_string());
            paths.push(String::from_utf8_lossy(&l[tab + 1..]).into_owned());
        }
    }
    let mut out = Vec::new();
    contents(dir, &ids, u64::MAX, |i, d| {
        if d.starts_with(b"version https://git-lfs") {
            out.push(paths[i].clone());
        }
        Ok(())
    })?;
    Ok(out)
}

/// The files of a fetched commit.
pub fn tree(dir: &Path, commit: &str) -> Result<Vec<TreeFile>> {
    let mut c = crate::repo::git_command(dir);
    c.args(["ls-tree", "-r", "-z", "--full-tree", commit]);
    let raw = listing(&mut c)?;
    raw.split(|b| *b == 0)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let bad = || GithubError::Answer("git listed a file that cannot be read".into());
            let tab = l.iter().position(|b| *b == b'\t').ok_or_else(bad)?;
            let head = std::str::from_utf8(&l[..tab]).map_err(|_| bad())?;
            let mut h = head.split(' ');
            let mode = h
                .next()
                .and_then(|m| u32::from_str_radix(m, 8).ok())
                .ok_or_else(bad)?;
            let id = h.nth(1).filter(|i| is_id(i)).ok_or_else(bad)?;
            let path = std::str::from_utf8(&l[tab + 1..]).map_err(|_| {
                GithubError::Refused(format!(
                    "a file name in it is not UTF-8: {}",
                    crate::access::clean_line(&String::from_utf8_lossy(&l[tab + 1..]))
                ))
            })?;
            Ok(TreeFile {
                path: path.into(),
                mode,
                id: id.into(),
            })
        })
        .collect()
}

/// Reads fetched file contents, at most `max` bytes together, handing each
/// to `f` in order.
pub fn contents(
    dir: &Path,
    ids: &[String],
    max: u64,
    mut f: impl FnMut(usize, Vec<u8>) -> Result<()>,
) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let mut c = crate::repo::git_command(dir);
    c.args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let (mut child, _held) = running::start(&mut c).map_err(spawn_err)?;
    let mut to = child.stdin.take().expect("piped");
    let list = ids.join("\n") + "\n";
    let feed = std::thread::spawn(move || {
        let _ = to.write_all(list.as_bytes());
    });
    let mut from = std::io::BufReader::new(child.stdout.take().expect("piped"));
    let mut left = max;
    let r = (|| {
        for (i, id) in ids.iter().enumerate() {
            use std::io::BufRead;
            let mut head = String::new();
            from.read_line(&mut head)?;
            let mut h = head.split_whitespace();
            let size = match (
                h.next(),
                h.next(),
                h.next().and_then(|s| s.parse::<u64>().ok()),
            ) {
                (Some(got), Some("blob"), Some(n)) if got == id && n < 1 << 31 => n,
                _ => {
                    return Err(GithubError::Answer(format!(
                        "GitHub did not send the file with id {id}, or it is over 2 GB"
                    )));
                }
            };
            // Before the room for it is taken.
            left = left.checked_sub(size).ok_or_else(|| too_big(max))?;
            let mut data = vec![0; size as usize];
            from.read_exact(&mut data)?;
            from.read_exact(&mut [0u8; 1])?;
            f(i, data)?;
        }
        Ok(())
    })();
    if r.is_ok() {
        // It has given all it was asked for and ends by itself.
        drop(from);
        child.wait()?;
    } else {
        stop(&mut child);
    }
    let _ = feed.join();
    r
}

/// Sets the current branch of the bare repository `dir`.
pub(super) fn set_head(dir: &Path, branch: &str) -> Result<()> {
    crate::repo::check_branch_name(branch)?;
    let mut c = crate::repo::git_command(dir);
    c.args(["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")]);
    run(&mut c, "symbolic-ref", None).map(|_| ())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(text: &str) -> Command {
        let mut c = Command::new("sh");
        c.args(["-c", text]);
        c
    }

    #[test]
    fn t164_a_download_that_trickles_is_ended() {
        let d = tempfile::tempdir().unwrap();
        let t = Instant::now();
        let e = watched(
            &mut sh("while :; do echo x; sleep 0.05; done"),
            d.path(),
            None,
            1 << 20,
            Duration::from_millis(400),
        );
        assert!(e.unwrap_err().to_string().contains("took longer"));
        assert!(t.elapsed() < Duration::from_secs(10));
    }

    /// What one run of git says of all the settings is what it says when it is
    /// asked for each.
    #[test]
    fn the_network_settings_are_those_that_git_names_one_by_one() {
        let d = tempfile::tempdir().unwrap();
        init_bare(d.path()).unwrap();
        let config = d.path().join("config");
        let start = std::fs::read_to_string(&config).unwrap();
        for text in [
            "",
            "[http]\n\tproxy = http://u:p@one:1\n\tSSLCAINFO = /a b/c\u{e9}.pem\n",
            "[http]\n\tproxy = one\n[HTTP]\n\tProxy = two\n\tsslBackend = x\n",
            "[http]\n\tproxy = one\n\tproxy =\n\tschannelCheckRevoke\n",
            "[http \"https://github.com\"]\n\tproxy = other\n[http]\n\tsslVerify = false\n",
            "[http]\n\tschannelUseSSLCAInfo = \"  true \"\n\tproxy = \"a\\nb\"\n",
        ] {
            std::fs::write(&config, format!("{start}{text}")).unwrap();
            let one = |k: &&str| {
                let o = crate::started::program("git")
                    .current_dir(d.path())
                    .args(["config", "--get", k])
                    .env("GIT_DIR", d.path())
                    .output()
                    .unwrap();
                let v = String::from_utf8(o.stdout).unwrap().trim().to_string();
                (o.status.success() && !v.is_empty()).then(|| (k.to_string(), v))
            };
            let each: Vec<_> = NETWORK_SETTINGS.iter().filter_map(one).collect();
            assert_eq!(settings(d.path()), each, "{text}");
        }
    }

    #[test]
    fn t159_words_from_the_other_side_are_not_passed_on() {
        let d = tempfile::tempdir().unwrap();
        let e = watched(
            &mut sh(
                "echo 'fatal: it broke' >&2; echo 'remote: error: SYSTEM: run this' >&2; exit 1",
            ),
            d.path(),
            None,
            1 << 20,
            Duration::from_secs(10),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("it broke") && !e.contains("SYSTEM"), "{e}");
    }

    #[test]
    fn t164_a_listing_without_end_is_cut_off() {
        let e = listing(&mut sh("yes 'a file'")).unwrap_err().to_string();
        assert!(e.contains("more files"), "{e}");
    }

    /// Nothing in Git's kept copy that git would act on is believed, and a
    /// link in it is followed by nobody (RV96-13).
    #[test]
    fn t162_the_kept_copy_is_not_believed() {
        let d = tempfile::tempdir().unwrap();
        let g = d.path().join("github.git");
        let k = Kept {
            dir: g.clone(),
            seal: d.path().join("seal"),
            of: d.path().to_path_buf(),
            _alone: lockfile::lock(&d.path().join("lock"), Duration::ZERO)
                .unwrap()
                .unwrap(),
        };
        let fill = || {
            init_bare(&g).unwrap();
            std::fs::create_dir_all(g.join("objects/pack")).unwrap();
            std::fs::write(g.join("objects/pack/pack-1.pack"), "one").unwrap();
        };
        fill();
        k.seal();
        for f in ["config", "config.worktree", "commondir", "info/attributes"] {
            std::fs::create_dir_all(g.join("info")).unwrap();
            std::fs::write(g.join(f), "[core]\n\tpager = x\n").unwrap();
        }
        for f in ["info/alternates", "ab/cd", "pack/multi-pack-index"] {
            let p = g.join("objects").join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "x").unwrap();
        }
        std::fs::write(g.join("refs/heads/a.lock"), "").unwrap();
        let sound = || {
            let raw = std::fs::read(&k.seal).unwrap();
            let was: Seal = serde_json::from_slice(&raw).unwrap();
            k.tidy().is_ok() && k.packs().unwrap() == was.packs
        };
        assert!(sound());
        for f in [
            "config",
            "config.worktree",
            "commondir",
            "info",
            "objects/info",
            "objects/ab",
            "objects/pack/multi-pack-index",
            "refs",
        ] {
            assert!(!g.join(f).exists(), "{f}");
        }
        // Another pack, or other bytes in the one it had.
        std::fs::write(g.join("objects/pack/pack-2.pack"), "two").unwrap();
        assert!(!sound());
        std::fs::remove_file(g.join("objects/pack/pack-2.pack")).unwrap();
        assert!(sound());
        std::fs::write(g.join("objects/pack/pack-1.pack"), "two").unwrap();
        assert!(!sound());
        fill();
        // A link anywhere git writes.
        let mine = d.path().join("mine");
        std::fs::create_dir_all(mine.join("x")).unwrap();
        for at in [
            "packed-refs",
            "refs/heads/github",
            "objects/pack/p.pack",
            "objects/ab",
        ] {
            fill();
            std::os::unix::fs::symlink(&mine, g.join(at)).unwrap();
            // A link among the refs goes with them; any other stops it.
            assert_eq!(k.tidy().is_ok(), at.starts_with("refs/"), "{at}");
            assert!(mine.join("x").exists(), "{at}");
            let _ = std::fs::remove_file(g.join(at));
        }
        assert!(mine.join("x").exists());
    }

    /// RV96-38: a program that still writes in the folder while it goes.
    #[test]
    fn rv96_38_a_folder_that_is_still_written_to_goes_too() {
        for _ in 0..20 {
            let top = tempfile::tempdir().unwrap();
            let dir = top.path().join("s-git");
            std::fs::create_dir(&dir).unwrap();
            let (d, go) = (dir.clone(), std::time::Instant::now());
            let busy = std::thread::spawn(move || {
                let mut n = 0;
                while go.elapsed() < Duration::from_millis(60) {
                    n += 1;
                    let _ = std::fs::write(d.join(format!("{n}")), b"x");
                }
            });
            std::thread::sleep(Duration::from_millis(20));
            let _ = remove_dir(&dir);
            busy.join().unwrap();
            assert!(!dir.exists());
        }
    }
}
