//! Commands run for a project: builds, tests and whatever else a person or
//! an agent starts (docs/environment.md, T192, T194 to T196).
//!
//! Each command is a **job** with a record and a log in the person's own
//! folder, so a person can watch what an agent runs, and an agent can look
//! at a build a person started:
//!
//! | In `~/.sc/jobs/<id>/` | What |
//! |---|---|
//! | `job.json` | What was run, for whom, and how it ended |
//! | `output.log` | All it printed, with the values of secrets hidden |
//! | `made.json` | What Cargo printed for the debugger, which the log leaves out |
//! | `lock` | Held for as long as someone watches over it |
//! | `stop` | Asks whoever watches over it to end it |
//!
//! A job started in the background is watched over by a second `sc`, so it
//! goes on when whoever started it is gone, and ends with its agent's run.
//!
//! A command ends with all it started: when it is done, stopped, or out of
//! time, and also when the `sc` that watches over it is stopped by force
//! (T177: a [`Guard`] notices).

use crate::access::{self, AccessError};
use crate::boxed;
use crate::env::{self, EnvError, Local, Project, Vars};
use crate::hide::{Hide, Stream};
use crate::repo::By;
use crate::running::{Guard, JOB_MARK, MARK, Running, outliving};
use crate::started;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DIR: &str = "jobs";
/// The log holds this much from the start...
const LOG_MAX: u64 = 128 << 20;
/// ...and this much from the end, where the reason for a failure is.
const LOG_END: usize = 4 << 20;
/// Most finished jobs kept.
const KEPT: usize = 500;
const RECORD_MAX: u64 = 4 << 20;
/// Most a command that is over can have printed that was not read yet.
const STILL_THERE: usize = 16 << 20;
/// How long the program that watches over a job may take to start.
const STARTS_MS: u64 = 20_000;
/// Longest command.
const COMMAND_MAX: usize = 32 << 10;

/// What is wrong with a job.
#[derive(Debug, thiserror::Error)]
pub enum JobError {
    /// Something to fix.
    #[error("{0}")]
    Usage(String),
    /// The project's environment.
    #[error(transparent)]
    Env(#[from] EnvError),
    /// The person's own folder.
    #[error(transparent)]
    Access(#[from] AccessError),
    /// Files or programs.
    #[error(transparent)]
    Io(#[from] io::Error),
}

type Result<T> = std::result::Result<T, JobError>;

fn usage<T>(m: impl Into<String>) -> Result<T> {
    Err(JobError::Usage(m.into()))
}

/// How a job stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Still going.
    Running,
    /// It ended well.
    Passed,
    /// It ended with an error.
    Failed,
    /// Someone stopped it, or whoever watched over it is gone.
    Stopped,
    /// It took too long.
    TimedOut,
}

/// One command that was run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    /// Its id.
    pub id: String,
    /// `build`, `test`, another task's name, or `run`.
    pub name: String,
    /// The command.
    pub command: String,
    /// The project it is for.
    pub root: PathBuf,
    /// The copy of the project it works in.
    pub work: PathBuf,
    /// The folder it was started in, from the top of that copy.
    #[serde(default)]
    pub folder: String,
    /// The agent's run it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    /// The person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// The agent, when one started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Unix milliseconds.
    pub started: u64,
    /// Unix milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<u64>,
    /// How it stands.
    pub state: State,
    /// The code it ended with; minus the signal's number when one ended it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<i32>,
    /// Why it could not start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// What it asked for that its sandbox does not give, and how a person
    /// can allow it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    /// How often the value of a secret was hidden in what it printed.
    #[serde(default)]
    pub hidden: u64,
    /// Longest it may take, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<f64>,
}

impl Job {
    /// How long it took, or has taken so far.
    pub fn took(&self) -> Duration {
        Duration::from_millis(
            self.ended
                .unwrap_or_else(now_ms)
                .saturating_sub(self.started),
        )
    }
}

/// What to run.
#[derive(Debug, Clone, Default)]
pub struct Spec {
    /// Its name.
    pub name: String,
    /// The command, for the system's shell.
    pub command: String,
    /// The project whose environment it gets.
    pub root: PathBuf,
    /// The copy to work in (the project itself, or an agent's).
    pub work: PathBuf,
    /// The folder to start in, from the top of the copy.
    pub folder: String,
    /// More variables, for this command only.
    pub env: BTreeMap<String, String>,
    /// Who.
    pub by: By,
    /// The agent's run.
    pub run: Option<String>,
    /// The variables to start from, in a file, in place of this program's.
    pub base: Option<PathBuf>,
    /// The file with what it may reach, for an agent's: it runs in a sandbox
    /// that keeps it to that, or not at all.
    pub limits: Option<PathBuf>,
    /// Longest it may take.
    pub limit: Option<Duration>,
    /// It may read this program's own input ([`run`] only). Never for a
    /// server that is spoken to over that.
    pub typed: bool,
    /// What Cargo prints for a program (`--message-format=json...`) goes to
    /// [`made_path`], and not among what people read.
    pub cargo: bool,
}

/// What only the program that watches over a job needs to know. Deleted
/// once it was read: the variables may hold anything.
#[derive(Serialize, Deserialize)]
struct Extra {
    /// As it was given; the record has it with secrets hidden.
    command: String,
    env: BTreeMap<String, String>,
    base: Option<PathBuf>,
    limits: Option<PathBuf>,
    cargo: bool,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn good_id(id: &str) -> bool {
    (15..=80).contains(&id.len())
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
}

fn jobs_dir() -> Result<PathBuf> {
    Ok(access::home()?.join(DIR))
}

fn dir_of(id: &str) -> Result<PathBuf> {
    if !good_id(id) {
        return usage(format!(
            "{:?} is not the id of a job",
            access::clean_line(id)
        ));
    }
    Ok(jobs_dir()?.join(id))
}

fn save(j: &Job) -> Result<()> {
    let raw = serde_json::to_vec_pretty(j).map_err(io::Error::other)?;
    env::write_private(&dir_of(&j.id)?.join("job.json"), &raw)?;
    Ok(())
}

/// A record's text. In a run's folder anything may be in its place, and a pipe
/// would never end.
fn record(p: &Path) -> io::Result<Vec<u8>> {
    let mut v = vec![];
    let f = crate::policy::open_plain(p)?;
    f.take(RECORD_MAX).read_to_end(&mut v)?;
    Ok(v)
}

fn load(id: &str) -> Result<Job> {
    match record(&dir_of(id)?.join("job.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            usage(format!("there is no job called {id}"))
        }
        Err(e) => Err(e.into()),
        Ok(v) => serde_json::from_slice(&v)
            .or_else(|e| usage(format!("the record of job {id} is damaged: {e}"))),
    }
}

/// The job `id` as it stands now.
pub fn read(id: &str) -> Result<Job> {
    let mut j = load(id)?;
    let d = dir_of(id)?;
    // One that was just started waits for the program that watches over it.
    let starting =
        |j: &Job| d.join("extra.json").exists() && now_ms().saturating_sub(j.started) < STARTS_MS;
    if j.state == State::Running
        && !starting(&j)
        && let Ok(f) = crate::policy::open_plain(&d.join("lock"))
        && f.try_lock_shared().is_ok()
    {
        // It may have ended between the two.
        j = load(id)?;
        if j.state == State::Running {
            j.state = State::Stopped;
        }
    }
    Ok(j)
}

/// Jobs, newest first: of the project at `root` (its agents' too), or all.
pub fn list(root: Option<&Path>, limit: usize) -> Result<Vec<Job>> {
    let mut ids = ids()?;
    ids.reverse();
    Ok(ids
        .iter()
        .filter_map(|(_, id)| read(id).ok())
        .filter(|j| root.is_none_or(|r| j.root == r))
        .take(limit)
        .collect())
}

/// Every job's time and id, oldest first.
fn ids() -> Result<Vec<(String, String)>> {
    let rd = match fs::read_dir(jobs_dir()?) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    let mut v: Vec<(String, String)> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|id| good_id(id))
        .filter_map(|id| {
            let mut p = id.rsplit('-');
            p.next()?;
            Some((p.next()?.to_string(), id.clone()))
        })
        .collect();
    v.sort();
    Ok(v)
}

/// Deletes the oldest finished jobs over [`KEPT`].
fn tidy() {
    let Ok(v) = ids() else { return };
    // Not on every start: each look costs a file.
    if v.len() < KEPT + KEPT / 10 {
        return;
    }
    for (_, id) in &v[..v.len() - KEPT] {
        if read(id).is_ok_and(|j| j.state != State::Running)
            && let Ok(d) = dir_of(id)
        {
            let _ = fs::remove_dir_all(d);
        }
    }
}

/// Writes down a new job, held by the lock that comes with it.
fn new(s: &Spec) -> Result<Job> {
    if s.command.trim().is_empty() {
        return usage("say which command to run");
    }
    if s.command.len() > COMMAND_MAX || s.command.contains('\0') {
        return usage("that command is too long; put it in a script");
    }
    let name = if s.name.is_empty() { "run" } else { &s.name };
    if !env::task_name(name) {
        return usage(format!("{name:?} cannot name a job"));
    }
    if let Some(k) = s
        .env
        .keys()
        .find(|k| env::own_variable(k) || k.contains(['=', '\0']))
    {
        return usage(format!("{k:?} cannot be set for a command"));
    }
    env::private_dir(&jobs_dir()?)?;
    tidy();
    // To the millisecond, so that ids sort by when they began.
    let ms = now_ms();
    let time: String = crate::repo::utc_time(ms / 1000)
        .chars()
        .filter(char::is_ascii_digit)
        .take(12)
        .collect();
    let time = format!("{time}{:05}", ms % 60_000);
    let (id, d) = loop {
        let mut salt = [0u8; 4];
        getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
        let id = format!("{name}-{time}-{}", crate::crypto::hex(&salt));
        let d = dir_of(&id)?;
        match crate::repo::owner_dir(&d) {
            Ok(()) => break (id, d),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    };
    if s.limits.is_some()
        && let Some(why) = boxed::cannot()
    {
        return usage(boxed::no_box(&why));
    }
    let l = Local::load(&s.root)?;
    let more: Vec<(OsString, OsString)> = s
        .env
        .iter()
        .map(|(k, v)| (k.into(), v.into()))
        .chain(std::env::vars_os())
        .collect();
    let mut hide = env::hidden(&l, &more);
    if let Some(b) = &s.base {
        hide.extend(Base::read(b)?.secret());
    }
    let hide = Hide::new(hide.iter().map(|(k, x)| (k.as_str(), x.as_str())));
    let j = Job {
        id,
        name: name.into(),
        command: hide.text(&s.command),
        root: fs::canonicalize(&s.root)?,
        work: s.work.clone(),
        folder: s.folder.clone(),
        run: s.run.clone(),
        person: s.by.person.clone(),
        agent: s.by.agent.clone(),
        started: ms,
        ended: None,
        state: State::Running,
        exit: None,
        why: None,
        missing: vec![],
        hidden: 0,
        limit: s.limit.map(|l| l.as_secs_f64()),
    };
    env::write_private(&d.join("output.log"), b"")?;
    env::write_private(&d.join("lock"), b"")?;
    let extra = Extra {
        command: s.command.clone(),
        env: s.env.clone(),
        base: s.base.clone(),
        limits: s.limits.clone(),
        cargo: s.cargo,
    };
    if s.cargo {
        env::write_private(&d.join("made.json"), b"")?;
    }
    let raw = serde_json::to_vec(&extra).map_err(io::Error::other)?;
    env::write_private(&d.join("extra.json"), &raw)?;
    Ok(j)
}

fn hide_of(l: &Local, more: &[(OsString, OsString)]) -> Hide {
    let v = env::hidden(l, more);
    Hide::new(v.iter().map(|(k, x)| (k.as_str(), x.as_str())))
}

/// Runs `s` here and now, to its end. `show` hears what it prints, with
/// secrets hidden.
pub fn run(s: &Spec, colour: bool, show: &mut dyn FnMut(&[u8])) -> Result<Job> {
    let mut j = new(s)?;
    watch(&mut j, Some((colour, show)), s.typed)?;
    Ok(j)
}

/// Starts `s` in the background and gives its record at once.
pub fn start(s: &Spec) -> Result<Job> {
    let j = new(s)?;
    save(&j)?;
    let d = dir_of(&j.id)?;
    let mut c = started::program(std::env::current_exe()?);
    c.args(["jobs", "watch-over", &j.id])
        .current_dir(&d)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = outliving(&mut c)?;
    // Until it has the lock, nobody could tell the job from a dead one.
    let until = Instant::now() + Duration::from_millis(STARTS_MS);
    while d.join("extra.json").exists() {
        if child.try_wait()?.is_some() || Instant::now() > until {
            let mut j = j;
            j.state = State::Failed;
            j.why = Some("the program that watches over it did not start".into());
            let _ = child.kill();
            save(&j)?;
            return Ok(j);
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    std::thread::spawn(move || child.wait());
    read(&j.id)
}

/// What the second `sc` does for a job in the background.
pub fn watch_over(id: &str) -> Result<()> {
    let mut j = load(id)?;
    watch(&mut j, None, false)
}

/// What the second `sc` of a command does ([`Guard`]).
pub fn stand_guard(id: &str) {
    if good_id(id) {
        crate::running::stand_guard(JOB_MARK, id, io::stdin());
    }
}

/// Variables for commands to start from ([`Spec::base`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Base {
    vars: Vec<(String, String)>,
    /// Those of them that a person handed over by name: secret, whatever
    /// they are called.
    handed: Vec<String>,
}

impl Base {
    /// Of `vars`; those that are no plain text are left out.
    pub fn new(vars: &[(OsString, OsString)], handed: Vec<String>) -> Base {
        Base {
            vars: vars
                .iter()
                .filter_map(|(k, v)| Some((k.to_str()?.into(), v.to_str()?.into())))
                .collect(),
            handed,
        }
    }

    /// Reads what [`Base::write`] wrote.
    pub fn read(p: &Path) -> io::Result<Base> {
        serde_json::from_slice(&fs::read(p)?).map_err(io::Error::other)
    }

    /// Keeps it in a file only its owner can read.
    pub fn write(&self, p: &Path) -> io::Result<()> {
        env::write_private(p, &serde_json::to_vec(self).map_err(io::Error::other)?)
    }

    fn all(&self) -> Vec<(OsString, OsString)> {
        self.vars
            .iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect()
    }

    /// What of it to hide wherever it is printed.
    pub fn secret(&self) -> Vec<(String, String)> {
        let mut v = env::hidden(&Local::default(), &self.all());
        for (k, x) in &self.vars {
            if self.handed.contains(k) && x.trim().len() >= env::SECRET_MIN {
                v.push((k.clone(), x.clone()));
            }
        }
        v
    }
}

/// What the variables of a command are made from, and what they come to: for
/// one in `work`, of the project `root`, in the agent's `run`, which starts
/// from the file `base` and is held to `limits` or not.
pub(crate) fn variables(
    root: &Path,
    work: &Path,
    run: Option<&str>,
    base: Option<&Path>,
    limits: bool,
) -> Result<(Vec<(OsString, OsString)>, Vars)> {
    let p = Project::load(work)?;
    let l = Local::load(root)?;
    let (base, handed) = match base {
        Some(b) => {
            let b = Base::read(b)?;
            (b.all(), b.secret())
        }
        // A person in an agent's copy: what the agent wrote does not get the
        // person's own.
        None if limits => (env::inherited("basic", std::env::vars_os()).0, vec![]),
        None => (std::env::vars_os().collect(), vec![]),
    };
    let used = l.for_run(run, limits);
    let mut v = env::vars(&p, &used, work, base.clone());
    v.secrets.extend(handed);
    v.secrets.extend(env::hidden(&l, &[]));
    Ok((base, v))
}

type Show<'a> = (bool, &'a mut dyn FnMut(&[u8]));

fn watch(j: &mut Job, mut show: Option<Show>, typed: bool) -> Result<()> {
    let d = dir_of(&j.id)?;
    let lock = fs::OpenOptions::new().write(true).open(d.join("lock"))?;
    if lock.try_lock().is_err() {
        return usage(format!("job {} is watched over already", j.id));
    }
    save(j)?;
    let extra: Extra =
        serde_json::from_slice(&fs::read(d.join("extra.json"))?).map_err(io::Error::other)?;
    fs::remove_file(d.join("extra.json"))?;
    let r = (|| -> Result<()> {
        let limits = extra.limits.is_some();
        let (_, v) = variables(
            &j.root,
            &j.work,
            j.run.as_deref(),
            extra.base.as_deref(),
            limits,
        )?;
        go(j, &d, &v, &extra, (&mut show, typed))
    })();
    if let Err(e) = &r {
        j.state = State::Failed;
        let hide = Local::load(&j.root).map_or_else(|_| Hide::default(), |l| hide_of(&l, &[]));
        j.why = Some(hide.text(&e.to_string()));
    }
    j.ended = Some(now_ms());
    save(j)?;
    drop(lock);
    // The one who asked hears of it from the record.
    r.or(Ok(()))
}

/// Starts the command and follows it to its end.
fn go(
    j: &mut Job,
    d: &Path,
    v: &Vars,
    extra: &Extra,
    (show, typed): (&mut Option<Show>, bool),
) -> Result<()> {
    let folder = j.work.join(&j.folder);
    if !folder.is_dir() {
        return usage(format!("there is no folder {:?} here", j.folder));
    }
    let limits = extra.limits.as_deref().map(boxed::limits).transpose()?;
    // The input of a sandbox is what it is told to run.
    let typed = typed && limits.is_none();
    let more: Vec<(OsString, OsString)> = extra
        .env
        .iter()
        .map(|(k, x)| (k.into(), x.into()))
        .collect();
    let more = env::hidden(&Local::default(), &more);
    let hide = Hide::new(
        v.secrets
            .iter()
            .chain(&more)
            .map(|(k, x)| (k.as_str(), x.as_str())),
    );
    let (from, to) = io::pipe()?;
    let mut vars = v.all.clone();
    vars.retain(|(k, _)| !extra.env.keys().any(|n| k == n.as_str()));
    vars.extend(extra.env.iter().map(|(k, x)| (k.into(), x.into())));
    if let Some((true, _)) = show {
        for k in ["CARGO_TERM_COLOR", "CLICOLOR_FORCE", "FORCE_COLOR"] {
            if !v.all.iter().any(|(n, _)| n == k) {
                let on = if k == "CARGO_TERM_COLOR" {
                    "always"
                } else {
                    "1"
                };
                vars.retain(|(n, _)| n != k);
                vars.push((k.into(), on.into()));
            }
        }
    }
    let mut held = None;
    let mut c = if let Some(l) = &limits {
        let plain =
            |(k, x): (OsString, OsString)| Some((k.into_string().ok()?, x.into_string().ok()?));
        let vars = vars.into_iter().filter_map(plain).collect();
        let by = By {
            person: j.person.clone(),
            agent: Some(j.agent.clone().unwrap_or_else(|| "agent".into())),
            model: None,
        };
        let whose = boxed::For {
            by,
            run: j.run.clone(),
            dir: d,
        };
        let mut b = l.command(&extra.command, &j.work, &folder, vars, whose)?;
        let c = std::mem::replace(&mut b.command, started::program(""));
        held = Some(b);
        c
    } else {
        let mut c = started::shell(&extra.command);
        c.current_dir(&folder).env_clear().envs(vars);
        started::tell(&mut c, j.agent.as_deref());
        c.stdin(if typed {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
        c
    };
    c.stdout(to.try_clone()?).stderr(to);
    if let Some(r) = &j.run {
        c.env(MARK, r);
    }
    let mut g = started::program(std::env::current_exe()?);
    g.args(["jobs", "guard", &j.id]).current_dir(d);
    let guard = Some(Guard::start(&mut g)?);
    let mut run = if typed && io::stdin().is_terminal() {
        // Only the terminal's own group can read what is typed.
        Running::here(&mut c, JOB_MARK, &j.id, guard)?
    } else {
        Running::marked(&mut c, JOB_MARK, &j.id, guard)?
    };
    // Our own ends of the pipe, or its end would never come.
    drop(c);
    if let Some(b) = &mut held {
        first_to_go(run.child.id());
        b.tell()?;
    }
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(64);
    std::thread::spawn(move || {
        let mut from = from;
        let mut buf = vec![0u8; 64 << 10];
        while let Ok(n) = from.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut log = Logs::open(d, extra.cargo)?;
    let mut text = Stream::new(&hide);
    let begun = Instant::now();
    let limit = j.limit.map(Duration::from_secs_f64);
    // Once it is over: since when nothing came, and how much came.
    let mut over: Option<(Instant, usize)> = None;
    let mut looked = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(b) => {
                let n = b.len();
                let b = text.feed(&b);
                log.add(&b)?;
                if let Some((_, f)) = show {
                    f(&b);
                }
                if let Some((since, more)) = &mut over {
                    // Only now: whoever is shown it may be slow.
                    *since = Instant::now();
                    *more += n;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if over.is_some() {
                    break;
                }
                // It closed its output and works on.
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if over.is_none()
            && let Some(s) = run.child.try_wait()?
        {
            j.exit = Some(code(s));
            j.state = if s.success() {
                State::Passed
            } else {
                State::Failed
            };
            // What it left running ends with it.
            run.end();
            over = Some((Instant::now(), 0));
        }
        if let Some((since, more)) = over {
            // Something that got away may hold the pipe, or go on printing:
            // more than this cannot have been waiting in it.
            if more > STILL_THERE {
                log.add(b"\n[something it started goes on printing; that is not kept]\n")?;
                break;
            }
            if since.elapsed() > Duration::from_secs(3) {
                break;
            }
            continue;
        }
        if limit.is_some_and(|l| begun.elapsed() > l) {
            run.end();
            j.state = State::TimedOut;
            over = Some((Instant::now(), 0));
        } else if looked.elapsed() > Duration::from_millis(50) {
            looked = Instant::now();
            if d.join("stop").exists() {
                run.end();
                j.state = State::Stopped;
                over = Some((Instant::now(), 0));
            }
        }
    }
    let b = text.end();
    log.add(&b)?;
    if let Some((_, f)) = show {
        f(&b);
    }
    log.end()?;
    j.hidden = text.hidden;
    if let Some(b) = held
        && matches!(j.state, State::Failed | State::TimedOut)
    {
        let said = self::log(&j.id, None, 32 << 10)?.text;
        j.missing = b.missing(&said);
    }
    Ok(())
}

fn code(s: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(n) = s.signal() {
            return -n;
        }
    }
    s.code().unwrap_or(-1)
}

/// Has the system end `pid`, and what it starts, before the programs of `sc`
/// around it when memory runs out. It ends the largest first, and of many small
/// ones that is `sc`, with all else that it does. Only Linux asks.
fn first_to_go(pid: u32) {
    let at = format!("/proc/{pid}/oom_score_adj");
    let now = fs::read_to_string(&at)
        .ok()
        .and_then(|t| t.trim().parse().ok());
    if now.is_some_and(|n: i32| n < 500) {
        let _ = fs::write(at, "500");
    }
}

/// A log with its start and its end, however much comes between.
struct Log {
    file: fs::File,
    len: u64,
    end: VecDeque<u8>,
    left_out: u64,
}

impl Log {
    fn open(p: &Path) -> io::Result<Log> {
        Ok(Log {
            file: fs::OpenOptions::new().append(true).open(p)?,
            len: 0,
            end: VecDeque::new(),
            left_out: 0,
        })
    }
    fn add(&mut self, b: &[u8]) -> io::Result<()> {
        let room = usize::try_from(LOG_MAX - self.len).unwrap_or(usize::MAX);
        let (now, later) = b.split_at(room.min(b.len()));
        self.file.write_all(now)?;
        self.len += now.len() as u64;
        self.end.extend(later);
        let over = self.end.len().saturating_sub(LOG_END);
        self.end.drain(..over);
        self.left_out += over as u64;
        Ok(())
    }
    fn end(&mut self) -> io::Result<()> {
        if self.left_out > 0 {
            write!(
                self.file,
                "\n[{} bytes in the middle were not kept]\n",
                self.left_out
            )?;
        }
        let (a, b) = self.end.as_slices();
        self.file.write_all(a)?;
        self.file.write_all(b)?;
        self.file.flush()
    }
}

/// How each line begins that Cargo prints for a program.
const FOR_PROGRAMS: &[u8] = b"{\"reason\"";

/// The log of a job, and beside it what Cargo printed for a program.
struct Logs {
    log: Log,
    made: Option<Log>,
    /// The beginning of a line, until it is known whose it is.
    held: Vec<u8>,
    /// In the middle of a line, and whether that is one for a program.
    within: Option<bool>,
}

impl Logs {
    fn open(d: &Path, cargo: bool) -> io::Result<Logs> {
        let made = cargo.then(|| Log::open(&d.join("made.json"))).transpose()?;
        Ok(Logs {
            log: Log::open(&d.join("output.log"))?,
            made,
            held: vec![],
            within: None,
        })
    }
    fn add(&mut self, mut b: &[u8]) -> io::Result<()> {
        let Some(made) = &mut self.made else {
            return self.log.add(b);
        };
        while !b.is_empty() {
            let end = b
                .iter()
                .position(|x| *x == b'\n')
                .map_or(b.len(), |i| i + 1);
            let (now, later) = b.split_at(end);
            b = later;
            self.held.extend(now);
            let whole = now.ends_with(b"\n");
            let made_for = match self.within {
                Some(w) => w,
                None if self.held.starts_with(FOR_PROGRAMS) => true,
                None if !whole && FOR_PROGRAMS.starts_with(&self.held) => continue,
                None => false,
            };
            let to = if made_for { &mut *made } else { &mut self.log };
            to.add(&std::mem::take(&mut self.held))?;
            self.within = (!whole).then_some(made_for);
        }
        Ok(())
    }
    fn end(&mut self) -> io::Result<()> {
        self.log.add(&std::mem::take(&mut self.held))?;
        self.made.as_mut().map_or(Ok(()), Log::end)?;
        self.log.end()
    }
}

/// What the `sc` inside a sandbox does (`boxed`).
pub fn inside() -> io::Result<std::process::ExitCode> {
    boxed::inside()
}

/// Waits until the job ended, at most `up_to`.
pub fn wait(id: &str, up_to: Duration) -> Result<Job> {
    let until = Instant::now() + up_to;
    let mut pause = 5;
    loop {
        let j = read(id)?;
        if j.state != State::Running || Instant::now() >= until {
            return Ok(j);
        }
        let left = until.saturating_duration_since(Instant::now());
        std::thread::sleep(Duration::from_millis(pause).min(left));
        pause = (pause * 2).min(100);
    }
}

/// Ends the job `id` and waits for that.
pub fn stop(id: &str) -> Result<Job> {
    let j = read(id)?;
    if j.state != State::Running {
        return Ok(j);
    }
    env::write_private(&dir_of(id)?.join("stop"), b"")?;
    let j = wait(id, Duration::from_secs(20))?;
    if j.state == State::Running {
        return usage(format!("job {id} does not end"));
    }
    Ok(j)
}

/// Ends every job of an agent's run.
pub fn stop_run(run: &str) -> Result<()> {
    stop_those(|j| j.run.as_deref() == Some(run))
}

/// Ends every job there is.
pub(crate) fn stop_all() -> Result<()> {
    stop_those(|_| true)
}

fn stop_those(which: impl Fn(&Job) -> bool) -> Result<()> {
    let of: Vec<String> = ids()?
        .into_iter()
        .filter_map(|(_, id)| load(&id).ok())
        .filter(|j| j.state == State::Running && which(j))
        .map(|j| j.id)
        .collect();
    for id in &of {
        let _ = env::write_private(&dir_of(id)?.join("stop"), b"");
    }
    for id in &of {
        stop(id)?;
    }
    Ok(())
}

/// Hides values that became secrets after a run's commands printed them, or
/// were given them, in the records of those that are over.
pub fn hide_run(run: &str, hide: &Hide) -> Result<()> {
    if hide.is_empty() {
        return Ok(());
    }
    for (_, id) in ids()? {
        let Ok(mut j) = read(&id) else { continue };
        if j.run.as_deref() != Some(run) || j.state == State::Running {
            continue;
        }
        hide.file(&log_path(&id)?)?;
        let c = hide.text(&j.command);
        if c != j.command {
            j.command = c;
            save(&j)?;
        }
    }
    Ok(())
}

/// Where a job's log is.
pub fn log_path(id: &str) -> Result<PathBuf> {
    Ok(dir_of(id)?.join("output.log"))
}

/// A piece of a job's log.
#[derive(Debug, Clone, Serialize)]
pub struct Piece {
    /// Byte it starts at.
    pub from: u64,
    /// Byte to go on from.
    pub next: u64,
    /// How long the log is now.
    pub total: u64,
    /// The text, without colours and other codes for a terminal.
    pub text: String,
}

/// At most `max` bytes of a job's log from byte `from`, or, with `None`,
/// its last ones. Whole characters only.
pub fn log(id: &str, from: Option<u64>, max: usize) -> Result<Piece> {
    let mut f = fs::File::open(log_path(id)?)?;
    let total = f.metadata()?.len();
    let from = from.unwrap_or(total.saturating_sub(max as u64)).min(total);
    f.seek(SeekFrom::Start(from))?;
    let mut v = vec![];
    f.take(max as u64).read_to_end(&mut v)?;
    // The rest of a character that began before.
    let skip = v.iter().take(3).take_while(|b| **b & 0xC0 == 0x80).count();
    // The beginning of one that is not all there yet.
    let cut = match std::str::from_utf8(&v[skip..]) {
        Err(e) if e.error_len().is_none() && v.len() > skip + e.valid_up_to() => {
            let n = skip + e.valid_up_to();
            // Alone at the end of a finished log it will never be whole.
            if n == skip { v.len() } else { n }
        }
        _ => v.len(),
    };
    Ok(Piece {
        from: from + skip as u64,
        next: from + cut as u64,
        total,
        text: plain(&String::from_utf8_lossy(&v[skip..cut])),
    })
}

/// Where a job of [`Spec::cargo`] has what Cargo printed for a program.
pub fn made_path(id: &str) -> Result<PathBuf> {
    Ok(dir_of(id)?.join("made.json"))
}

/// What a failed job printed, for whoever has to mend it: its end, and
/// before that the lines above it that speak of errors.
pub fn failure_text(id: &str, max: usize) -> Result<String> {
    let end = log(id, None, max)?;
    let start = end.total.saturating_sub(max as u64);
    if start == 0 {
        return Ok(end.text);
    }
    let mut found = vec![];
    let from = io::BufReader::new(fs::File::open(log_path(id)?)?.take(start));
    for l in io::BufRead::split(from, b'\n').map_while(io::Result::ok) {
        let l = plain(&String::from_utf8_lossy(&l[..l.len().min(400)]));
        let low = l.to_ascii_lowercase();
        if ["error", "failed", "panicked", "fatal"]
            .iter()
            .any(|w| low.contains(w))
        {
            found.push(l);
            if found.len() == 40 {
                break;
            }
        }
    }
    Ok(format!("{}\n[...]\n{}", found.join("\n"), end.text))
}

/// `s` without colours and other codes for a terminal, and with only the
/// last state of a line that was written over (a progress bar).
pub fn plain(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut c = s.chars().peekable();
    while let Some(x) = c.next() {
        if x != '\u{1b}' {
            if x == '\n' || x == '\r' || x == '\t' || !x.is_control() {
                out.push(x);
            }
            continue;
        }
        match c.next() {
            Some('[') => while c.next().is_some_and(|x| !('@'..='~').contains(&x)) {},
            // A title or a link: up to a bell, or an escape and a backslash.
            Some(']') => {
                while let Some(x) = c.next() {
                    if x == '\u{7}' || (x == '\u{1b}' && c.next_if_eq(&'\\').is_some()) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    if !out.contains('\r') {
        return out;
    }
    let mut lines = vec![];
    for l in out.split('\n') {
        // More than one: a terminal writes its own before each line's end.
        let l = l.trim_end_matches('\r');
        lines.push(l.rsplit('\r').next().unwrap_or(l));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_keeps_its_start_and_its_end() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("l");
        fs::write(&p, "").unwrap();
        let mut l = Log::open(&p).unwrap();
        l.len = LOG_MAX - 3;
        l.add(b"abcdef").unwrap();
        l.add(&vec![b'x'; LOG_END]).unwrap();
        l.add(b"the end").unwrap();
        l.end().unwrap();
        let t = fs::read_to_string(&p).unwrap();
        assert!(
            t.starts_with("abc\n[10 bytes in the middle"),
            "{}",
            &t[..60]
        );
        assert!(t.ends_with("the end"));
    }

    #[test]
    fn what_cargo_says_for_a_program_is_kept_apart() {
        let all = "a\n{\"reason\":\"x\",\"é\":1}\n {\"reason\"}\n{\"rea\n{\"reason\":2}\nb {\"reason\"\n{\"rea";
        for size in 1..all.len() {
            let d = tempfile::tempdir().unwrap();
            for n in ["output.log", "made.json"] {
                fs::write(d.path().join(n), "").unwrap();
            }
            let mut l = Logs::open(d.path(), true).unwrap();
            for b in all.as_bytes().chunks(size) {
                l.add(b).unwrap();
            }
            l.end().unwrap();
            let of = |n| fs::read_to_string(d.path().join(n)).unwrap();
            assert_eq!(
                of("made.json"),
                "{\"reason\":\"x\",\"é\":1}\n{\"reason\":2}\n"
            );
            assert_eq!(
                of("output.log"),
                "a\n {\"reason\"}\n{\"rea\nb {\"reason\"\n{\"rea"
            );
        }
    }

    #[test]
    fn codes_for_a_terminal_are_left_out() {
        assert_eq!(
            plain(
                "\u{1b}[1m\u{1b}[31merror\u{1b}[0m: x\r\r\n 1%\r 50%\r100%\ny\u{1b}]8;;http://a\u{1b}\\z\u{7}"
            ),
            "error: x\n100%\nyz"
        );
    }

    /// T468: a pipe where a record was does not hold up the end of a run.
    #[cfg(unix)]
    #[test]
    fn t468_a_record_that_is_no_file_is_not_waited_for() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("job.json");
        let made = started::program("mkfifo").arg(&p).status().unwrap();
        assert!(made.success());
        let (to, from) = std::sync::mpsc::channel();
        std::thread::spawn(move || to.send(record(&p).is_err()));
        assert_eq!(from.recv_timeout(Duration::from_secs(20)), Ok(true));
    }

    #[test]
    fn t195_an_id_is_never_a_path() {
        for bad in [
            "",
            "..",
            "../../x-20261222101010-aa",
            "a/b-20261222101010-aa",
            "x",
        ] {
            assert!(dir_of(bad).is_err(), "{bad:?}");
        }
        assert!(dir_of("test-20261222101010-aabbccdd").is_ok());
    }
}
