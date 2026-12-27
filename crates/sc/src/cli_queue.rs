//! `sc queue`: the landing queue. Text for people, one JSON document (for
//! `run`, one line per step) with `--json`. Exit codes as everywhere: 0 ok,
//! 1 refused or sent back, 2 usage, set-up, or still waiting.

use crate::cli_agent::folders;
use crate::cli_repo::{Who, host_of, remote_vault, short, time, vault_opt};
use clap::Subcommand;
use sc::crypto::Key;
use sc::remote::{Landing, Remote};
use sc::repo::{
    By, Lander, LanderOpts, QueueEntry, QueueEvent, QueueState, QueueStatus, Repo, RepoError, Step,
};
use sc::{access, config};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// The queue of this working copy's shared repository.
enum Line {
    /// In a directory.
    Here(Repo),
    /// On a host.
    There(Box<Remote>, Repo),
}

type Said<T> = Result<T, Box<dyn std::error::Error>>;

impl Line {
    fn find() -> Said<Line> {
        let r = Repo::discover(std::path::Path::new("."))?;
        Ok(match host_of(&r)? {
            Some(h) => Line::There(Box::new(h), r),
            None => Line::Here(r),
        })
    }

    fn status(&self, onto: &str) -> Said<QueueStatus> {
        Ok(match self {
            Line::Here(r) => r.queue_status(onto)?,
            Line::There(h, _) => h.queue_status(onto)?,
        })
    }

    fn entry(&self, id: u64) -> Said<QueueEntry> {
        Ok(match self {
            Line::Here(r) => r.queue_entry(id)?,
            Line::There(h, _) => h.queue_entry(id)?,
        })
    }

    fn events(&self) -> Said<Vec<QueueEvent>> {
        Ok(match self {
            Line::Here(r) => r.queue_events()?,
            Line::There(h, _) => h.queue_events()?,
        })
    }

    fn add(
        &self,
        branch: Option<String>,
        onto: &str,
        note: &str,
        by: &By,
        key: Option<&Key>,
    ) -> Said<QueueEntry> {
        let (Line::Here(r) | Line::There(_, r)) = self;
        let branch = match branch {
            Some(b) => b,
            None => r.current_branch()?,
        };
        let v = vault_opt()?;
        Ok(match self {
            Line::Here(r) => {
                let rv = match r.remote() {
                    Some(p) => remote_vault(&p, true)?,
                    None => None,
                };
                r.queue_add_as(&branch, onto, note, by, key, v.as_ref(), rv.as_ref())?
            }
            Line::There(h, r) => {
                if branch != onto {
                    h.push_with(r, &branch, by, v.as_ref())?;
                }
                h.queue_add_as(r, &branch, onto, note, key)?
            }
        })
    }

    fn remove(&self, id: u64, by: &By) -> Said<QueueEntry> {
        Ok(match self {
            Line::Here(r) => r.queue_remove(id, by)?,
            Line::There(h, _) => h.queue_remove(id)?,
        })
    }

    fn first(&self, id: u64, by: &By) -> Said<QueueEntry> {
        Ok(match self {
            Line::Here(r) => r.queue_first(id, by)?,
            Line::There(h, _) => h.queue_first(id)?,
        })
    }

    fn pause(&self, onto: &str, why: Option<&str>, by: &By) -> Said<QueueStatus> {
        Ok(match self {
            Line::Here(r) => {
                r.queue_pause(onto, why, by)?;
                r.queue_status(onto)?
            }
            Line::There(h, _) => h.queue_pause(onto, why)?,
        })
    }

    /// How long to wait before looking again.
    fn poll(&self) -> Duration {
        match self {
            Line::Here(_) => POLL,
            Line::There(..) => FAR_POLL,
        }
    }
}

/// How often the queue is looked at again while nothing happens. On a host this
/// is the first pause after something did ([`Pauses`]).
const POLL: Duration = Duration::from_secs(1);
/// The longest of those.
const FAR_POLL: Duration = Duration::from_secs(4);
/// Finished entries shown to people; `--json` has more.
const SHOWN_DONE: usize = 8;

#[derive(clap::Args)]
pub struct QueueArgs {
    #[command(subcommand)]
    cmd: Option<QueueCmd>,
    /// The branch things land on.
    #[arg(long, default_value = "main", global = true)]
    onto: String,
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Subcommand)]
enum QueueCmd {
    /// Put a branch in line. Its commit as it is now is what lands; run it
    /// again after more commits to land those instead. Its tests run on the
    /// lander's computer, in a sandbox.
    Add {
        /// Branch (default: current).
        branch: Option<String>,
        /// A word to everyone who looks at the queue.
        #[arg(long, default_value = "")]
        note: String,
        /// Your key from `sc queue keygen` (or SC_QUEUER_KEY_FILE), where the
        /// rules name who may put a branch in line.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Then wait until it has landed (exit 0) or was sent back (exit 1).
        #[arg(long)]
        wait: bool,
    },
    /// Make a key that puts branches in line, for a person or an agent, and
    /// print the `queuer` line that names it in the rules.
    Keygen {
        /// Where to write the key file.
        path: PathBuf,
        /// Whose it is, as .sc-governance will say.
        #[arg(long = "as")]
        name: String,
    },
    /// Everything about one entry, with what the failing check printed.
    Show { id: u64 },
    /// Wait until an entry has landed (exit 0) or was sent back (exit 1).
    Wait {
        id: u64,
        /// Give up after this many minutes (exit 2). The entry stays in line.
        #[arg(long)]
        minutes: Option<u64>,
    },
    /// Take an entry out of the line.
    Remove { id: u64 },
    /// Put an entry at the front. People only.
    First { id: u64 },
    /// Stop landing, with a reason everyone sees. People only.
    Pause {
        #[arg(long)]
        reason: String,
    },
    /// Go on after `sc queue pause`. People only.
    Resume,
    /// Every change ever made to the queue, oldest first.
    Log,
    /// Work through the line: merge, test and land, one after another. Runs
    /// the repository's checks on this computer, so start it on the one that
    /// holds the shared repository, or one that can reach its folder. They
    /// run in a sandbox: they see the copy they test and your installed
    /// tools, not your other files or the shared repository, and reach
    /// package registries and the hosts in your access file.
    Run {
        /// The shared repository (default: this one, or its remote).
        #[arg(long)]
        at: Option<PathBuf>,
        /// Stop when nothing in line can be tried, instead of waiting for more.
        #[arg(long)]
        once: bool,
        /// Longest one check may take, in minutes.
        #[arg(long, default_value_t = 60)]
        minutes: u64,
        /// How often a failing change is tried again before it is sent back.
        #[arg(long, default_value_t = 1)]
        retries: u32,
        /// Most changes tested as one. When that fails, the one that breaks
        /// it is looked for. 1: each by itself.
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u8).range(1..=64))]
        batch: u8,
        /// Tests running at the same time, each on a copy of its own
        /// (default: one for every 8 processors).
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=32))]
        lanes: Option<u8>,
        /// Sign results as this runner (needs --runner-key).
        #[arg(long = "as")]
        name: Option<String>,
        /// Runner key file (or SC_RUNNER_KEY_FILE). A person or CI holds it.
        #[arg(long)]
        runner_key: Option<PathBuf>,
        /// Where to keep the working copy it merges in (default: in ~/.sc).
        #[arg(long)]
        bench: Option<PathBuf>,
        /// Let the checks read this folder of yours too, such as a compiler
        /// outside the usual places (repeat for more). People only.
        #[arg(long = "see", value_name = "FOLDER")]
        see: Vec<PathBuf>,
        /// Let them change this folder too (repeat for more). What one
        /// branch's checks leave there, those of the next one find. People
        /// only.
        #[arg(long = "write", value_name = "FOLDER")]
        write: Vec<PathBuf>,
        /// Run them without the sandbox: they then reach all that your
        /// account can, the shared repository included. Only where everyone
        /// who can put a branch in line is trusted. People only.
        #[arg(long, conflicts_with_all = ["see", "write"])]
        whole_computer: bool,
        /// Windows: hold them to writing in their own copy. They can still
        /// read all that your account can, and send it anywhere. Only where
        /// everyone who can put a branch in line may see that. One test at a
        /// time. People only.
        #[arg(long, conflicts_with_all = ["see", "write", "whole_computer"])]
        writes_only: bool,
    },
}

type Res = Result<ExitCode, Box<dyn std::error::Error>>;

/// Said at every start without a sandbox (T210).
const TRUST: &str = "note: the checks of every branch in line run with your rights, and could change the shared repository itself. Start a lander only where you trust everyone who can put a branch in line (docs/queue.md, \"Limits\")";

pub fn run(args: QueueArgs, who: &Who) -> Res {
    let (onto, json) = (args.onto, args.json);
    let by = who.by();
    let r = || Repo::discover(std::path::Path::new("."));
    match args.cmd {
        None => {
            let s = Line::find()?.status(&onto)?;
            if json {
                println!("{}", serde_json::to_string(&s)?);
            } else {
                print_status(&s);
            }
        }
        Some(QueueCmd::Add {
            branch,
            note,
            key,
            wait,
        }) => {
            let l = Line::find()?;
            let key = key.or_else(|| std::env::var_os(config::QUEUER_KEY_FILE).map(PathBuf::from));
            let key = key.map(|p| config::load_key_kind(&p, config::KeyKind::Queuer));
            let e = l.add(branch, &onto, &note, &by, key.transpose()?.as_ref())?;
            if wait {
                return wait_for(&l, e.id, None, json);
            }
            let s = l.status(&onto)?;
            if json {
                println!("{}", serde_json::to_string(&e)?);
            } else {
                let ahead = s.waiting.iter().take_while(|w| w.id != e.id).count();
                println!(
                    "{} is in line for {onto} at {}, {}",
                    e.name(),
                    short(&e.commit),
                    match ahead {
                        0 => "next".to_string(),
                        n => format!("{n} ahead of it"),
                    }
                );
                if !s.running {
                    println!("  no lander is at work: start one with `sc queue run`");
                }
            }
        }
        Some(QueueCmd::Keygen { path, name }) => {
            if !sc::gov::check_person_name(&name) {
                return Err(
                    format!("bad name {name:?}: letters, digits, '.', '_', '-', '@'").into(),
                );
            }
            let k = config::write_new_key_kind(&path, config::KeyKind::Queuer)?;
            let line = format!("queuer {name} {}", sc::gov::public_key_hex(&k)?);
            if json {
                println!("{}", serde_json::json!({ "path": path, "line": line }));
            } else {
                println!(
                    "wrote {name}'s key to {} (owner-only). Whoever has it can have the lander run what they put in line: never in a repository.",
                    path.display()
                );
                println!("Add this line to .sc-governance (it is safe to publish):\n\n{line}");
            }
        }
        Some(QueueCmd::Show { id }) => show(&Line::find()?.entry(id)?, json)?,
        Some(QueueCmd::Wait { id, minutes }) => return wait_for(&Line::find()?, id, minutes, json),
        Some(QueueCmd::Remove { id }) => {
            say(&Line::find()?.remove(id, &by)?, json, "is out of the line")?
        }
        Some(QueueCmd::First { id }) => {
            say(&Line::find()?.first(id, &by)?, json, "goes first now")?
        }
        Some(QueueCmd::Pause { reason }) => {
            let s = Line::find()?.pause(&onto, Some(&reason), &by)?;
            if json {
                println!("{}", serde_json::to_string(&s)?);
            } else {
                println!("nothing lands on {onto} until `sc queue resume`");
            }
        }
        Some(QueueCmd::Resume) => {
            let s = Line::find()?.pause(&onto, None, &by)?;
            if json {
                println!("{}", serde_json::to_string(&s)?);
            } else {
                println!("the queue for {onto} goes on");
            }
        }
        Some(QueueCmd::Log) => {
            let events = Line::find()?.events()?;
            if json {
                println!("{}", serde_json::to_string(&events)?);
            } else {
                for e in events {
                    let what = e.entry.as_ref().map_or(String::new(), |x| x.name());
                    println!(
                        "{}  {:<9} {what}  by {}",
                        time(e.time),
                        e.action,
                        e.by.display()
                    );
                }
            }
        }
        Some(QueueCmd::Run {
            at,
            once,
            minutes,
            retries,
            batch,
            lanes,
            name,
            runner_key,
            bench,
            see,
            write,
            whole_computer,
            writes_only,
        }) => {
            // The clone it is started in is no business of the tests either,
            // nor is one that cannot be opened.
            let mut closed = vec![];
            let hub = match at {
                Some(p) => {
                    closed.extend(Repo::around(std::path::Path::new("."))?);
                    Some(Repo::open(&p)?)
                }
                None => {
                    let r = r()?;
                    closed.push(r.root().to_path_buf());
                    match r.remote() {
                        _ if r.host_remote().is_some() => None,
                        Some(p) => Some(Repo::open(&p)?),
                        None => Some(r),
                    }
                }
            };
            let key =
                runner_key.or_else(|| std::env::var_os("SC_RUNNER_KEY_FILE").map(PathBuf::from));
            closed.extend(key.clone());
            let runner = match (name, key) {
                (Some(n), Some(p)) => {
                    Some((n, config::load_key_kind(&p, config::KeyKind::Runner)?))
                }
                (Some(_), None) => {
                    return Err("--as needs --runner-key or SC_RUNNER_KEY_FILE".into());
                }
                (None, _) => None,
            };
            let opts = LanderOpts {
                onto,
                check_limit: Duration::from_secs(minutes.max(1).saturating_mul(60)),
                retries,
                whole_computer,
                writes_only,
                see: folders(&see)?,
                write: folders(&write)?,
                closed,
                batch: batch.into(),
                lanes: match lanes {
                    Some(n) => n.into(),
                    None if writes_only => 1,
                    None => lanes_here(),
                },
                ..Default::default()
            };
            let place = |of: &Repo, onto: &str| {
                let own = access::home()?.join("queue").join(of.bench_name(onto)?);
                Ok::<_, Box<dyn std::error::Error>>(match &bench {
                    Some(b) => std::path::absolute(b)?,
                    None => own,
                })
            };
            let Some(hub) = hub else {
                let r = r()?;
                let url = r.host_remote().unwrap_or_default();
                let at = place(&r, &opts.onto)?;
                // The bench is the lander's to clear; this is beside it.
                let mut name = at.file_name().unwrap_or_default().to_os_string();
                name.push("-host");
                let host = Remote::open(&url)?;
                let copy =
                    Repo::lander_copy(&at.with_file_name(name), &host.repository_id()?, &url)?;
                let far = Landing::new(host, copy.lander_name()?, vault_opt()?);
                let far = std::sync::Arc::new(far);
                let lander = Lander::start_far(
                    copy,
                    far,
                    &at,
                    opts,
                    &who.by(),
                    runner,
                    vault_opt()?,
                    vault_opt()?,
                )?;
                if whole_computer {
                    eprintln!("{TRUST_FAR}");
                } else if writes_only {
                    eprintln!("{HALF}");
                }
                return work(lander, once, json, FAR_POLL);
            };
            let bench = place(&hub, &opts.onto)?;
            let hub_vault = remote_vault(hub.root(), false)?;
            let lander = Lander::start(
                hub.root(),
                &bench,
                opts,
                &by,
                runner,
                vault_opt()?,
                hub_vault,
            )?;
            if whole_computer {
                eprintln!("{TRUST}");
            } else if writes_only {
                eprintln!("{HALF}");
            }
            return work(lander, once, json, POLL);
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The same where the shared repository is on a host.
const TRUST_FAR: &str = "note: the checks of every branch in line run with your rights on this computer, and could use its sign-in to the host. Give a lander an account of its own, on the computer and on the host, and start it only where you trust everyone who can put a branch in line (docs/queue.md, \"On a host\")";

/// A project's checks usually keep several processors busy by themselves.
fn lanes_here() -> usize {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    (n / 8).clamp(1, 8)
}

/// Said at every start of one that holds only what is written.
const HALF: &str = "note: the checks of every branch in line can change only their own copy and what is on other computers and on drives without Windows' rights (FAT, exFAT). They can read all that your account can, your keys and sign-ins too, and send it anywhere. Start a lander like this only where everyone who can put a branch in line may see that (docs/queue.md, \"On Windows\")";

/// Works through the line until it is empty (`once`) or until stopped.
fn work(mut lander: Lander, once: bool, json: bool, poll: Duration) -> Res {
    let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (flag, stop) = (stopped.clone(), lander.stop_flag());
    // Ctrl-C, or being told to end, ends the check under way with it.
    std::thread::spawn(move || {
        if wait_for_end().is_ok() {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
            stop();
        }
    });
    let is_stopped = || stopped.load(std::sync::atomic::Ordering::SeqCst);
    let rest = |time| pause(time, &is_stopped);
    go(|| lander.step(), once, json, poll, &is_stopped, rest)
}

/// The pauses of a lander while nothing happens, or its host is away: a second,
/// then twice as long each time.
struct Pauses(Duration);

impl Pauses {
    fn new() -> Pauses {
        Pauses(POLL)
    }

    /// The next one, `longest` at most.
    fn next(&mut self, longest: Duration) -> Duration {
        let now = self.0.min(longest);
        self.0 = now * 2;
        now
    }
}

/// [`work`], with the lander's `next` step and a way to `rest`.
fn go(
    mut next: impl FnMut() -> Result<Step, RepoError>,
    once: bool,
    json: bool,
    poll: Duration,
    is_stopped: &impl Fn() -> bool,
    mut rest: impl FnMut(Duration),
) -> Res {
    let (mut told, mut away) = (None, None);
    let mut pauses = Pauses::new();
    loop {
        let step = match next() {
            Err(_) if is_stopped() => break,
            // Another command is taking its time there; it ends by itself.
            Err(RepoError::Locked(_)) if !once => continue,
            // The way to the host comes back, or the host does.
            Err(RepoError::Away(why)) if !once => {
                if away.as_ref() != Some(&why) {
                    eprintln!("{why}; what waits stays in line, and this goes on by itself");
                }
                away = Some(why);
                rest(pauses.next(FAR_POLL));
                continue;
            }
            r => r?,
        };
        let idle = matches!(step, Step::Idle { .. });
        if told.as_ref() != Some(&step) {
            if json {
                println!("{}", serde_json::to_string(&step)?);
            } else {
                print_step(&step);
            }
        }
        told = Some(step);
        away = None;
        if is_stopped() {
            break;
        }
        if idle {
            if once {
                return Ok(ExitCode::SUCCESS);
            }
            rest(pauses.next(poll));
        } else {
            pauses = Pauses::new();
        }
    }
    if !json {
        println!("stopped. What was being tested is still in line.");
    }
    Ok(ExitCode::SUCCESS)
}

fn pause(time: Duration, is_stopped: &impl Fn() -> bool) {
    let until = Instant::now() + time;
    while Instant::now() < until && !is_stopped() {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_end() -> std::io::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate())?;
            let mut hang_up = signal(SignalKind::hangup())?;
            tokio::select! {
                r = tokio::signal::ctrl_c() => r,
                _ = term.recv() => Ok(()),
                _ = hang_up.recv() => Ok(()),
            }
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await
    })
}

fn wait_for(l: &Line, id: u64, minutes: Option<u64>, json: bool) -> Res {
    let until =
        minutes.and_then(|m| Instant::now().checked_add(Duration::from_secs(m.saturating_mul(60))));
    loop {
        let e = l.entry(id)?;
        let late = until.is_some_and(|u| Instant::now() >= u);
        if e.state != QueueState::Waiting || late {
            show(&e, json)?;
            return Ok(ExitCode::from(match e.state {
                QueueState::Landed => 0,
                QueueState::Waiting => 2,
                _ => 1,
            }));
        }
        std::thread::sleep(l.poll());
    }
}

fn say(e: &QueueEntry, json: bool, what: &str) -> Result<(), serde_json::Error> {
    if json {
        println!("{}", serde_json::to_string(e)?);
    } else {
        println!("{} {what}", e.name());
    }
    Ok(())
}

fn print_step(s: &Step) {
    let list = |ids: &[u64]| {
        let l: Vec<String> = ids.iter().map(|i| format!("#{i}")).collect();
        l.join(", ")
    };
    match s {
        Step::Idle { why: Some(w) } => println!("waiting: {w}"),
        Step::Idle { why: None } => println!("nothing in line"),
        Step::Landed { entries, commit } => {
            println!("landed {} as {}", list(entries), short(commit))
        }
        Step::SentBack { entry, why } => println!("sent back #{entry}: {}", why.summary),
        Step::Again { what } => println!("{what}"),
    }
}

/// What the change is, on a line of its own.
fn titled(e: &QueueEntry) -> String {
    match e.title.as_str() {
        "" => String::new(),
        t => format!("\n             {t}"),
    }
}

/// How an entry stands, in a few words.
fn stands(e: &QueueEntry) -> String {
    match (e.state, &e.blocked, &e.why) {
        (QueueState::Landed, ..) => {
            format!("landed as {}", e.landed_as.as_deref().map_or("-", short))
        }
        (QueueState::SentBack, _, Some(w)) => format!("sent back: {}", w.summary),
        (QueueState::SentBack, ..) => "sent back".into(),
        (QueueState::Removed, ..) => "taken out".into(),
        (_, Some(b), _) => format!("waits: {}", b.why),
        _ if e.failed > 0 => "failed once, tried again".into(),
        _ => "in line".into(),
    }
}

fn show(e: &QueueEntry, json: bool) -> Result<(), serde_json::Error> {
    if json {
        println!("{}", serde_json::to_string(e)?);
        return Ok(());
    }
    println!("{} for {}, commit {}", e.name(), e.onto, short(&e.commit));
    if !e.title.is_empty() {
        println!("  {}", e.title);
    }
    println!("  added {} by {}", time(e.added), e.by.display());
    match (&e.signed_by, &e.vouch) {
        (Some(who), _) => println!("  signed with the key of {who}"),
        (None, Some(_)) => println!("  signed, but with no key that the rules name as `queuer`"),
        _ => {}
    }
    if !e.note.is_empty() {
        println!("  note: {}", e.note);
    }
    println!("  {}", stands(e));
    for c in &e.flaky {
        println!(
            "  the check \"{c}\" failed and then passed on the same files: it is not reliable"
        );
    }
    if let Some(w) = &e.why {
        for f in &w.files {
            println!("    {f}");
        }
        match (&w.check, &w.output) {
            (Some(c), Some(o)) => println!("--- end of what {c} printed ---\n{}", o.trim_end()),
            (Some(c), None) => println!(
                "  What {c} printed is not shown here: it ran beside private files, printed nothing, or printed what looks like a secret."
            ),
            _ => {}
        }
    }
    Ok(())
}

fn print_status(s: &QueueStatus) {
    if let Some(why) = &s.cannot {
        println!("nothing can land here: {why}");
        return;
    }
    let health = match s.health.as_str() {
        "works" => "works: these exact files passed every check".to_string(),
        "broken" => format!(
            "fails its own check \"{}\"",
            s.broken.as_ref().map_or("", |b| b.check.as_str())
        ),
        _ => "has not been tested by the queue at this commit".into(),
    };
    println!(
        "{} at {} {health}",
        s.onto,
        s.tip.as_deref().map_or("-", short)
    );
    if let Some(p) = &s.paused {
        println!("STOPPED by {}: {}", p.by.display(), p.why);
    }
    if let Some(why) = &s.stopped {
        println!("the lander ended: {why}. Mend that, then start it again with `sc queue run`");
    } else if !s.running {
        println!("no lander is at work: start one with `sc queue run`");
    }
    if s.whole_computer {
        println!(
            "tests run without a sandbox (--whole-computer), with all rights of whoever started the lander"
        );
    }
    if s.writes_only {
        println!(
            "tests can change only their own copy, other computers and drives without Windows' rights (--writes-only), but can read all that whoever started the lander can, and send it anywhere"
        );
    }
    for t in &s.trying {
        let what = match t.entries.as_slice() {
            [] => format!("{} by itself", s.onto),
            ids => ids
                .iter()
                .map(|i| format!("#{i}"))
                .collect::<Vec<_>>()
                .join(", "),
        };
        println!("  testing  {what}  {} since {}", t.check, time(t.since));
    }
    for e in &s.waiting {
        println!(
            "  waiting  {}  by {}  {}{}",
            e.name(),
            // Where keys say who may, a name without one says nothing.
            match (&e.signed_by, s.queuers_named) {
                (Some(who), _) => format!("{who} (signed)"),
                (None, true) => format!("{} (not signed)", e.by.display()),
                _ => e.by.display(),
            },
            stands(e),
            titled(e)
        );
    }
    for e in s.recent.iter().take(SHOWN_DONE) {
        println!("  done     {}  {}{}", e.name(), stands(e), titled(e));
    }
    if s.more > 0 {
        println!("  and {} more (`sc queue log`)", s.more);
    }
    if s.waiting.is_empty() && s.recent.is_empty() {
        println!("  empty. Put a branch in line with `sc queue add <branch>`");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long a lander rests, in seconds, when its steps are these: `i`dle,
    /// `a`way, or one that lands something.
    fn rests(steps: &str, poll: Duration) -> Vec<u64> {
        let (mut left, mut rests) = (steps.chars(), vec![]);
        let over = std::cell::Cell::new(false);
        let next = || {
            let step = left.next();
            over.set(left.as_str().is_empty());
            match step.unwrap() {
                'i' => Ok(Step::Idle { why: None }),
                'a' => Err(RepoError::Away("nobody is there".into())),
                _ => Ok(Step::Landed {
                    entries: vec![1],
                    commit: "c".repeat(64),
                }),
            }
        };
        let rest = |time: Duration| rests.push(time.as_secs());
        // The last step is one that is stopped, which comes to no rest.
        let _ended = go(next, false, true, poll, &|| over.get(), rest).unwrap();
        rests
    }

    /// A lander looks again soon after something happened, and no matter how
    /// long nothing did, or its host was away, every four seconds after that.
    #[test]
    fn a_lander_rests_longer_each_time_but_never_long() {
        assert_eq!(rests("iiiiii-iii-", FAR_POLL), [1, 2, 4, 4, 4, 4, 1, 2, 4]);
        assert_eq!(rests("aaaaaa-aaa-", FAR_POLL), [1, 2, 4, 4, 4, 4, 1, 2, 4]);
        // One after the other: what is away does not come back sooner.
        assert_eq!(rests("iiiaai-", FAR_POLL), [1, 2, 4, 4, 4, 4]);
        // In a directory there is nobody to spare.
        assert_eq!(rests("iiii-i-", POLL), [1; 5]);
    }
}
