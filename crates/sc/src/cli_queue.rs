//! `sc queue`: the landing queue. Text for people, one JSON document (for
//! `run`, one line per step) with `--json`. Exit codes as everywhere: 0 ok,
//! 1 refused or sent back, 2 usage, set-up, or still waiting.

use crate::cli_agent::folders;
use crate::cli_repo::{Who, remote_vault, short, time, vault_opt};
use clap::Subcommand;
use sc::repo::{Lander, LanderOpts, QueueEntry, QueueState, QueueStatus, Repo, RepoError, Step};
use sc::{access, config};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// How often the queue is looked at again while nothing happens.
const POLL: Duration = Duration::from_secs(1);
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
        /// Then wait until it has landed (exit 0) or was sent back (exit 1).
        #[arg(long)]
        wait: bool,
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
            let s = r()?.queue_status(&onto)?;
            if json {
                println!("{}", serde_json::to_string(&s)?);
            } else {
                print_status(&s);
            }
        }
        Some(QueueCmd::Add { branch, note, wait }) => {
            let r = r()?;
            let branch = match branch {
                Some(b) => b,
                None => r.current_branch()?,
            };
            let v = vault_opt()?;
            let rv = match r.remote() {
                Some(p) => remote_vault(&p, true)?,
                None => None,
            };
            let e = r.queue_add(&branch, &onto, &note, &by, v.as_ref(), rv.as_ref())?;
            if wait {
                return wait_for(&r, e.id, None, json);
            }
            let s = r.queue_status(&onto)?;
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
        Some(QueueCmd::Show { id }) => show(&r()?.queue_entry(id)?, json)?,
        Some(QueueCmd::Wait { id, minutes }) => return wait_for(&r()?, id, minutes, json),
        Some(QueueCmd::Remove { id }) => {
            say(&r()?.queue_remove(id, &by)?, json, "is out of the line")?
        }
        Some(QueueCmd::First { id }) => say(&r()?.queue_first(id, &by)?, json, "goes first now")?,
        Some(QueueCmd::Pause { reason }) => {
            let r = r()?;
            r.queue_pause(&onto, Some(&reason), &by)?;
            if json {
                println!("{}", serde_json::to_string(&r.queue_status(&onto)?)?);
            } else {
                println!("nothing lands on {onto} until `sc queue resume`");
            }
        }
        Some(QueueCmd::Resume) => {
            let r = r()?;
            r.queue_pause(&onto, None, &by)?;
            if json {
                println!("{}", serde_json::to_string(&r.queue_status(&onto)?)?);
            } else {
                println!("the queue for {onto} goes on");
            }
        }
        Some(QueueCmd::Log) => {
            let events = r()?.queue_events()?;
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
            name,
            runner_key,
            bench,
            see,
            write,
            whole_computer,
        }) => {
            // The clone it is started in is no business of the tests either,
            // nor is one that cannot be opened.
            let mut closed = vec![];
            let hub = match at {
                Some(p) => {
                    closed.extend(Repo::around(std::path::Path::new("."))?);
                    Repo::open(&p)?
                }
                None => {
                    let r = r()?;
                    closed.push(r.root().to_path_buf());
                    match r.remote() {
                        Some(p) => Repo::open(&p)?,
                        None => r,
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
            let bench = match bench {
                Some(b) => std::path::absolute(b)?,
                None => access::home()?.join("queue").join(hub.bench_name(&onto)?),
            };
            let opts = LanderOpts {
                onto,
                check_limit: Duration::from_secs(minutes.max(1).saturating_mul(60)),
                retries,
                whole_computer,
                see: folders(&see)?,
                write: folders(&write)?,
                closed,
                ..Default::default()
            };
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
            }
            return work(lander, once, json);
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Works through the line until it is empty (`once`) or until stopped.
fn work(mut lander: Lander, once: bool, json: bool) -> Res {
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
    let mut told = None;
    loop {
        let step = match lander.step() {
            Err(_) if is_stopped() => break,
            // Another command is taking its time there; it ends by itself.
            Err(RepoError::Locked(_)) if !once => continue,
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
        if is_stopped() {
            break;
        }
        if idle {
            if once {
                return Ok(ExitCode::SUCCESS);
            }
            let until = Instant::now() + POLL;
            while Instant::now() < until && !is_stopped() {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    if !json {
        println!("stopped. What was being tested is still in line.");
    }
    Ok(ExitCode::SUCCESS)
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

fn wait_for(r: &Repo, id: u64, minutes: Option<u64>, json: bool) -> Res {
    let until =
        minutes.and_then(|m| Instant::now().checked_add(Duration::from_secs(m.saturating_mul(60))));
    loop {
        let e = r.queue_entry(id)?;
        let late = until.is_some_and(|u| Instant::now() >= u);
        if e.state != QueueState::Waiting || late {
            show(&e, json)?;
            return Ok(ExitCode::from(match e.state {
                QueueState::Landed => 0,
                QueueState::Waiting => 2,
                _ => 1,
            }));
        }
        std::thread::sleep(POLL);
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
    let health = match s.health {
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
            e.by.display(),
            stands(e),
            titled(e)
        );
    }
    for e in s.recent.iter().take(SHOWN_DONE) {
        println!("  done     {}  {}{}", e.name(), stands(e), titled(e));
    }
    if s.waiting.is_empty() && s.recent.is_empty() {
        println!("  empty. Put a branch in line with `sc queue add <branch>`");
    }
}
