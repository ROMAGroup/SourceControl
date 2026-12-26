//! `sc agent runner ...`: this computer runs agents that people start through a
//! host's sign-in (docs/runs.md).

use crate::cli_agent::{GithubArg, WebArg, asked_access, note, outcome_text};
use crate::cli_repo::Who;
use clap::Subcommand;
use sc::agent::{self, Closed, Ending, Outcome, Run};
use sc::jobs;
use sc::repo::{By, Repo};
use sc::runner::{self, Order, Settings, Tell, Told};
use sc::sync::RunEnd;
use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc;
use std::time::Duration;

/// What to do as a runner.
#[derive(Subcommand)]
pub enum RunnerCmd {
    /// Take runs from a joined host, until it is stopped
    Work {
        /// The host, as `sc host list` names it.
        host: String,
    },
    /// Whether this computer can be a runner, and what each run may take
    Check,
    /// Work of runs that is on no branch: the right to it was taken away, or it
    /// did not get to the host
    Kept,
    /// The repository for a run. `sc agent runner work` starts this itself.
    #[command(hide = true)]
    Copy,
    /// One run. `sc agent runner work` starts this itself.
    #[command(hide = true)]
    One,
    /// Ends what a run left. `sc agent runner work` starts this itself.
    #[command(hide = true)]
    End,
    /// The same, and only its work stays. `sc agent runner work` starts this
    /// itself.
    #[command(hide = true)]
    Clear,
    /// Its work goes home. `sc agent runner work` starts this itself.
    #[command(hide = true)]
    Bring,
    /// Waits for its place, then starts COMMAND and ends what is left of it
    #[command(hide = true)]
    Into {
        #[arg(last = true)]
        command: Vec<std::ffi::OsString>,
    },
}

type Res<T> = Result<T, Box<dyn std::error::Error>>;

pub fn runner(cmd: RunnerCmd, who: &Who) -> Res<ExitCode> {
    match cmd {
        RunnerCmd::Work { host } => {
            if who.by().agent.is_some() {
                return Err("a person starts a runner, not an agent".into());
            }
            let s = Settings::load()?;
            note(&format!("taking runs from {host}, {} at once", s.at_once));
            runner::work(&host, &s, &|l| note(l))?;
        }
        RunnerCmd::Check => {
            let s = Settings::load()?;
            println!(
                "{} runs at once, each with at most:\n  {} minutes\n  {} GB of memory\n  {} processes and threads\n  {} GB of disk, and {} GB stay free",
                s.at_once, s.minutes, s.memory_gb, s.processes, s.disk_gb, s.free_gb
            );
            println!("Other numbers: ~/.sc/{} (docs/runs.md)\n", runner::FILE);
            let why = runner::missing(&s);
            for w in &why {
                println!("NOT READY: {w}");
            }
            if !why.is_empty() {
                return Ok(ExitCode::from(1));
            }
            println!("this computer can be a runner");
            if s.given.debug {
                println!("runs may debug programs");
            }
            if !s.given.language.is_empty() {
                println!(
                    "runs may start these language servers: {}",
                    s.given.language.join(", ")
                );
            }
            for w in runner::without(&s) {
                println!("NOTE: {w}");
            }
        }
        RunnerCmd::Kept => {
            let all = runner::kept()?;
            for (at, about) in &all {
                println!("{}", at.display());
                for l in about.lines() {
                    println!("  {}", sc::access::clean_line(l));
                }
            }
            if all.is_empty() {
                println!("nothing is kept here");
            }
        }
        RunnerCmd::Copy => step(runner::copy)?,
        RunnerCmd::Bring => step(runner::bring)?,
        RunnerCmd::End => runner::tidy(false)?,
        RunnerCmd::Clear => runner::tidy(true)?,
        #[cfg(target_os = "linux")]
        RunnerCmd::Into { command } => return Ok(ExitCode::from(runner::into(&command)?)),
        #[cfg(not(target_os = "linux"))]
        RunnerCmd::Into { .. } => return Err("there is no runner on this system".into()),
        RunnerCmd::One => one()?,
    }
    Ok(ExitCode::SUCCESS)
}

fn say(t: &Told) -> Res<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, t)?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn over(r: &Run) -> Told {
    let words = crate::mcp::over_text(r);
    let said = if r.summary.is_empty() {
        words
    } else {
        format!("{words}\n\n{}", r.summary)
    };
    Told::Over(RunEnd {
        outcome: outcome_text(r.outcome).into(),
        words: said.chars().take(10_000).collect(),
        commit: r.commit.clone(),
    })
}

fn first() -> Res<Order> {
    let mut l = String::new();
    std::io::stdin().read_line(&mut l)?;
    Ok(serde_json::from_str(&l)?)
}

/// A step that goes to the host.
fn step(f: fn(&Order) -> Result<(), sc::remote::RemoteError>) -> Res<()> {
    let o = first()?;
    // Whoever started this is gone when there is nothing more to read.
    std::thread::spawn(|| {
        for l in std::io::stdin().lines() {
            if l.is_err() {
                break;
            }
        }
        std::process::exit(1);
    });
    f(&o)?;
    Ok(())
}

/// Says what is new in the transcript of the run `id`.
fn note_down(notes: &mut runner::Notes, id: &str) -> Res<()> {
    let all = match std::fs::read(agent::transcript(id)?) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(e) => return Err(e.into()),
    };
    for (at, text) in notes.of(&all) {
        say(&Told::Noted(at, text))?;
    }
    Ok(())
}

/// The run that the first line of the input names, in the copy beside its
/// settings. The rest of the input are messages for its tools.
fn one() -> Res<()> {
    let from = std::io::stdin();
    let Order {
        id,
        order,
        at,
        given,
        ..
    } = first()?;
    if at.is_some() {
        return Err("the program that has the tools must not know the way to the host".into());
    }
    let w = order.wish;
    let web = match w.web.as_deref() {
        Some("off") => Some(WebArg::Off),
        Some("listed") => Some(WebArg::Listed),
        _ => None,
    };
    // Never as the owner of this computer.
    let github = match w.github.as_deref() {
        Some("off") => GithubArg::Off,
        _ => GithubArg::Public,
    };
    let ask = agent::Ask {
        id: Some(id.clone()),
        harness: agent::remote(&w.agent)?,
        task: w.task,
        model: w.model,
        from: Some(order.from),
        access: asked_access(web, &w.hosts, Some(github))?,
        shell: !w.confined,
        whole_computer: false,
        see: vec![],
        write: vec![],
        inherit: "basic".into(),
        rounds: 0,
        merge: false,
        cache: false,
        private: false,
        keep: false,
        limit: Duration::from_secs(24 * 3600),
        env: vec![],
        project_settings: false,
    };
    std::env::set_current_dir(runner::COPY)?;
    let repo = Repo::open(&std::env::current_dir()?)?;
    let person = By {
        person: Some(order.person),
        ..By::default()
    };

    // Read beside the work: that it is to end concerns what runs now.
    let (tx, rx) = mpsc::channel();
    let ending = Arc::new(AtomicBool::new(false));
    let (ends, its) = (ending.clone(), id.clone());
    std::thread::spawn(move || {
        for l in from.lines() {
            let t = l.ok().and_then(|l| serde_json::from_str::<Tell>(&l).ok());
            let Some(t) = t else { break };
            if matches!(t, Tell::End(_)) {
                ends.store(true, SeqCst);
                let (ends, id) = (ends.clone(), its.clone());
                // What a tool that is under way starts next, too.
                std::thread::spawn(move || {
                    while ends.load(SeqCst) {
                        let _ = jobs::stop_run(&id);
                        std::thread::sleep(Duration::from_millis(500));
                    }
                });
            }
            if tx.send(t).is_err() {
                return;
            }
        }
        // Whoever started this is gone, and nobody takes the work.
        let _ = jobs::stop_run(&its);
        std::process::exit(1);
    });

    let agent::Opened { run: r, facts, .. } = agent::open(&repo, &ask, &person, None, &mut |_| {})?;
    let tools = crate::mcp::tools_of(&r.id, given, ending.clone())?;
    say(&Told::Began(facts))?;
    let mut notes = runner::Notes::default();
    for t in rx {
        match t {
            Tell::Say(n, line) => {
                let a = tools(&line).unwrap_or_default();
                note_down(&mut notes, &r.id)?;
                let now = agent::read(&r.id)?;
                if now.outcome != Outcome::Running {
                    return say(&over(&now));
                }
                say(&Told::Answer(n, a))?;
            }
            Tell::End(why) => {
                ending.store(false, SeqCst);
                // With what it started: nothing changes the work from here on.
                drop(tools);
                let how = Ending::Unjudged(why);
                let c = agent::close(&repo, &r.id, "", None, &how, &mut |_| {})?;
                note_down(&mut notes, &r.id)?;
                return match c {
                    Closed::Over(r) => say(&over(&r)),
                    Closed::NotYet(why) => Err(why.into()),
                };
            }
        }
    }
    Ok(())
}
