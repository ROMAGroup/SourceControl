//! `sc agent`: run an agent in the harness of your choice, and see what it
//! did (docs/outside.md). Exit codes: 0 its work is on its branch (or it
//! changed nothing), 1 it failed, was stopped or was refused, 2 usage or
//! setup.

use crate::cli_outside::describe;
use crate::cli_repo::{Who, vault_opt};
use crate::{cli_runner, cli_runs};
use clap::{Subcommand, ValueEnum};
use sc::access::{self, Access, Github, Web, clean_line};
use sc::agent::{self, Ask, Closed, Ending, Outcome, Run};
use sc::env::Local;
use sc::repo::{Repo, utc_time};
use sc::sync::RunWish;
use serde_json::json;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Clone, Copy, ValueEnum)]
pub enum WebArg {
    Off,
    Listed,
    Open,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum GithubArg {
    Off,
    Public,
    Account,
}

/// What an agent may do and gets, however it works.
#[derive(clap::Args)]
pub struct HowArgs {
    /// Branch to start from (default: the current one).
    #[arg(long)]
    from: Option<String>,
    /// Let it edit files and nothing else: no commands, no settings, no
    /// secrets.
    #[arg(long)]
    confined: bool,
    /// Every permission, also where the settings say confined. Its commands
    /// see its copy and your installed tools, not your other files, and
    /// reach package registries and the hosts you listed.
    #[arg(long, visible_alias = "shell", conflicts_with = "confined")]
    full: bool,
    /// Every permission, and its commands reach all that your account can:
    /// every file, your keys and sign-ins, any address.
    #[arg(long, conflicts_with = "confined")]
    whole_computer: bool,
    /// Let its commands read this folder of yours too, such as a compiler
    /// outside the usual places (repeat for more).
    #[arg(long = "see", value_name = "FOLDER")]
    see: Vec<PathBuf>,
    /// Let its commands change this folder of yours too, such as a
    /// compiler's own cache (repeat for more). What it leaves there, your
    /// programs may run later.
    #[arg(long = "write", value_name = "FOLDER")]
    write: Vec<PathBuf>,
    /// Give it the private files. Only web hosts you listed stay open.
    #[arg(long)]
    with_private: bool,
    /// Less of the web than your access file allows.
    #[arg(long, value_enum)]
    web: Option<WebArg>,
    /// Only this host on the web, whatever --web says (repeat for more).
    #[arg(long = "host")]
    hosts: Vec<String>,
    /// Less of GitHub than your access file allows.
    #[arg(long, value_enum)]
    github: Option<GithubArg>,
    /// Pass this variable of your environment on to it, also when it looks
    /// like a credential (repeat for more).
    #[arg(long = "env")]
    env: Vec<String>,
}

pub(crate) fn read_task(task: Option<&str>) -> std::io::Result<String> {
    match task {
        Some("-") | None => {
            let mut t = String::new();
            std::io::stdin().take(1 << 20).read_to_string(&mut t)?;
            Ok(t)
        }
        Some(t) => Ok(t.to_string()),
    }
}

/// As they are without links, for a sandbox to open.
pub(crate) fn folders(v: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    v.iter()
        .map(|p| std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display())))
        .collect()
}

/// What to run, with the settings for what was left out.
fn ask_of(
    repo: &Repo,
    harness: agent::Harness,
    task: String,
    how: HowArgs,
    who: &Who,
) -> Result<Ask, Box<dyn std::error::Error>> {
    let l = Local::load(repo.root())?;
    let model = Some(l.setting("agent.model").to_string()).filter(|m| !m.is_empty());
    Ok(Ask {
        id: None,
        harness,
        task,
        model: who.by().model.or(model),
        from: how.from,
        access: asked_access(how.web, &how.hosts, how.github)?,
        shell: how.full
            || how.whole_computer
            || (!how.confined && l.setting("agent.permissions") == "full"),
        whole_computer: how.whole_computer,
        see: folders(&how.see)?,
        write: folders(&how.write)?,
        inherit: l.setting("inherit").into(),
        rounds: l.setting("agent.rounds").parse()?,
        merge: l.setting("agent.merge") == "on",
        cache: l.setting("agent.cache") == "on",
        private: how.with_private,
        keep: false,
        limit: Duration::from_secs_f64(l.setting("agent.minutes").parse::<f64>()? * 60.0),
        env: how.env,
        project_settings: false,
    })
}

/// What to ask a host for. What is about this computer means nothing there.
fn wish_of(
    agent: String,
    task: String,
    how: HowArgs,
    minutes: Option<u32>,
    who: &Who,
) -> Result<RunWish, String> {
    let own = [
        (how.whole_computer, "--whole-computer"),
        (!how.see.is_empty(), "--see"),
        (!how.write.is_empty(), "--write"),
        (how.with_private, "--with-private"),
        (!how.env.is_empty(), "--env"),
    ];
    if let Some((_, n)) = own.iter().find(|(is, _)| *is) {
        return Err(format!(
            "{n} is for runs on this computer: a run on a host's runner never gets it (docs/runs.md)"
        ));
    }
    Ok(RunWish {
        task,
        agent,
        model: who.by().model,
        from: how.from,
        confined: how.confined,
        web: how.web.map(|w| {
            match w {
                WebArg::Off => "off",
                WebArg::Listed => "listed",
                WebArg::Open => "open",
            }
            .into()
        }),
        github: how.github.map(|g| {
            match g {
                GithubArg::Off => "off",
                GithubArg::Public => "public",
                GithubArg::Account => "account",
            }
            .into()
        }),
        hosts: how.hosts,
        minutes,
    })
}

#[derive(Subcommand)]
pub enum AgentCmd {
    /// Give an agent a task. It works by itself, with every permission, in
    /// its own copy of the current branch (no private files): it sets up,
    /// builds, tests and mends until everything passes. Its work lands on a
    /// branch of its own for you to look at. Pick its model with --model;
    /// `sc settings` has what this uses when you leave it out.
    Run {
        /// What to do. `-` or nothing: read it from standard input.
        task: Option<String>,
        /// claude, codex, gemini, or one you defined (default: the first
        /// installed; `sc agent harnesses` lists them).
        #[arg(long)]
        harness: Option<String>,
        #[command(flatten)]
        how: HowArgs,
        /// Stop it after this many minutes (0.5 is half of one).
        #[arg(long)]
        minutes: Option<f64>,
        /// Send it back at most this often when its work does not pass.
        #[arg(long)]
        rounds: Option<usize>,
        /// Merge its work into the branch it started from when everything
        /// passes and that branch's rules allow it.
        #[arg(long)]
        merge: bool,
        /// Accept settings in the repository that make the harness run
        /// programs.
        #[arg(long)]
        project_settings: bool,
        /// Keep its copy afterwards.
        #[arg(long)]
        keep: bool,
        #[arg(long)]
        json: bool,
    },
    /// Open a run for an agent whose harness is on another computer. It
    /// works here through `sc agent mcp --run ID` (over SSH, for example)
    /// or `sc agent tool`, until it calls `finish` or you close it.
    Open {
        /// What to do. `-` or nothing: read it from standard input.
        task: Option<String>,
        /// What to call the agent.
        #[arg(long, default_value = "remote")]
        name: String,
        /// Not on this computer but on a runner of a host you joined, through
        /// your sign-in to it (docs/runs.md). The repository: the one that
        /// this folder is a copy of, or HOST/NAME.
        #[arg(long, value_name = "HOST")]
        on: Option<String>,
        /// With --on: end it after so many minutes.
        #[arg(long, requires = "on")]
        minutes: Option<u32>,
        #[command(flatten)]
        how: HowArgs,
        #[arg(long)]
        json: bool,
    },
    /// Build, test and commit the work of an open run, and end it.
    Close {
        run: String,
        /// What was done, for the history.
        #[arg(long, default_value = "")]
        words: String,
        /// Also when the build or the tests fail.
        #[arg(long)]
        anyway: bool,
        /// Throw its work away.
        #[arg(long, conflicts_with = "anyway")]
        discard: bool,
        #[arg(long)]
        json: bool,
    },
    /// Stop a run now. What it had done so far is brought to its branch.
    Stop {
        run: String,
        /// The run is on a runner of this joined host (docs/runs.md).
        #[arg(long, value_name = "HOST")]
        on: Option<String>,
        /// With --on: throw its work away.
        #[arg(long, requires = "on")]
        discard: bool,
        #[arg(long)]
        json: bool,
    },
    /// Use one of the tools of a run from a command line: its name, and its
    /// arguments as JSON (`-`: from standard input). Without a name: which
    /// there are.
    Tool {
        #[arg(long)]
        run: Option<String>,
        /// The run is on a runner of this joined host (docs/runs.md).
        #[arg(long, value_name = "HOST")]
        on: Option<String>,
        name: Option<String>,
        #[arg(default_value = "{}")]
        args: String,
    },
    /// Agent runs of this repository, newest first.
    List {
        /// Those of every repository.
        #[arg(long)]
        all: bool,
        /// Yours on the runners of this joined host (docs/runs.md).
        #[arg(long, value_name = "HOST")]
        on: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// One run: what was asked, what it did, what it reached.
    Show {
        run: String,
        /// The run is on a runner of this joined host (docs/runs.md).
        #[arg(long, value_name = "HOST")]
        on: Option<String>,
        /// With --on: what its tools were asked and answered, until now.
        /// (Of a run here, this shows where that is.)
        #[arg(long, requires = "on")]
        transcript: bool,
        #[arg(long)]
        json: bool,
    },
    /// Delete the record and copy of a run. The branch with its work stays.
    Forget {
        run: String,
        /// Also when its copy holds work that is on no branch.
        #[arg(long)]
        force: bool,
    },
    /// Agent programs that can be used, and which are installed.
    Harnesses {
        #[arg(long)]
        json: bool,
    },
    /// Add SourceControl's tools to a harness you use yourself.
    Connect {
        harness: String,
        /// Also the tools that run commands and change this project's
        /// settings. They ask nothing and go around the harness's own rules
        /// for its shell; the commands run in a sandbox that keeps them to
        /// this project.
        #[arg(long)]
        commands: bool,
        /// Those commands may reach all that your account can.
        #[arg(long, requires = "commands")]
        whole_computer: bool,
        /// Print the command instead of running it.
        #[arg(long)]
        print: bool,
    },
    /// Let this computer run agents that people start through a host's
    /// sign-in, from wherever they are (docs/runs.md). Linux only.
    #[command(subcommand)]
    Runner(cli_runner::RunnerCmd),
    /// Waits for the `sc` that runs an agent, to end the agent's programs
    /// should that one be stopped. `sc agent run` starts this itself.
    #[command(hide = true)]
    Guard {
        #[arg(long)]
        run: String,
    },
    /// The tools themselves, over MCP on standard input and output. A
    /// harness starts this; people do not.
    Mcp {
        #[arg(long)]
        run: Option<String>,
        /// The run is on a runner of this joined host (docs/runs.md).
        #[arg(long, value_name = "HOST")]
        on: Option<String>,
        /// Also tools for files, for a harness on another computer.
        #[arg(long)]
        files: bool,
        /// Also tools for commands and settings, outside a run.
        #[arg(long)]
        commands: bool,
        /// Those commands may reach all that your account can.
        #[arg(long, requires = "commands")]
        whole_computer: bool,
    },
}

/// Progress, for whoever watches. Nobody watching (`| head -1`, a closed
/// terminal) is no reason to stop, as `eprintln!` would.
pub(crate) fn note(s: &str) {
    let _ = writeln!(std::io::stderr(), "{s}");
}

/// The same for what a finished run prints: it is on record already.
fn say(s: &str) {
    let _ = writeln!(std::io::stdout(), "{s}");
}

pub(crate) type Res = Result<ExitCode, Box<dyn std::error::Error>>;

fn here() -> Result<Repo, Box<dyn std::error::Error>> {
    Ok(Repo::discover(&std::env::current_dir()?)?)
}

pub(crate) fn asked_access(
    web: Option<WebArg>,
    hosts: &[String],
    github: Option<GithubArg>,
) -> Result<Access, String> {
    // `narrowed` takes the stricter of this and the person's own limits, so
    // what is not asked for must be the widest there is.
    let mut lines = String::new();
    for h in hosts {
        lines.push_str(&format!("host {h}\n"));
    }
    let mut a = Access::parse(&lines)?;
    a.web = match web {
        Some(WebArg::Off) => Web::Off,
        Some(WebArg::Listed) => Web::Listed,
        // Naming hosts means only those, also next to `--web open`.
        _ if !hosts.is_empty() => Web::Listed,
        _ => Web::Open,
    };
    a.github = match github {
        Some(GithubArg::Off) => Github::Off,
        Some(GithubArg::Public) => Github::Public,
        _ => Github::Account,
    };
    Ok(a)
}

pub(crate) fn outcome_text(o: Outcome) -> &'static str {
    match o {
        Outcome::Running => "running",
        Outcome::Done => "done",
        Outcome::NoChanges => "no changes",
        Outcome::Failed => "failed",
        Outcome::TimedOut => "timed out",
        Outcome::Refused => "refused",
        Outcome::Stopped => "stopped",
    }
}

fn used(r: &Run) -> String {
    let mut s = String::new();
    if r.usage.output_tokens > 0 {
        s = format!(
            "{} tokens read, {} written",
            r.usage.input_tokens, r.usage.output_tokens
        );
    }
    if let Some(c) = r.usage.cost_usd {
        s.push_str(&format!(" (about ${c:.2} at the maker's public prices)"));
    }
    s
}

fn report(r: &Run) -> String {
    let mut s = format!("{}: {}", r.id, outcome_text(r.outcome));
    if let Some(w) = &r.why {
        s.push_str(&format!("\n  {}", clean_line(w)));
    }
    if !r.summary.is_empty() {
        s.push_str(&format!("\n\nThe agent says:\n{}\n", r.summary));
    }
    for c in &r.checks {
        s.push_str(&format!(
            "\n{} {} in {:.1} s ({})",
            c.name,
            if c.passed { "passed" } else { "FAILED" },
            c.seconds,
            c.job
        ));
    }
    if r.sent_back > 0 {
        s.push_str(&format!("\nsent back {} time(s) before that", r.sent_back));
    }
    for n in &r.notes {
        s.push_str(&format!("\nNOTE: {}", clean_line(n)));
    }
    if r.merged {
        s.push_str(&format!("\nmerged into {}", r.base_branch));
    }
    if r.commit.is_some() {
        s.push_str(&format!(
            "\n{} file(s) changed on {}:",
            r.files.len() + r.more_files,
            r.branch
        ));
        for f in r.files.iter().take(30) {
            s.push_str(&format!("\n  {:<9} {}", f.change, clean_line(&f.path)));
        }
        let n = r.files.len() + r.more_files;
        if n > 30 {
            s.push_str(&format!("\n  and {} more", n - 30));
        }
    }
    if !r.left_out.is_empty() {
        s.push_str(&format!(
            "\nNOT on the branch, because they are private here, never stored (keys, .env, `never` rules), no plain files, or named in letters that cannot be stored as they are: {}{}. They are in {}",
            r.left_out
                .iter()
                .map(|p| clean_line(p))
                .collect::<Vec<_>>()
                .join(", "),
            if r.more_left_out > 0 {
                format!(" and {} more", r.more_left_out)
            } else {
                String::new()
            },
            r.workspace.display()
        ));
    } else if matches!(
        r.outcome,
        Outcome::Refused | Outcome::Stopped | Outcome::Failed | Outcome::TimedOut
    ) && r.workspace.is_dir()
    {
        s.push_str(&format!(
            "\nIts copy is still in {}{}",
            r.workspace.display(),
            // The clone was put in it, in place of what the agent made.
            if r.workspace.with_file_name("repo").exists() {
                ""
            } else {
                " (`sc status` works there)"
            }
        ));
    }
    s
}

pub fn agent(cmd: AgentCmd, who: &Who) -> Res {
    match cmd {
        AgentCmd::Run {
            task,
            harness,
            how,
            minutes,
            rounds,
            merge,
            project_settings,
            keep,
            json,
        } => {
            let task = read_task(task.as_deref())?;
            if minutes.is_some_and(|m| !(m > 0.0 && m <= 7.0 * 24.0 * 60.0)) {
                return Err("--minutes takes more than 0 and at most a week (10080)".into());
            }
            let repo = here()?;
            let v = if how.with_private { vault_opt()? } else { None };
            let set = Local::load(repo.root())?;
            let harness = harness
                .or_else(|| Some(set.setting("agent.harness").to_string()))
                .filter(|h| !h.is_empty());
            let mut ask = ask_of(&repo, agent::choose(harness.as_deref())?, task, how, who)?;
            ask.keep = keep;
            ask.project_settings = project_settings;
            ask.merge |= merge;
            if let Some(m) = minutes {
                ask.limit = Duration::from_secs_f64(m * 60.0);
            }
            if let Some(n) = rounds {
                ask.rounds = n.min(20);
            }
            if !json {
                note(&format!(
                    "{} is working in its own copy{}",
                    ask.harness.name(),
                    if ask.shell {
                        ""
                    } else {
                        ", confined to its files"
                    }
                ));
                let n = repo.status()?.len();
                if n > 0 {
                    note(&format!(
                        "{n} change(s) here are not committed, so it does not see them (`sc commit` first if it should)"
                    ));
                }
            }
            let r = agent::run(&repo, &ask, &who.by(), v.as_ref(), &mut |s| {
                if !json {
                    note(&format!("  {s}"));
                }
            })?;
            if json {
                say(&serde_json::to_string(&r)?);
            } else {
                say(&report(&r));
                if r.commit.is_some() && !r.merged {
                    say(&format!(
                        "\nLook at it:  sc diff {} {}\nTake it:     sc merge {}",
                        &r.base[..12],
                        r.branch,
                        r.branch
                    ));
                }
                say(&format!("What it did: sc agent show {}", r.id));
            }
            return Ok(ExitCode::from(u8::from(!matches!(
                r.outcome,
                Outcome::Done | Outcome::NoChanges
            ))));
        }
        AgentCmd::Open {
            task,
            name,
            how,
            json,
            on: Some(on),
            minutes,
        } => {
            let wish = wish_of(name, read_task(task.as_deref())?, how, minutes, who)?;
            return cli_runs::open(&on, wish, json);
        }
        AgentCmd::Open {
            task,
            name,
            how,
            json,
            on: None,
            minutes: _,
        } => {
            let repo = here()?;
            let v = if how.with_private { vault_opt()? } else { None };
            let ask = ask_of(
                &repo,
                agent::remote(&name)?,
                read_task(task.as_deref())?,
                how,
                who,
            )?;
            let agent::Opened {
                run: r,
                briefing: words,
                ..
            } = agent::open(&repo, &ask, &who.by(), v.as_ref(), &mut |s| {
                note(&format!("  {s}"));
            })?;
            if json {
                println!("{}", json!({ "run": r, "briefing": words }));
            } else {
                println!(
                    "opened {}\nTools for a harness elsewhere (over SSH, say):  sc agent mcp --run {}\nOr one at a time:  sc agent tool --run {} NAME '{{...}}'\nClose it yourself:  sc agent close {}\n\nWhat to tell the agent:\n{words}",
                    r.id, r.id, r.id, r.id
                );
            }
        }
        AgentCmd::Close {
            run,
            words,
            anyway,
            discard,
            json,
        } => {
            let was = agent::read(&run)?;
            let v = if was.private { vault_opt()? } else { None };
            let repo = Repo::open(&was.repo)?;
            let how = match (anyway, discard) {
                (_, true) => Ending::Discard,
                (true, _) => Ending::Anyway,
                _ => Ending::Judged,
            };
            let c = agent::close(&repo, &run, &words, v.as_ref(), &how, &mut |s| {
                note(&format!("  {s}"));
            })?;
            match c {
                Closed::Over(r) if json => println!("{}", serde_json::to_string(&r)?),
                Closed::Over(r) => println!("{}", report(&r)),
                Closed::NotYet(why) => {
                    eprintln!("sc: {run} stays open: {why}");
                    return Ok(ExitCode::from(1));
                }
            }
        }
        AgentCmd::Stop {
            run,
            on: Some(on),
            discard,
            json,
        } => return cli_runs::stop(&on, &run, discard, json),
        AgentCmd::Stop { run, json, .. } => {
            let r = agent::stop(&run)?;
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                println!("{}", report(&r));
            }
        }
        AgentCmd::Tool {
            run,
            on: Some(on),
            name,
            args,
        } => return cli_runs::one(&on, run.as_deref(), name.as_deref(), &args),
        AgentCmd::Tool {
            run, name, args, ..
        } => {
            return crate::mcp::one(run.as_deref(), name.as_deref(), &args, who);
        }
        AgentCmd::List {
            on: Some(on), json, ..
        } => return cli_runs::list(&on, json),
        AgentCmd::List { all, json, .. } => {
            let root = if all {
                None
            } else {
                Some(here()?.root().to_path_buf())
            };
            let v = agent::list(root.as_deref())?;
            for id in agent::damaged()? {
                eprintln!(
                    "sc: the record of run {id} cannot be read; `sc agent forget {id} --force` deletes it"
                );
            }
            if json {
                println!("{}", serde_json::to_string(&v)?);
            } else if v.is_empty() {
                println!("no agent has run here yet (`sc agent run \"...\"`)");
            } else {
                for r in &v {
                    println!(
                        "{}  {:<10} {:<28} {}",
                        utc_time(r.started),
                        outcome_text(r.outcome),
                        r.id,
                        clean_line(&r.task).chars().take(60).collect::<String>()
                    );
                }
            }
        }
        AgentCmd::Show {
            run,
            on: Some(on),
            transcript,
            json,
        } => {
            return match transcript {
                true => cli_runs::transcript(&on, &run, json),
                false => cli_runs::show(&on, &run, json),
            };
        }
        AgentCmd::Show { run, json, .. } => {
            let r = agent::read(&run)?;
            let reached = access::records(Some(&r.id), 1000)?;
            if json {
                println!(
                    "{}",
                    json!({ "run": r, "reached": reached, "transcript": agent::transcript(&r.id)? })
                );
            } else {
                println!("{}", report(&r));
                println!(
                    "\nAsked by {} for {} at {}:\n{}",
                    clean_line(r.person.as_deref().unwrap_or("someone")),
                    r.repo.display(),
                    utc_time(r.started),
                    r.task
                );
                println!("\n{}", describe(&r.access).trim_end());
                println!(
                    "  files   {}\n  rights  {}",
                    if r.private {
                        "private ones too"
                    } else {
                        "public ones only"
                    },
                    match (r.shell, r.commands, r.whole_computer) {
                        (_, _, true) => "every permission, with all that your account can reach",
                        (true, ..) => "every permission; commands see its copy and your tools",
                        (_, true, _) =>
                            "confined to its files; commands by the harness's own rules",
                        _ => "confined to its files",
                    }
                );
                println!("\nReached ({}):", reached.len());
                for e in reached.iter().rev() {
                    let outcome = match e.status {
                        Some(s) if s >= 400 => format!("got {s}"),
                        _ => clean_line(&e.outcome),
                    };
                    println!(
                        "  {:<8} {:<14} {}{}",
                        outcome,
                        clean_line(&e.tool),
                        clean_line(&e.target),
                        e.why
                            .as_deref()
                            .map(|w| format!("  ({})", clean_line(w)))
                            .unwrap_or_default()
                    );
                }
                if !used(&r).is_empty() {
                    println!("\nUsed {}", used(&r));
                }
                println!(
                    "Everything it said and did: {}",
                    agent::transcript(&r.id)?.display()
                );
            }
        }
        AgentCmd::Forget { run, force } => {
            agent::forget(&run, force)?;
            println!("forgot {run}; what it brought to a branch stays there");
        }
        AgentCmd::Harnesses { json } => {
            let v = agent::harnesses()?;
            if json {
                // The one a run here gets when none is named. Also outside
                // a repository, where only what is installed counts.
                let set = here()
                    .ok()
                    .and_then(|r| Local::load(r.root()).ok())
                    .map(|l| l.setting("agent.harness").to_string())
                    .filter(|h| !h.is_empty());
                let used = set.or_else(|| {
                    v.iter()
                        .find(|h| h.find().is_some())
                        .map(|h| h.name().to_string())
                });
                let l: Vec<_> = v
                    .iter()
                    .map(|h| {
                        json!({ "name": h.name(), "program": h.find(),
                            "default": Some(h.name()) == used.as_deref() })
                    })
                    .collect();
                println!("{}", serde_json::to_string(&l)?);
            } else {
                for h in &v {
                    match h.find() {
                        Some(p) => println!("{:<10} {}", h.name(), p.display()),
                        None => println!("{:<10} not installed", h.name()),
                    }
                }
                println!(
                    "Another program: define it in {}",
                    access::home()?.join(agent::HARNESS_FILE).display()
                );
            }
        }
        AgentCmd::Connect {
            harness,
            commands,
            whole_computer,
            print,
        } => {
            let h = agent::choose(Some(&harness))?;
            let (name, args) = agent::connect_command(&h, commands, whole_computer)?;
            let shown = std::iter::once(&name)
                .chain(&args)
                .map(|a| {
                    if a.contains(' ') {
                        format!("\"{a}\"")
                    } else {
                        a.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            if print {
                println!("{shown}");
                return Ok(ExitCode::SUCCESS);
            }
            if who.by().agent.is_some() {
                eprintln!("sc: a person connects a harness, not an agent");
                return Ok(ExitCode::from(1));
            }
            let p = h
                .find()
                .ok_or_else(|| format!("{name} is not installed, or not on PATH"))?;
            let ok = sc::started::program(p).args(&args).status()?.success();
            if !ok {
                return Err(format!("{name} did not take it. The command was: {shown}").into());
            }
            println!(
                "{} has SourceControl's tools now, within the limits `sc reach` shows",
                h.name()
            );
        }
        AgentCmd::Runner(cmd) => return cli_runner::runner(cmd, who),
        AgentCmd::Guard { run } => agent::stand_guard(&run)?,
        AgentCmd::Mcp {
            run, on: Some(on), ..
        } => return cli_runs::serve(&on, run.as_deref()),
        AgentCmd::Mcp {
            run,
            files,
            commands,
            whole_computer,
            ..
        } => {
            let commands = commands.then_some(whole_computer);
            crate::mcp::serve(run.as_deref(), files, commands, who)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
