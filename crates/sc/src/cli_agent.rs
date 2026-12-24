//! `sc agent`: run an agent in the harness of your choice, and see what it
//! did (docs/outside.md). Exit codes: 0 its work is on its branch (or it
//! changed nothing), 1 it failed, was stopped or was refused, 2 usage or
//! setup.

use crate::cli_outside::describe;
use crate::cli_repo::{Who, vault_opt};
use clap::{Subcommand, ValueEnum};
use sc::access::{self, Access, Github, Web, clean_line};
use sc::agent::{self, Ask, Outcome, Run};
use sc::repo::{Repo, utc_time};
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

#[derive(Subcommand)]
pub enum AgentCmd {
    /// Give an agent a task. It works in its own copy of the current branch
    /// (no private files), can read the web and GitHub within your limits,
    /// and its work lands on a branch of its own for you to look at. Pick
    /// its model with --model.
    Run {
        /// What to do. `-` or nothing: read it from standard input.
        task: Option<String>,
        /// claude, codex, gemini, or one you defined (default: the first
        /// installed; `sc agent harnesses` lists them).
        #[arg(long)]
        harness: Option<String>,
        /// Branch to start from (default: the current one).
        #[arg(long)]
        from: Option<String>,
        /// Let it run commands, such as builds and tests. They work in its
        /// copy, see your installed tools but not your other files, and
        /// reach package registries and the hosts you listed.
        #[arg(long)]
        shell: bool,
        /// Let its commands reach all that your account can: every file,
        /// your keys and sign-ins, any address. Implies --shell.
        #[arg(long)]
        whole_computer: bool,
        /// Let its commands read this folder of yours too, such as a
        /// compiler outside the usual places (repeat for more).
        #[arg(long = "see", value_name = "FOLDER")]
        see: Vec<PathBuf>,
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
        /// Stop it after this many minutes (0.5 is half of one).
        #[arg(long, default_value_t = 60.0)]
        minutes: f64,
        /// Pass this variable of your environment on to it (repeat for
        /// more). The rest of your environment stays with you.
        #[arg(long = "env")]
        env: Vec<String>,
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
    /// Agent runs of this repository, newest first.
    List {
        /// Those of every repository.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// One run: what was asked, what it did, what it reached.
    Show {
        run: String,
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
        /// Print the command instead of running it.
        #[arg(long)]
        print: bool,
    },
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
    },
}

/// Progress, for whoever watches. Nobody watching (`| head -1`, a closed
/// terminal) is no reason to stop, as `eprintln!` would.
fn note(s: &str) {
    let _ = writeln!(std::io::stderr(), "{s}");
}

/// The same for what a finished run prints: it is on record already.
fn say(s: &str) {
    let _ = writeln!(std::io::stdout(), "{s}");
}

type Res = Result<ExitCode, Box<dyn std::error::Error>>;

fn here() -> Result<Repo, Box<dyn std::error::Error>> {
    Ok(Repo::discover(&std::env::current_dir()?)?)
}

fn asked_access(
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

fn outcome_text(o: Outcome) -> &'static str {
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
            from,
            shell,
            whole_computer,
            see,
            with_private,
            web,
            hosts,
            github,
            minutes,
            env,
            project_settings,
            keep,
            json,
        } => {
            let task = match task.as_deref() {
                Some("-") | None => {
                    let mut t = String::new();
                    std::io::stdin().take(1 << 20).read_to_string(&mut t)?;
                    t
                }
                Some(t) => t.to_string(),
            };
            if !(minutes > 0.0 && minutes <= 7.0 * 24.0 * 60.0) {
                return Err("--minutes takes more than 0 and at most a week (10080)".into());
            }
            let repo = here()?;
            let v = if with_private { vault_opt()? } else { None };
            let ask = Ask {
                harness: agent::choose(harness.as_deref())?,
                task,
                model: who.by().model,
                from,
                access: asked_access(web, &hosts, github)?,
                shell,
                whole_computer,
                see: see
                    .iter()
                    .map(|p| std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display())))
                    .collect::<Result<_, _>>()?,
                private: with_private,
                keep,
                limit: Duration::from_secs_f64(minutes * 60.0),
                env,
                project_settings,
            };
            if !json {
                note(&format!(
                    "{} is working in its own copy",
                    ask.harness.name()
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
                if r.commit.is_some() {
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
        AgentCmd::List { all, json } => {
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
        AgentCmd::Show { run, json } => {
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
                    "  files   {}\n  shell   {}",
                    if r.private {
                        "private ones too"
                    } else {
                        "public ones only"
                    },
                    match (r.commands, r.whole_computer) {
                        (false, _) => "no",
                        (true, true) => "yes, with all that your account can reach",
                        (true, false) if r.shell => "yes",
                        (true, false) => "yes, by the harness's own rules (no --shell)",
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
                let l: Vec<_> = v
                    .iter()
                    .map(|h| json!({ "name": h.name(), "program": h.find() }))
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
        AgentCmd::Connect { harness, print } => {
            let h = agent::choose(Some(&harness))?;
            let (name, args) = agent::connect_command(&h)?;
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
        AgentCmd::Guard { run } => agent::stand_guard(&run)?,
        AgentCmd::Mcp { run } => crate::mcp::serve(run.as_deref(), who)?,
    }
    Ok(ExitCode::SUCCESS)
}
