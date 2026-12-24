//! `sc web` and `sc reach`: reading the web, and what agents may and did
//! reach (docs/outside.md). Exit codes: 0 ok, 1 refused or the page answered
//! with an error, 2 usage, setup or network trouble.

use crate::cli_repo::Who;
use clap::Subcommand;
use sc::access::{self, Access, AccessError, Outside};
use sc::agent::AgentError;
use sc::github::GithubError;
use sc::net::NetError;
use sc::repo::{Repo, RepoError};
use sc::web;
use std::path::Path;
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum WebCmd {
    /// Print a web page as plain text. An agent may only open what your
    /// access file allows (`sc reach`), and every page it opens is recorded.
    Fetch {
        url: String,
        /// Start at this character of the text (for long pages).
        #[arg(long, default_value_t = 0)]
        from: usize,
        /// Most characters to print.
        #[arg(long, default_value_t = web::DEFAULT_CHARS)]
        chars: usize,
        /// Print HTML as it is instead of as text.
        #[arg(long)]
        raw: bool,
        #[arg(long)]
        json: bool,
    },
    /// Save a file from the web (a picture, a font, a release file) into
    /// this repository, with a record of where it came from.
    Save {
        url: String,
        /// File or folder to save it as or in.
        dest: Option<String>,
        /// The licence its page names, as an SPDX id (CC0-1.0, MIT...).
        #[arg(long)]
        license: Option<String>,
        #[arg(long)]
        force: bool,
        #[arg(long, default_value_t = 512)]
        max_mb: u64,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum ReachCmd {
    /// What agents may reach, and where to change it (the default).
    Show {
        #[arg(long)]
        json: bool,
    },
    /// What agents did reach, and what was refused, newest first.
    Log {
        /// Only this agent run.
        #[arg(long)]
        run: Option<String>,
        /// Only what was refused.
        #[arg(long)]
        refused: bool,
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

type Res = Result<ExitCode, Box<dyn std::error::Error>>;

/// Turns an error into its message and exit code. For an agent, what may
/// hold a name or a sentence that GitHub or a repository chose is marked as
/// someone else's, like every other word of theirs.
pub fn finish(r: Res, who: &Who) -> ExitCode {
    match r {
        Ok(c) => c,
        Err(e) => {
            let theirs = e.is::<RepoError>()
                || matches!(e.downcast_ref::<GithubError>(), Some(g) if !matches!(g, GithubError::Access(_)));
            if theirs && who.by().agent.is_some() {
                eprintln!(
                    "sc: it did not work. {}",
                    sc::web::for_agent(
                        "this message, which can hold names chosen on GitHub",
                        &e.to_string()
                    )
                );
            } else {
                // Nobody may be reading any more; the exit code still counts.
                let _ =
                    std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("sc: {e}\n"));
            }
            let net = |e: &AccessError| {
                matches!(
                    e,
                    AccessError::Net(NetError::Refused(_) | NetError::NotAllowed(_))
                )
            };
            let code = match e.downcast_ref::<AgentError>() {
                Some(AgentError::Refused(_)) => Some(1),
                Some(AgentError::Repo(r)) => Some(r.exit_code()),
                Some(AgentError::Access(a)) if net(a) => Some(1),
                _ => None,
            };
            let code = code.unwrap_or(
                match (
                    e.downcast_ref::<AccessError>(),
                    e.downcast_ref::<GithubError>(),
                    e.downcast_ref::<RepoError>(),
                ) {
                    (Some(a), _, _) | (_, Some(GithubError::Access(a)), _) if net(a) => 1,
                    (_, Some(GithubError::Refused(_)), _) => 1,
                    (_, Some(GithubError::Repo(r)), _) | (_, _, Some(r)) => r.exit_code(),
                    _ => 2,
                },
            );
            ExitCode::from(code)
        }
    }
}

/// True when an agent in `dir` can read private files: in the working
/// folder, in this repository's history, in the vault when it is open to
/// this program, or, outside a repository, an `.env` or key file near by.
pub fn private_here(dir: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    if sc::config::vault_is_set() {
        return Ok(true);
    }
    match Repo::discover(dir) {
        Ok(r) => Ok(r.has_private_files()? || r.has_private_history()?),
        Err(RepoError::Setup(_)) => Ok(sc::policy::secret_files_near(dir)?),
        Err(e) => Err(e.into()),
    }
}

/// Whoever is asking, for a command typed in the current folder.
pub fn outside(who: &Who) -> Result<Outside, Box<dyn std::error::Error>> {
    let by = who.by();
    let private = by.agent.is_some() && private_here(&std::env::current_dir()?)?;
    Ok(Outside::new(&by, None, None, private)?)
}

pub fn web(cmd: WebCmd, who: &Who) -> Res {
    match cmd {
        WebCmd::Save {
            url,
            dest,
            license,
            force,
            max_mb,
            json,
        } => crate::cli_github::web_save(
            &url,
            dest.as_deref(),
            license.as_deref(),
            force,
            max_mb,
            json,
            who,
        ),
        WebCmd::Fetch {
            url,
            from,
            chars,
            raw,
            json,
        } => {
            let out = outside(who)?;
            let agent = out.access.is_some();
            let p = web::fetch(&out, &url, web::Part { from, chars, raw })?;
            if json {
                let mut v = serde_json::to_value(&p)?;
                v["untrusted"] = true.into();
                println!("{v}");
            } else {
                let title = if p.title.is_empty() || from > 0 {
                    String::new()
                } else {
                    format!("{}\n\n", p.title)
                };
                let text = format!("{title}{}", p.text);
                if agent {
                    println!("{}", p.for_agent(&text));
                } else {
                    println!("{text}");
                }
                let end = p.from + p.text.chars().count();
                if end < p.total {
                    eprintln!(
                        "characters {} to {end} of {}; --from {end} gives the next part",
                        p.from, p.total
                    );
                }
                if p.cut {
                    eprintln!("the page is larger than what is read; its end is missing");
                }
            }
            Ok(if p.status < 400 {
                ExitCode::SUCCESS
            } else {
                eprintln!("sc: the site answered with status {}", p.status);
                ExitCode::from(1)
            })
        }
    }
}

pub fn reach(cmd: Option<ReachCmd>) -> Res {
    match cmd.unwrap_or(ReachCmd::Show { json: false }) {
        ReachCmd::Show { json } => {
            let a = Access::load()?;
            let path = access::home()?.join(access::ACCESS_FILE);
            let closed = sc::agent::closed_places()?;
            if json {
                let closed: Vec<_> = closed
                    .iter()
                    .map(|(p, there)| serde_json::json!({ "path": p, "there": there }))
                    .collect();
                println!(
                    "{}",
                    serde_json::json!({
                        "file": path, "exists": path.is_file(), "access": a, "closed": closed,
                    })
                );
                return Ok(ExitCode::SUCCESS);
            }
            print!("{}", describe(&a));
            for (p, there) in &closed {
                let there = if *there { "" } else { "   (there is none)" };
                println!("  closed  {}{there}", p.display());
            }
            if path.is_file() {
                println!("Set in {}", path.display());
            } else {
                println!(
                    "These are the defaults. To change them, write {} (see docs/outside.md)",
                    path.display()
                );
            }
        }
        ReachCmd::Log {
            run,
            refused,
            limit,
            json,
        } => {
            let all = if refused { usize::MAX } else { limit };
            let mut v = access::records(run.as_deref(), all)?;
            if refused {
                v.retain(|e| e.outcome == "refused");
                v.truncate(limit);
            }
            if json {
                println!("{}", serde_json::to_string(&v)?);
            } else if v.is_empty() {
                println!("no agent has reached outside yet");
            } else {
                for e in v {
                    let who = access::clean_line(e.agent.as_deref().unwrap_or("agent"));
                    let mut line = format!(
                        "{}  {:<7} {who}  {}  {}",
                        sc::repo::utc_time(e.time),
                        access::clean_line(&e.outcome),
                        access::clean_line(&e.tool),
                        access::clean_line(&e.target),
                    );
                    if let Some(w) = &e.why {
                        line.push_str(&format!("  ({})", access::clean_line(w)));
                    } else {
                        line.push_str(&format!("  {} bytes", e.bytes));
                    }
                    println!("{line}");
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The limits in words.
pub fn describe(a: &Access) -> String {
    use sc::access::{Github, Web};
    let list = |v: &[String]| v.join(", ");
    let mut s = String::from("Agents may reach:\n");
    s.push_str(&match a.web {
        Web::Off => "  web     nothing\n".to_string(),
        Web::Listed if a.hosts.is_empty() => "  web     nothing (no `host` lines)\n".to_string(),
        Web::Listed => format!(
            "  web     only {}{}\n",
            list(&a.hosts),
            match &a.within {
                Some(w) if w.web == Web::Listed && w.hosts != a.hosts =>
                    format!(", and of those only {}", list(&w.hosts)),
                _ => String::new(),
            }
        ),
        Web::Open => format!(
            "  web     any public site; where private files are readable, only {}\n",
            if a.hosts.is_empty() {
                "hosts you list (none yet)".to_string()
            } else {
                list(&a.hosts)
            }
        ),
    });
    if !a.deny_hosts.is_empty() {
        s.push_str(&format!("  never   {}\n", list(&a.deny_hosts)));
    }
    s.push_str(&match a.github {
        Github::Off => "  github  nothing\n".to_string(),
        Github::Public => "  github  public repositories, without your sign-in\n".to_string(),
        Github::Account if a.repos.is_empty() => {
            "  github  everything your sign-in can see\n".to_string()
        }
        Github::Account => format!(
            "  github  public repositories, and with your sign-in {}\n",
            list(&a.repos)
        ),
    });
    s
}
