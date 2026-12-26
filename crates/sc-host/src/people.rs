//! `sc-host account`, `repository`, `grant`, `token` and `log`: for whoever
//! runs the host, on the host itself.

use crate::{Answer, good};
use clap::{Subcommand, ValueEnum};
use sc::hosts::Invite;
use sc_host::accounts::{self, AccountError, Permission, Token};
use sc_host::db::{Db, Settings, Tx};
use sc_host::dir::DataDir;
use sc_host::{DbError, clock, jobs, places, record, runs as agent_runs, setup};
use serde_json::json;
use std::path::Path;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(30);
const DAY: u64 = 24 * 3600;

#[derive(Subcommand)]
pub enum AccountCommand {
    /// Add a person or, with --agent-of, an agent
    Add {
        name: String,
        /// The person who starts this agent
        #[arg(long, requires = "model")]
        agent_of: Option<String>,
        /// The agent's exact model id
        #[arg(long, requires = "agent_of")]
        model: Option<String>,
        /// May read the host's own numbers
        #[arg(long)]
        host_admin: bool,
        /// Room on the host for everything this person sends
        #[arg(long, default_value_t = 200)]
        max_gb: u64,
    },
    /// Stop all of an account's tokens, and those of its agents
    Off { name: String },
    /// Let them work again
    On { name: String },
}

#[derive(Subcommand)]
pub enum RepositoryCommand {
    /// Make an empty repository
    Add {
        name: String,
        /// Largest size
        #[arg(long, default_value_t = 1100)]
        max_gb: u64,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum May {
    /// Clone and pull
    Read,
    /// Also push
    Push,
    /// Also its settings
    Admin,
    /// Take away what was given
    Nothing,
}

impl May {
    fn permission(self) -> Option<Permission> {
        match self {
            May::Read => Some(Permission::Read),
            May::Push => Some(Permission::Push),
            May::Admin => Some(Permission::Admin),
            May::Nothing => None,
        }
    }
}

#[derive(Subcommand)]
pub enum TokenCommand {
    /// Make a token and show it, this once. A person's goes on while it is
    /// used, for up to a year, also one made with `--days 1`
    New {
        account: String,
        /// What it is for
        #[arg(long, default_value = "")]
        label: String,
        /// How long it works (default: 90 for a person, 7 for an agent).
        ///
        /// A person's is renewed for as long again whenever they use it in the
        /// last half of that time, up to a year in all: with `--days 1` it goes
        /// on a day at a time for as long as it is used. An agent's token and
        /// one with `--only` end when they end.
        #[arg(long)]
        days: Option<u64>,
        /// Allow only this: REPOSITORY=read, =push or =admin (may be repeated)
        #[arg(long, value_name = "REPOSITORY=MAY")]
        only: Vec<String>,
    },
    /// End a token now, with those it was renewed from and by
    Revoke { id: i64 },
    /// Make a new token in place of one, which goes on for a while
    Rotate {
        id: i64,
        /// How long the old one still works
        #[arg(long, default_value_t = 24)]
        overlap_hours: u64,
    },
    /// Every token, without its secret
    List,
}

#[derive(Subcommand)]
pub enum RunnerCommand {
    /// Add one, with an invite for that computer. It can take runs and do
    /// nothing else. To remove it: `sc-host account off NAME`
    Add {
        name: String,
        /// Until when the invite can be used
        #[arg(long, default_value_t = 3)]
        days: u64,
        /// Runs of these repositories only (default: of every one)
        #[arg(long, value_name = "REPOSITORY")]
        only: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum RunsCommand {
    /// Let someone who may push to a repository start agent runs for it. Their
    /// agents may not, unless you name one too
    Allow {
        account: String,
        repository: String,
        /// So many at once
        #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u32).range(1..=100))]
        at_once: u32,
    },
    /// Take that away again. Their runs there end now
    Forbid { account: String, repository: String },
    /// Take it away from everyone. Every run ends now
    Off,
    /// The runs that are not over
    List,
}

#[derive(Subcommand)]
pub enum LogCommand {
    /// The newest lines
    Show {
        #[arg(short, default_value_t = 50)]
        n: u32,
    },
    /// Check that no line was changed or removed
    Verify {
        /// The tip an earlier check gave: also notices a record rewritten whole
        #[arg(long)]
        tip: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum JobsCommand {
    /// The newest jobs, and how many wait
    List {
        /// Only those that were given up
        #[arg(long)]
        dead: bool,
    },
    /// Put a job that was given up back in the queue
    Requeue { id: i64 },
    /// Cancel a job, or ask a running one to stop
    Cancel { id: i64 },
}

pub fn jobs(data: &Path, what: JobsCommand) -> Result<Answer, AccountError> {
    let change = |id, done: bool, said: &str, not: &str| {
        if done {
            Ok(good(format!("job {id} {said}"), json!({ "ok": true })))
        } else {
            Err(AccountError::Missing(format!("job {id} that {not}")))
        }
    };
    match what {
        JobsCommand::Requeue { id } => {
            let did = write(data, "requeue job", move |tx| Ok(jobs::requeue(tx, id)?))?;
            change(id, did, "waits again", "was given up")
        }
        JobsCommand::Cancel { id } => {
            let did = write(data, "cancel job", move |tx| Ok(jobs::cancel(tx, id)?))?;
            change(id, did, "is cancelled, or will stop soon", "has not ended")
        }
        JobsCommand::List { dead } => {
            let (_d, db) = open(data)?;
            let state = dead.then_some(jobs::State::Dead);
            let (c, all) = db.read("list jobs", |v| {
                Ok::<_, DbError>((jobs::counts(v)?, jobs::list(v, state, 100)?))
            })?;
            let mut text = format!(
                "{} waiting (the oldest {} s), {} running, {} given up",
                c.waiting,
                c.oldest_ms / 1000,
                c.running,
                c.dead
            );
            for j in &all {
                let why = j.reason.as_deref().unwrap_or("");
                text += &format!(
                    "\n{:>6}  {} {} (try {} of {}) {why}",
                    j.id,
                    j.kind,
                    j.state.word(),
                    j.tries,
                    j.max_tries
                );
            }
            Ok(good(text, json!({ "counts": c, "jobs": all })))
        }
    }
}

fn open(data: &Path) -> Result<(DataDir, Db), DbError> {
    let d = DataDir::for_command(data)?;
    let db = Db::open(&d, Settings::default())?;
    Ok((d, db))
}

fn write<T: Send + 'static>(
    data: &Path,
    name: &'static str,
    f: impl FnOnce(&Tx<'_>) -> Result<T, AccountError> + Send + 'static,
) -> Result<T, AccountError> {
    let (_d, db) = open(data)?;
    let out = db.write(name, WAIT, f)?;
    db.close()?;
    Ok(out)
}

/// Writes into the record what the operator did to the database itself.
pub fn noted(data: &Path, what: &'static str) -> Result<(), DbError> {
    let (_d, db) = open(data)?;
    db.write("note an act", WAIT, move |tx| {
        let l = record::Line {
            what,
            who: accounts::OPERATOR.into(),
            ..Default::default()
        };
        record::add(tx, &l, record::Outcome::Done, None, 1)
    })?;
    db.close()
}

fn done(text: String) -> Result<Answer, AccountError> {
    Ok(good(text, json!({ "ok": true })))
}

pub fn account(data: &Path, what: AccountCommand) -> Result<Answer, AccountError> {
    match what {
        AccountCommand::Add {
            name,
            agent_of,
            model,
            host_admin,
            max_gb,
        } => {
            let said = format!("added {name}: allow it something with `sc-host grant`");
            write(data, "add account", move |tx| {
                let agent = agent_of.as_deref().zip(model.as_deref());
                let max = max_gb.saturating_mul(1_000_000_000);
                accounts::add_account(tx, &name, agent, host_admin, max)
            })?;
            done(said)
        }
        AccountCommand::Off { name } => {
            let said = format!("{name} is off: none of its tokens works, nor its agents'");
            write(data, "account off", move |tx| {
                accounts::set_active(tx, &name, false)
            })?;
            done(said)
        }
        AccountCommand::On { name } => {
            let said = format!("{name} is on");
            write(data, "account on", move |tx| {
                accounts::set_active(tx, &name, true)
            })?;
            done(said)
        }
    }
}

pub fn repository(data: &Path, what: RepositoryCommand) -> Result<Answer, AccountError> {
    let RepositoryCommand::Add { name, max_gb } = what;
    let (d, db) = open(data)?;
    let said = format!("added {name}");
    let all = places::all(&d)?;
    let id = db.write("add repository", WAIT, move |tx| {
        let id = accounts::add_repository(tx, &name, max_gb.saturating_mul(1_000_000_000))?;
        // A new one never opens files that are there already.
        let at = all.join(id.to_string());
        if at.exists() {
            return Err(AccountError::Bad(format!(
                "{} is there already, and no repository of this host is known to use it: move it away first",
                at.display()
            )));
        }
        Ok(id)
    })?;
    // If this fails, the first use makes it.
    places::open(&d, id).map_err(|e| AccountError::Bad(e.to_string()))?;
    done(said)
}

pub fn grant(data: &Path, who: String, repo: String, may: May) -> Result<Answer, AccountError> {
    let what = may.permission();
    let said = format!(
        "{who} in {repo}: {}",
        what.map_or("nothing", Permission::word)
    );
    write(data, "grant", move |tx| {
        accounts::set_grant(tx, &who, &repo, what)
    })?;
    done(said)
}

fn only(s: &str) -> Result<(String, Permission), AccountError> {
    let bad = || {
        AccountError::Bad(format!(
            "--only takes REPOSITORY=read, =push or =admin, not {s:?}"
        ))
    };
    let (repo, may) = s.split_once('=').ok_or_else(bad)?;
    let may = May::from_str(may, true).ok().and_then(May::permission);
    Ok((repo.to_string(), may.ok_or_else(bad)?))
}

fn shown(id: i64, t: &Token) -> Answer {
    good(
        format!("token {id}, shown only now:\n{}", t.reveal()),
        json!({ "id": id, "token": t.reveal() }),
    )
}

pub fn invite(
    data: &Path,
    account: String,
    label: String,
    days: u64,
    limits: &[String],
) -> Result<Answer, AccountError> {
    let limits = limits
        .iter()
        .map(|s| only(s))
        .collect::<Result<Vec<_>, _>>()?;
    let life = Duration::from_secs(days.saturating_mul(DAY));
    let (about, ca) = {
        let (d, _db) = open(data)?;
        let about = setup::about(&d)?.ok_or_else(|| {
            AccountError::Bad("this host has no name and address yet: `sc-host setup` first".into())
        })?;
        (about, setup::ca(&d)?)
    };
    let who = account.clone();
    let (id, code) = write(data, "make invite", move |tx| {
        let t = Token::random()?;
        let id = accounts::make_invite(tx, &t, &account, &label, life, &limits)?;
        Ok((id, t))
    })?;
    let text = Invite {
        name: about.name,
        at: about.at,
        tls_name: setup::TLS_NAME.into(),
        ca,
        code: code.reveal().to_string(),
    }
    .text();
    Ok(good(
        format!(
            "invite {id} for {who}, for one computer, within {days} days. Send it to {who} alone: whoever uses it first is {who} to this host.\nThere: `sc host join -`, then paste it.\n\n{text}"
        ),
        json!({ "id": id, "invite": text }),
    ))
}

pub fn runner(data: &Path, what: RunnerCommand) -> Result<Answer, AccountError> {
    let RunnerCommand::Add { name, days, only } = what;
    let who = name.clone();
    write(data, "add runner", move |tx| {
        agent_runs::add_runner(tx, &who, &only)
    })?;
    invite(data, name, "runner".into(), days, &[])
}

pub fn runs(data: &Path, what: RunsCommand) -> Result<Answer, AccountError> {
    let allow = |who: String, repo: String, most| {
        write(data, "allow runs", move |tx| {
            agent_runs::set_starter(tx, &who, &repo, most)
        })
    };
    match what {
        RunsCommand::Allow {
            account,
            repository,
            at_once,
        } => {
            let said =
                format!("{account} may start {at_once} agent run(s) at once in {repository}");
            allow(account, repository, at_once)?;
            done(said)
        }
        RunsCommand::Forbid {
            account,
            repository,
        } => {
            let said = format!("{account} may start no agent runs in {repository}");
            allow(account, repository, 0)?;
            done(said)
        }
        RunsCommand::Off => {
            write(data, "runs off", agent_runs::off)?;
            done("nobody may start agent runs, and those that went on end now".into())
        }
        RunsCommand::List => {
            let (_d, db) = open(data)?;
            let all = db.read("list runs", agent_runs::open)?;
            let one = |(who, r): &(String, sc::sync::RunIs)| {
                let on = r
                    .runner
                    .as_ref()
                    .map_or(String::new(), |n| format!(" on {n}"));
                format!(
                    "{:>5}  {who}  {}  {}{on}  {}",
                    r.run, r.repository, r.state, r.branch
                )
            };
            let text = match all.is_empty() {
                true => "none".into(),
                false => all.iter().map(one).collect::<Vec<_>>().join("\n"),
            };
            let all: Vec<_> = all
                .iter()
                .map(|(who, r)| json!({ "who": who, "run": r }))
                .collect();
            Ok(good(text, json!({ "runs": all })))
        }
    }
}

pub fn token(data: &Path, what: TokenCommand) -> Result<Answer, AccountError> {
    match what {
        TokenCommand::New {
            account,
            label,
            days,
            only: limits,
        } => {
            let limits = limits
                .iter()
                .map(|s| only(s))
                .collect::<Result<Vec<_>, _>>()?;
            let life = days.map(|d| Duration::from_secs(d.saturating_mul(DAY)));
            let (id, t) = write(data, "make token", move |tx| {
                let t = Token::random()?;
                let id = accounts::make_token(tx, &t, &account, &label, life, &limits)?;
                Ok((id, t))
            })?;
            Ok(shown(id, &t))
        }
        TokenCommand::Revoke { id } => {
            let all = write(data, "revoke token", move |tx| accounts::revoke(tx, id))?;
            let others: Vec<String> = all
                .iter()
                .filter(|t| **t != id)
                .map(ToString::to_string)
                .collect();
            let others = if others.is_empty() {
                String::new()
            } else {
                format!(
                    ", nor what it was renewed from or by: {}",
                    others.join(", ")
                )
            };
            done(format!("token {id} no longer works{others}"))
        }
        TokenCommand::Rotate { id, overlap_hours } => {
            let overlap = Duration::from_secs(overlap_hours.saturating_mul(3600));
            let (id, t) = write(data, "rotate token", move |tx| {
                let t = Token::random()?;
                Ok((accounts::rotate(tx, id, &t, overlap)?, t))
            })?;
            Ok(shown(id, &t))
        }
        TokenCommand::List => {
            let (_d, db) = open(data)?;
            let all = db.read("list tokens", accounts::tokens)?;
            let now = clock::now_ms();
            let lines: Vec<String> = all
                .iter()
                .map(|t| {
                    let state = match t.revoked {
                        Some(_) => "revoked".into(),
                        None if t.expires <= now => "expired".into(),
                        None => format!("works until {}", clock::stamp(t.expires)),
                    };
                    let used = t
                        .last_used
                        .map_or("never used".into(), |u| format!("used {}", clock::stamp(u)));
                    format!("{:>5}  {}  {state}, {used}  {}", t.id, t.account, t.label)
                })
                .collect();
            let text = if lines.is_empty() {
                "no tokens yet".into()
            } else {
                lines.join("\n")
            };
            Ok(good(text, json!({ "tokens": all })))
        }
    }
}

pub fn log(data: &Path, what: LogCommand) -> Result<Answer, AccountError> {
    let (_d, db) = open(data)?;
    match what {
        LogCommand::Show { n } => {
            let l = db.read("show record", |v| record::latest(v, n.min(10_000)))?;
            let text: Vec<String> = l
                .iter()
                .rev()
                .map(|s| {
                    let more: Vec<&str> = [&s.repository, &s.address, &s.note]
                        .into_iter()
                        .filter_map(|x| x.as_deref())
                        .collect();
                    let times = if s.times > 1 {
                        format!(" x{}", s.times)
                    } else {
                        String::new()
                    };
                    format!(
                        "{:>6} {} {} {}{times}: {} {}",
                        s.seq,
                        clock::stamp(s.at),
                        s.what,
                        s.result.word(),
                        s.who,
                        more.join(", ")
                    )
                })
                .collect();
            Ok(good(text.join("\n"), json!({ "lines": l })))
        }
        LogCommand::Verify { tip } => {
            let c = record::check(&db, tip.as_deref())?;
            let good = c.problem.is_none();
            Ok(Answer {
                text: match &c.problem {
                    None => format!("{} lines, none changed; tip {}", c.lines, c.tip),
                    Some(p) => format!("the record was TAMPERED WITH: {p}"),
                },
                json: json!({ "ok": good, "lines": c.lines, "tip": c.tip, "problem": c.problem }),
                good,
            })
        }
    }
}
