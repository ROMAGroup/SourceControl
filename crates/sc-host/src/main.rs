//! The `sc-host` command. Exit codes: 0 done, 1 refused or a check failed,
//! 2 wrong usage or an unsafe setup, 3 busy (try again).

#![forbid(unsafe_code)]

mod people;
mod run;

use clap::{Parser, Subcommand};
use sc_host::accounts::AccountError;
use sc_host::backup::{self, Keep};
use sc_host::dir::{DataDir, Use, free_space};
use sc_host::{DbError, clock};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "sc-host",
    version,
    about = "Keeps SourceControl's shared repositories on a machine of your own"
)]
struct Cli {
    /// The host's data directory (absolute; or set SC_HOST_DATA)
    #[arg(long, global = true, value_name = "DIR")]
    data: Option<PathBuf>,
    /// Answer as JSON
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make this machine a host: a name, addresses and a certificate of its own
    Setup {
        /// A short name, as in `sc://studio/game`
        #[arg(long)]
        name: String,
        /// Where people reach it, NAME[:PORT]; more than once for a machine
        /// with another address from outside
        #[arg(long, required = true, value_name = "ADDRESS")]
        at: Vec<String>,
    },
    /// Make an invite: one text with which a person's computer joins, once
    Invite {
        /// The person or agent, added before with `sc-host account add`
        account: String,
        /// What the computer is called in the list of tokens
        #[arg(long, default_value = "")]
        label: String,
        /// How long it waits to be used, 14 at most
        #[arg(long, default_value_t = 3)]
        days: u64,
        /// Allow only this: REPOSITORY=read, =push or =admin (may be repeated)
        #[arg(long, value_name = "REPOSITORY=MAY")]
        only: Vec<String>,
    },
    /// Run the host until it is asked to stop (settings: docs/host.md)
    Run,
    /// Ask a running host something, over the network
    Ask {
        what: run::Question,
        /// Its name, as in its certificate, and port (default: the host set up
        /// here)
        #[arg(long)]
        host: Option<String>,
        /// The CA that signed its certificate (or set SC_HOST_CA)
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// People and their agents
    Account {
        #[command(subcommand)]
        what: people::AccountCommand,
    },
    /// The repositories kept here
    Repository {
        #[command(subcommand)]
        what: people::RepositoryCommand,
    },
    /// Say what an account may do in a repository
    Grant {
        account: String,
        repository: String,
        may: people::May,
    },
    /// What accounts sign in with
    Token {
        #[command(subcommand)]
        what: people::TokenCommand,
    },
    /// Work that waits, runs or was given up
    Jobs {
        #[command(subcommand)]
        what: people::JobsCommand,
    },
    /// The record of who did what
    Log {
        #[command(subcommand)]
        what: people::LogCommand,
    },
    /// The database: check it, back it up, put a backup back
    Db {
        #[command(subcommand)]
        what: DbCommand,
    },
}

#[derive(Subcommand)]
enum DbCommand {
    /// Look for damage in the whole database (also while the host runs)
    Check,
    /// Go on without the last changes, if the log that held them is damaged
    /// or gone (the host must be stopped)
    AcceptLoss,
    /// Take this machine's clock as right, if it was once wrong and far ahead
    /// (the host must be stopped)
    AcceptClock,
    /// Make a checked copy, then drop old ones (also while the host runs)
    Backup,
    /// Put a backup in place of the database (the host must be stopped)
    Restore {
        /// The backup (`backups/host-....db`)
        file: PathBuf,
        /// Only rehearse it: check the backup and open a scratch copy
        #[arg(long)]
        check: bool,
        /// If the present database is gone or unreadable: let every token,
        /// account and permission of the backup count again, also ones taken
        /// away since it was made
        #[arg(long)]
        keep_tokens: bool,
    },
    /// Size, free space and backups
    Status,
}

/// What a command found: for a person, for a program, and whether it is good.
struct Answer {
    text: String,
    json: Value,
    good: bool,
}

fn good(text: String, json: Value) -> Answer {
    Answer {
        text,
        json,
        good: true,
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let data = cli
        .data
        .or_else(|| std::env::var_os("SC_HOST_DATA").map(PathBuf::from))
        .filter(|p| !p.as_os_str().is_empty());
    let answer = match (data, cli.command) {
        (data, Command::Ask { what, host, ca }) => {
            let ca = ca.or_else(|| std::env::var_os("SC_HOST_CA").map(PathBuf::from));
            match (ca, data) {
                (Some(ca), _) => run::ask(what, host.as_deref().unwrap_or("localhost"), ca),
                (None, Some(d)) if host.is_none() => run::ask_here(what, &d),
                _ => Err(AccountError::Bad(
                    "say which CA signed the host's certificate: --ca FILE or SC_HOST_CA".into(),
                )),
            }
        }
        (None, _) => Err(DbError::Unsafe(
            "say where the host's data is: --data DIR or SC_HOST_DATA".into(),
        )
        .into()),
        (Some(d), Command::Run) => run::run(&d),
        (Some(d), Command::Setup { name, at }) => run::set_up(&d, name, at),
        (
            Some(d),
            Command::Invite {
                account,
                label,
                days,
                only,
            },
        ) => people::invite(&d, account, label, days, &only),
        (Some(d), Command::Db { what }) => db(&d, what).map_err(AccountError::from),
        (Some(d), Command::Account { what }) => people::account(&d, what),
        (Some(d), Command::Repository { what }) => people::repository(&d, what),
        (
            Some(d),
            Command::Grant {
                account,
                repository,
                may,
            },
        ) => people::grant(&d, account, repository, may),
        (Some(d), Command::Token { what }) => people::token(&d, what),
        (Some(d), Command::Log { what }) => people::log(&d, what),
        (Some(d), Command::Jobs { what }) => people::jobs(&d, what),
    };
    match answer {
        Ok(a) => {
            let out = if cli.json { a.json.to_string() } else { a.text };
            println!("{out}");
            ExitCode::from(u8::from(!a.good))
        }
        Err(e) => {
            if cli.json {
                println!("{}", json!({ "error": e.to_string() }));
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::from(match e {
                AccountError::Bad(_)
                | AccountError::Db(
                    DbError::Unsafe(_) | DbError::InUse(_) | DbError::Newer { .. },
                ) => 2,
                AccountError::Db(e) if e.passing() => 3,
                _ => 1,
            })
        }
    }
}

fn mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1e6)
}

fn db(data: &std::path::Path, what: DbCommand) -> Result<Answer, DbError> {
    let how = match what {
        DbCommand::Restore { check: false, .. }
        | DbCommand::AcceptLoss
        | DbCommand::AcceptClock => Use::Alone,
        _ => Use::Beside,
    };
    if !data.exists() {
        return Err(DbError::Unsafe(format!(
            "there is no data directory at {}",
            data.display()
        )));
    }
    let d = match what {
        // Alone if it can be: beside a host the log cannot be judged.
        DbCommand::Check => DataDir::for_command(data)?,
        _ => DataDir::open(data, how)?,
    };
    match what {
        DbCommand::AcceptClock => {
            backup::accept_clock(&d)?;
            drop(d);
            people::noted(data, "database.accept-clock")?;
            Ok(good(
                "the time goes on from this machine's clock".into(),
                json!({ "ok": true }),
            ))
        }
        DbCommand::AcceptLoss => {
            let aside = backup::accept_loss(&d)?;
            drop(d);
            people::noted(data, "database.accept-loss")?;
            Ok(good(
                format!(
                    "going on without the changes that are gone; the files as they were are in {}\nCheck who may do what: a right taken away last may be back (`sc-host log show`, `sc-host token list`).",
                    aside.display()
                ),
                json!({ "ok": true, "replaced": aside }),
            ))
        }
        DbCommand::Check => {
            let found = backup::check_database(&d)?;
            Ok(Answer {
                text: if found.is_empty() {
                    "the database is sound".into()
                } else {
                    format!(
                        "the database is DAMAGED:\n  {}\nStop the host and restore a backup.",
                        found.join("\n  ")
                    )
                },
                json: json!({ "ok": found.is_empty(), "problems": found }),
                good: found.is_empty(),
            })
        }
        DbCommand::Backup => {
            let p = backup::backup(&d, Keep::default())?;
            let n = backup::read_note(&p)?;
            Ok(good(
                format!("backed up to {} ({}, checked)", p.display(), mb(n.bytes)),
                json!({ "backup": p, "bytes": n.bytes, "schema": n.schema, "at": n.at }),
            ))
        }
        DbCommand::Restore {
            file, check: true, ..
        } => {
            let n = backup::check(&file)?;
            let rows: u64 = n.tables.values().map(|t| t.rows).sum();
            Ok(good(
                format!(
                    "this backup can be restored: {rows} rows in {} tables, made {}",
                    n.tables.len(),
                    clock::stamp(n.at)
                ),
                json!({ "ok": true, "rows": rows, "at": n.at, "schema": n.schema }),
            ))
        }
        DbCommand::Restore {
            file, keep_tokens, ..
        } => {
            let r = backup::restore(&d, &file, keep_tokens)?;
            let more = match (r.known, keep_tokens) {
                (true, _) => "",
                (false, true) => {
                    "\nThe database that was there could not tell which rights were taken away since the backup: they are back. Check them (`sc-host token list`)."
                }
                (false, false) => {
                    "\nThe database that was there could not tell which rights were taken away since the backup, so every token has ended, every account is off and nobody may do anything: `sc-host account on`, `sc-host grant`, `sc-host token new`."
                }
            };
            Ok(good(
                format!(
                    "restored; {} tokens still work; what was there is in {}{more}",
                    r.tokens,
                    r.replaced.display()
                ),
                json!({ "ok": true, "replaced": r.replaced, "tokens": r.tokens, "rights_known": r.known }),
            ))
        }
        DbCommand::Status => {
            let size = |s: &str| {
                let mut p = d.db().into_os_string();
                p.push(s);
                std::fs::metadata(p).map_or(0, |m| m.len())
            };
            let (bytes, wal, free) = (size(""), size("-wal"), free_space(d.root())?);
            let all = backup::list(&d)?;
            let newest = all.first().map(|p| backup::read_note(p)).transpose()?;
            let age = newest
                .as_ref()
                .map(|n| (clock::now_ms() - n.at) / 3_600_000);
            Ok(good(
                format!(
                    "database {}, log {}, free disk {}\nbackups: {}{}",
                    mb(bytes),
                    mb(wal),
                    mb(free),
                    all.len(),
                    age.map_or(" (make one: sc-host db backup)".into(), |h| format!(
                        ", the newest {h} h old"
                    ))
                ),
                json!({
                    "bytes": bytes, "wal_bytes": wal, "free_bytes": free,
                    "backups": all.len(), "newest_backup_at": newest.map(|n| n.at),
                }),
            ))
        }
    }
}
