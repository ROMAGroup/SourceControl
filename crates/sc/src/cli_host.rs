//! `sc host ...`: the hosts this person joined, from wherever this computer
//! is. What the host's own machine does is `sc-host`'s.

use clap::Subcommand;
use sc::hosts::{self, Invite, Known};
use sc::remote::RemoteError;
use sc::repo::utc_time;
use sc::sync::{Ask, TokenLine};
use serde_json::json;
use std::fs;
use std::io::{BufRead, Read};
use std::path::PathBuf;
use std::process::ExitCode;

/// What to do with a host.
#[derive(Subcommand)]
pub enum HostCmd {
    /// Join a host with the invite its owner sent you
    Join {
        /// A file with the invite, or `-` to paste it. Not the invite itself:
        /// other users of a computer can read what a command was given
        invite: PathBuf,
        /// Call the host this here, instead of what it calls itself
        #[arg(long = "as", value_name = "NAME")]
        name: Option<String>,
        /// What this computer is called in the list of your devices
        #[arg(long)]
        label: Option<String>,
    },
    /// Add a host you have a token for (in SC_TOKEN) instead of an invite
    Add {
        /// What to call it here
        name: String,
        /// Where it is, NAME[:PORT]; more than once if it has several
        #[arg(long, required = true, value_name = "ADDRESS")]
        at: Vec<String>,
        /// The name in its certificate, if that is not its first address
        #[arg(long)]
        tls_name: Option<String>,
        /// The CA that signed its certificate
        #[arg(long)]
        ca: PathBuf,
    },
    /// The hosts you joined
    List,
    /// Try each address of a host from here, and the sign-in
    Test {
        /// Which host
        name: String,
    },
    /// Say where a host is now. The first address is the usual one
    At {
        /// Which host
        name: String,
        /// Its addresses, NAME[:PORT]
        #[arg(required = true)]
        addresses: Vec<String>,
    },
    /// This computer's own certificate for a host that asks for one
    Certificate {
        /// Which host
        name: String,
        /// The certificate, PEM
        cert: PathBuf,
        /// Its key, PEM
        key: PathBuf,
    },
    /// Remove a host and its token from this computer, and end the token
    Forget {
        /// Which host
        name: String,
    },
    /// The computers and agents that can sign in as you
    Devices {
        /// Which host
        name: String,
    },
    /// End one of those now: a computer was lost, say
    Revoke {
        /// Which host
        name: String,
        /// Its number in `sc host devices`
        id: i64,
    },
}

type Res<T> = Result<T, RemoteError>;

fn bad(m: impl Into<String>) -> RemoteError {
    RemoteError::Setup(m.into())
}

/// At most 64 KB from a file or, for `-`, standard input.
fn text_of(from: &std::path::Path) -> Res<String> {
    let mut text = String::new();
    let got = if from.as_os_str() == "-" {
        // To the end of the invite, not of the input: nobody should need to
        // know how a terminal is told that a paste is over.
        read_invite(&mut std::io::stdin().lock(), &mut text)
    } else {
        fs::File::open(from).and_then(|f| f.take(65536).read_to_string(&mut text).map(drop))
    };
    got.map_err(|e| bad(format!("{}: {e}", from.display())))?;
    Ok(text)
}

fn read_invite(from: &mut impl BufRead, text: &mut String) -> std::io::Result<()> {
    while text.len() < 65536 && Invite::read(text).is_err() {
        if from.by_ref().take(65536).read_line(text)? == 0 {
            break;
        }
    }
    Ok(())
}

fn day(ms: i64) -> String {
    let t = utc_time(u64::try_from(ms / 1000).unwrap_or(0));
    t.chars().take(10).collect()
}

/// An account's name as a host sent it: any computer can say it is a host, and
/// this goes to a terminal, and into a command to copy.
fn account(s: &str) -> String {
    let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    let c = s.chars().take(64);
    c.map(|c| if ok(c) { c } else { '?' }).collect()
}

/// Other text of a host's, on one line and without what would act on a
/// terminal or not be seen.
fn plain(s: &str) -> String {
    let hidden = |c: &char| c.is_control() || sc::text::is_invisible(*c);
    let s = sc::text::without_escapes(s, "");
    s.chars().filter(|c| !hidden(c)).take(200).collect()
}

fn joined(name: &str) -> Res<Known> {
    hosts::find(name)?.ok_or_else(|| bad(format!("no host named {name:?} was joined here")))
}

fn change(name: &str, f: impl FnOnce(&mut Known)) -> Res<()> {
    hosts::change(|all| {
        let k = all.get_mut(name);
        f(k.ok_or_else(|| bad(format!("no host named {name:?} was joined here")))?);
        Ok(())
    })
}

/// Runs it. Exit codes as for a push: 3 trying again may work, 2 not.
pub fn run(cmd: HostCmd, json: bool, person: Option<&str>) -> ExitCode {
    match run_inner(cmd, json, person) {
        Ok(code) => code,
        Err(e) => {
            if json {
                println!("{}", json!({ "error": e.to_string() }));
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::from(e.exit_code())
        }
    }
}

fn say(json: bool, text: &str, v: &serde_json::Value) {
    if json {
        println!("{v}");
    } else {
        println!("{text}");
    }
}

fn run_inner(cmd: HostCmd, json: bool, person: Option<&str>) -> Res<ExitCode> {
    match cmd {
        HostCmd::Join {
            invite,
            name,
            label,
        } => {
            if invite.to_string_lossy().contains(hosts::INVITE) {
                return Err(bad(
                    "give the invite in a file, or `-` and paste it: what a command is given can be read by other users of this computer",
                ));
            }
            let i = Invite::read(&text_of(&invite)?)?;
            let name = name.unwrap_or_else(|| i.name.clone());
            let who = account(&hosts::join(&i, &name, label)?);
            // It takes no commit in another's name.
            let hint = if person == Some(who.as_str()) {
                String::new()
            } else {
                format!(
                    "\nThe host takes only commits by {who}: set SC_PERSON={who} on this computer"
                )
            };
            say(
                json,
                &format!(
                    "joined {name} as {who}. Its repositories: `sc clone sc://{name}/<repository>`{hint}"
                ),
                &json!({ "host": name, "who": who }),
            );
        }
        HostCmd::Add {
            name,
            at,
            tls_name,
            ca,
        } => {
            hosts::check_name(&name)?;
            let token = std::env::var(sc::remote::TOKEN)
                .ok()
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| bad("put the token into SC_TOKEN"))?;
            let first = hosts::address(&at[0])?.0;
            let k = Known {
                at,
                tls_name: tls_name.unwrap_or(first),
                ca: fs::read_to_string(&ca).map_err(|e| bad(format!("{}: {e}", ca.display())))?,
                token: token.trim().into(),
                next: None,
                client: None,
            };
            k.way()?;
            hosts::change(|all| {
                if all.contains_key(&name) {
                    return Err(bad(format!(
                        "there is a host {name:?} already: `sc host forget {name}` first"
                    )));
                }
                all.insert(name.clone(), k);
                Ok(())
            })?;
            say(
                json,
                &format!("added {name}: see that it works with `sc host test {name}`"),
                &json!({ "host": name }),
            );
        }
        HostCmd::List => {
            let all = hosts::all()?;
            let lines: Vec<String> = all
                .iter()
                .map(|(n, k)| format!("{n}  {}", k.at.join(", ")))
                .collect();
            let v: Vec<_> = all
                .iter()
                .map(|(n, k)| json!({ "host": n, "at": k.at }))
                .collect();
            let text = if lines.is_empty() {
                "none yet: `sc host join` with an invite".into()
            } else {
                lines.join("\n")
            };
            say(json, &text, &json!(v));
        }
        HostCmd::Test { name } => {
            let got = hosts::try_each(&name)?;
            let works = got.iter().any(|(_, r)| r.is_ok());
            let lines: Vec<String> = got
                .iter()
                .map(|(at, r)| match r {
                    Ok(ms) => format!("{at}: signed in after {ms} ms"),
                    Err(e) => format!("{at}: {}", plain(e)),
                })
                .collect();
            let v: Vec<_> = got
                .iter()
                .map(|(at, r)| match r {
                    Ok(ms) => json!({ "at": at, "ms": ms }),
                    Err(e) => json!({ "at": at, "error": plain(e) }),
                })
                .collect();
            say(
                json,
                &lines.join("\n"),
                &json!({ "works": works, "addresses": v }),
            );
            return Ok(ExitCode::from(if works { 0 } else { 3 }));
        }
        HostCmd::At { name, addresses } => {
            for a in &addresses {
                hosts::address(a)?;
            }
            change(&name, |k| k.at.clone_from(&addresses))?;
            say(
                json,
                &format!("{name} is at {}", addresses.join(", ")),
                &json!({ "host": name, "at": addresses }),
            );
        }
        HostCmd::Certificate { name, cert, key } => {
            let whole =
                |p: PathBuf| fs::canonicalize(&p).map_err(|e| bad(format!("{}: {e}", p.display())));
            let pair = (whole(cert)?, whole(key)?);
            sc::transport::load_certs(&pair.0).map_err(|e| bad(e.to_string()))?;
            sc::transport::load_key(&pair.1).map_err(|e| bad(e.to_string()))?;
            change(&name, |k| k.client = Some(pair))?;
            say(
                json,
                "this computer shows that certificate from now on",
                &json!({ "host": name }),
            );
        }
        HostCmd::Forget { name } => {
            joined(&name)?;
            // The token first: afterwards nobody has it. A host that is gone
            // cannot keep its entry here for ever.
            let ended = hosts::ask::<Vec<TokenLine>>(&name, &Ask::Tokens {}).and_then(|all| {
                let id = all.iter().find(|t| t.this).map_or(0, |t| t.id);
                hosts::ask::<serde_json::Value>(&name, &Ask::Revoke { id })
            });
            hosts::change(|all| {
                all.remove(&name);
                Ok(())
            })?;
            let text = match &ended {
                Ok(_) => format!("{name} is forgotten, and the token this computer had is over"),
                Err(e) => format!(
                    "{name} is forgotten here, but the host did not end this computer's token ({e}): end it from another computer (`sc host devices`, `sc host revoke`)"
                ),
            };
            say(
                json,
                &text,
                &json!({ "host": name, "token_ended": ended.is_ok() }),
            );
        }
        HostCmd::Devices { name } => {
            let mut all: Vec<TokenLine> = hosts::ask(&name, &Ask::Tokens {})?;
            for t in &mut all {
                t.account = account(&t.account);
                t.state = account(&t.state);
                t.label = plain(&t.label);
            }
            let lines: Vec<String> = all
                .iter()
                .map(|t| {
                    format!(
                        "{:>5}  {:<8} {}  {}  until {}, {}{}",
                        t.id,
                        t.state,
                        t.account,
                        if t.label.is_empty() { "-" } else { &t.label },
                        day(t.expires),
                        t.last_used
                            .map_or("never used".into(), |d| format!("used {}", day(d))),
                        if t.this { "  (this one)" } else { "" },
                    )
                })
                .collect();
            say(json, &lines.join("\n"), &json!(all));
        }
        HostCmd::Revoke { name, id } => {
            hosts::ask::<serde_json::Value>(&name, &Ask::Revoke { id })?;
            say(
                json,
                &format!("{id} cannot sign in any more"),
                &json!({ "ok": true }),
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
