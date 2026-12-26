//! `sc private ...`: who can read a repository's private files on a host that
//! cannot (docs/private-files.md).

use crate::cli_own::{self, print};
use crate::cli_repo::{or_notes, vault_opt};
use clap::Subcommand;
use sc::access::clean_line;
use sc::remote::{Done, Remote};
use sc::repo::{Absorbed, By, Repo};
use sc::ring::{Choice, Holder, Kept, Me, Person, Ring};
use sc::vault::Vault;
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

/// What to do about private files.
#[derive(Subcommand)]
pub enum PrivateCmd {
    /// How your vault and key stand, and who can read this repository's private
    /// files. Changes nothing
    Status {
        /// Ask the host first who can read now. Touches no branch
        #[arg(long)]
        fetch: bool,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Make a vault for yourself in ~/.sc, used wherever none is set
    Setup {
        /// Write the recovery key here. Store it apart from this computer,
        /// then delete this file
        #[arg(long, required_unless_present = "no_recovery")]
        recovery_out: Option<PathBuf>,
        /// Make it without: if this computer is lost, others must share the
        /// files with you again, and what only you had is gone
        #[arg(long, conflicts_with = "recovery_out")]
        no_recovery: bool,
        /// Begin anew although a vault or key is there: for when nothing opens
        /// it any more. The old ones are renamed, never deleted
        #[arg(long)]
        put_aside: bool,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Give your vault another recovery key, or see whether one opens it
    Recovery {
        /// Write a new one here. The one before stops working
        #[arg(long, value_name = "FILE", required_unless_present = "check")]
        out: Option<PathBuf>,
        /// Only see whether the recovery key in FILE opens your vault
        #[arg(long, value_name = "FILE", conflicts_with = "out")]
        check: Option<PathBuf>,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Copy your vault, encrypted as it is, to another disk. The copy opens
    /// with the recovery key: keep the two apart
    Backup {
        /// The folder to put the copy in
        #[arg(long, value_name = "FOLDER")]
        to: PathBuf,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Lost your everyday key, or this computer's vault? Get in again with the
    /// recovery key
    Recover {
        /// The recovery key
        #[arg(long, value_name = "FILE")]
        recovery_key: PathBuf,
        /// Take the vault from this copy, which `sc private backup` made
        #[arg(long, value_name = "FOLDER")]
        from: Option<PathBuf>,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Let only you read your everyday key: for when others who use this computer
    /// can, and `sc` refuses it
    CloseKey {
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Let only you open the folder where the app keeps text that is not saved
    /// yet. The app does this itself
    CloseUnsaved {
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Show your key, for others to share private files with you. It is no
    /// secret
    Key,
    /// Let someone read this repository's private files, all there are and
    /// all to come
    Share {
        /// Their name on the host
        name: String,
        /// Their key: what `sc private key` shows them. Get it from them, not
        /// from a page or the host
        key: String,
        #[command(flatten)]
        rest: Rest,
    },
    /// Take what someone shared with you, after they told you their key. It
    /// counts for this repository and every copy of it, on any host. With
    /// your own key: begin on your own where nobody you work with has private
    /// files yet, or send the host again who can read yours
    Accept {
        /// Their key
        key: String,
        /// Who it is
        #[arg(long, default_value = "someone")]
        name: String,
        /// Take their word again although someone took them out since
        #[arg(long)]
        again: bool,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Who can read this repository's private files
    Members {
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
    },
    /// Keep what is private from now on from someone. What they had, they had
    Remove {
        /// Their name in `sc private members`
        name: String,
        #[command(flatten)]
        rest: Rest,
    },
    /// Go on from private files you can read, when those of the newest commit
    /// cannot be opened: makes a commit with its public files and the private
    /// ones of an earlier commit
    Restore {
        /// That commit. Without it, the newest one before whose private files
        /// you can read
        rev: Option<String>,
    },
}

/// What becomes of those who are there on the word of someone who goes.
#[derive(clap::Args)]
pub struct Rest {
    /// Keep this one, on your word: you know that the key is theirs. Once for
    /// each
    #[arg(long, value_name = "NAME")]
    keep: Vec<String>,
    /// Take out all others who are there on their word
    #[arg(long)]
    with_theirs: bool,
    /// Only if NAME has this key now, or `nobody` has that name: otherwise the
    /// list is another one than you looked at, and nothing is changed
    #[arg(long, value_name = "KEY")]
    instead_of: Option<Holder>,
    /// Say what would happen, and do nothing
    #[arg(long)]
    look: bool,
    /// Print JSON instead of text
    #[arg(long)]
    json: bool,
}

impl From<&Rest> for Choice {
    fn from(r: &Rest) -> Choice {
        Choice {
            keep: r.keep.clone(),
            with_theirs: r.with_theirs,
            instead_of: r.instead_of,
        }
    }
}

pub type Res<T> = Result<T, Box<dyn std::error::Error>>;

pub fn vault() -> Res<Vault> {
    vault_opt()?.ok_or_else(|| {
        "private files need a vault: `sc private setup` makes one for you (or set SC_VAULT_DIR and SC_VAULT_KEY_FILE)".into()
    })
}

/// This repository and its host.
pub fn here() -> Res<(Repo, Remote)> {
    let r = Repo::discover(&std::env::current_dir()?)?;
    let url = r.host_remote().ok_or(
        "this repository has no host as its remote (`sc remote sc://...`); between folders, private files go from vault to vault",
    )?;
    let remote = Remote::open(&url)?;
    Ok((r, remote))
}

/// What sharing with `who`, or taking `name` out, would do now.
fn look(
    r: &Repo,
    remote: &Remote,
    name: &str,
    who: Option<Person>,
    rest: &Rest,
    by: &By,
    v: &Vault,
) -> Res<()> {
    let (found, notes) = or_notes(remote, remote.look_private(r, by, v))?;
    let me = Me::in_vault(v)?;
    let kept = Kept::find(v, r.id())?;
    let begins = kept.is_none();
    if begins && r.someones_ring()? {
        return Err(
            "you cannot read this repository's private files yet, so you cannot say who can".into(),
        );
    }
    let kept = match kept {
        Some(k) => k,
        None => Kept::begin(
            Ring::first(r.id(), by.person.as_deref().unwrap_or("me"), &me)?,
            &me,
        ),
    };
    let f = kept.foresee(&me, name, who, &rest.into())?;
    if rest.json {
        let along: Vec<_> = f
            .along
            .iter()
            .map(|(n, (k, word))| json!({ "name": n, "key": k, "word": word }))
            .collect();
        return print(&json!({
            "name": name,
            "key": who,
            "had": f.had,
            "same": f.same,
            "begins": begins,
            "along": along,
            "notes": notes,
            "another_list": found.other.is_some(),
        }));
    }
    say(&notes);
    match (who, f.had) {
        _ if f.same => println!("{name} can read already"),
        (Some(_), None) => {
            println!("{name} would come in, and could read all private files there are")
        }
        (Some(_), Some(k)) => {
            println!("{name} would have the new key, and the old one, {k}, would read nothing new")
        }
        (None, _) => println!("{name} would go out"),
    }
    for (n, (k, word)) in &f.along {
        println!(
            "  {n} would go as well, there on the word of {}: {k}",
            word.join(", ")
        );
    }
    Ok(())
}

/// What came of a change, for a program.
fn after(r: &Repo, v: &Vault, done: &Done, more: serde_json::Value) -> Res<()> {
    let kept = Kept::find(v, r.id())?;
    let members: Vec<_> = kept.iter().flat_map(|k| k.ring.members.keys()).collect();
    print(&json!({
        "notes": done.notes,
        "doubts": cli_own::doubts(done.doubts.clone()),
        "members": members,
        "me": own_name(r, v)?,
        "key": Me::in_vault(v)?.public,
        "did": more,
    }))
}

/// The members, for a sentence.
fn names(ring: &Ring) -> String {
    let all: Vec<String> = ring.members.keys().cloned().collect();
    all.join(", ")
}

/// What people should know about who can read.
fn say(notes: &[String]) {
    for n in notes {
        println!("{n}");
    }
}

/// Members who may go by another list, and what each of them does about it.
fn say_doubts(doubts: &[(String, String)], me: &str, mine: Option<Person>) {
    if doubts.is_empty() {
        return;
    }
    println!("\nNot sure that all of them go by this list:");
    for (name, by) in doubts {
        println!("  {name}: there is a list from {by} that is for {name} and that you cannot read");
    }
    let key = mine.map_or_else(String::new, |k| k.to_string());
    println!(
        "That cannot be told from here, and whoever goes by another list may go on writing for the wrong people. Each of them runs this, which says who can read, and `sc private members` stops saying it here after your next `sc pull`:\n\n  sc private accept --name {me} {key}"
    );
}

/// A name that gets another key is how somebody would get in as someone else.
fn say_other_key(name: &str, had: Option<Person>, who: Person) {
    if let Some(had) = had.filter(|h| *h != who) {
        eprintln!(
            "sc: {name} had another key until now, {had}. Only {name} can say whether the new one is right: ask them yourself, on a call or in person"
        );
    }
}

pub fn run(cmd: PrivateCmd, by: &By) -> ExitCode {
    match run_inner(cmd, by) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("sc: {e}");
            let code = e.downcast_ref::<sc::remote::RemoteError>();
            let code = code.map(sc::remote::RemoteError::exit_code);
            let repo = e.downcast_ref::<sc::repo::RepoError>();
            let code = code.or(repo.map(sc::repo::RepoError::exit_code));
            ExitCode::from(code.unwrap_or(2))
        }
    }
}

fn run_inner(cmd: PrivateCmd, by: &By) -> Res<ExitCode> {
    // Who can read what is a person's decision, as approvals are.
    let reads = matches!(
        cmd,
        PrivateCmd::Members { .. }
            | PrivateCmd::Key
            | PrivateCmd::Status { .. }
            // An agent's app keeps text there too, and it lets nobody in.
            | PrivateCmd::CloseUnsaved { .. }
    );
    if by.agent.is_some() && !reads {
        return Err(
            "a person decides who can read private files, and which count, not an agent".into(),
        );
    }
    match cmd {
        PrivateCmd::Status { fetch, json } => cli_own::status(fetch, json, by)?,
        PrivateCmd::Setup {
            recovery_out,
            put_aside,
            json,
            ..
        } => cli_own::setup(recovery_out, put_aside, json)?,
        PrivateCmd::Recovery { out, check, json } => cli_own::recovery(out, check, json)?,
        PrivateCmd::CloseKey { json } => cli_own::close_key(json)?,
        PrivateCmd::CloseUnsaved { json } => {
            let dir = sc::config::close_unsaved()?;
            if json {
                cli_own::print(&json!({ "closed": true }))?;
            } else {
                println!("only you can open {}", dir.display());
            }
        }
        PrivateCmd::Backup { to, json } => cli_own::backup(to, json)?,
        PrivateCmd::Recover {
            recovery_key,
            from,
            json,
        } => cli_own::recover(recovery_key, from, json)?,
        PrivateCmd::Key => {
            println!("{}", Me::in_vault(&vault()?)?.public);
            eprintln!(
                "Send it to someone who can read the private files, in a way in which they know it is you."
            );
        }
        PrivateCmd::Share { name, key, rest } => {
            let who = Person::read(&key)?;
            let (r, remote) = here()?;
            let v = vault()?;
            if rest.look {
                look(&r, &remote, &name, Some(who), &rest, by, &v)?;
                return Ok(ExitCode::SUCCESS);
            }
            let done = or_notes(
                &remote,
                remote.share(&r, &name, who, &(&rest).into(), by, &v),
            )?;
            if rest.json {
                after(&r, &v, &done, json!({ "in": name }))?;
                return Ok(ExitCode::SUCCESS);
            }
            say(&done.notes);
            let me = own_name(&r, &v)?;
            println!(
                "{name} can read this repository's private files once they accept your key. Send it to them yourself:\n\n  sc private accept --name {me} {}",
                Me::in_vault(&v)?.public
            );
            say_doubts(&done.doubts, &me, done.mine);
        }
        PrivateCmd::Accept {
            key,
            name,
            again,
            json,
        } => {
            let who = Person::read(&key)?;
            let (r, remote) = here()?;
            let v = vault()?;
            say_other_key(&name, sc::ring::known(&v, r.id())?.get(&name).copied(), who);
            let (found, done) = or_notes(&remote, remote.accept(&r, &name, who, again, by, &v))?;
            if json {
                let kept = Kept::find(&v, r.id())?;
                let own = Me::in_vault(&v)?.public == who;
                let came = match (&kept, &found.taken_out_by) {
                    (None, _) => "nothing-yet",
                    (_, Some(_)) => "taken-out",
                    (Some(_), _) if own => "sent",
                    (Some(k), _) if k.ring.has(who) => "accepted",
                    _ => "not-on-the-list",
                };
                let more = json!({
                    "came": came,
                    "taken_out_by": found.taken_out_by,
                    "opened": found.opened,
                    "closed": found.locked + found.broken,
                });
                after(&r, &v, &done, more)?;
                return Ok(ExitCode::from(u8::from(came == "taken-out")));
            }
            say(&done.notes);
            accepted(&r, &v, &name, who, &found)?;
            say_doubts(&done.doubts, &own_name(&r, &v)?, done.mine);
        }
        PrivateCmd::Members { json } => {
            let (r, _) = here()?;
            let v = vault()?;
            let kept = Kept::find(&v, r.id())?
                .ok_or("you cannot read this repository's private files (or it has none yet)")?;
            let ring = &kept.ring;
            if json {
                let keys: std::collections::BTreeMap<&String, Person> =
                    ring.members.iter().map(|(n, m)| (n, m.key)).collect();
                println!("{}", serde_json::to_string(&keys)?);
            } else {
                for (name, m) in &ring.members {
                    let word = ring.word(m);
                    let word = match word.iter().all(|w| w == name) {
                        true => "on their own word".into(),
                        false => format!("on the word of {}", word.join(", ")),
                    };
                    println!("{name}  {}  {word}", m.key);
                }
                if !kept.log.is_empty() {
                    println!("\nLast changes, by when they came here:");
                }
                for (time, what) in kept.log.iter().rev().take(10) {
                    println!("  {}  {what}", sc::repo::utc_time(*time));
                }
                let me = Me::in_vault(&v)?.public;
                say_doubts(&kept.doubts(me), &own_name(&r, &v)?, Some(me));
            }
        }
        PrivateCmd::Remove { name, rest } => {
            let (r, remote) = here()?;
            let v = vault()?;
            if rest.look {
                look(&r, &remote, &name, None, &rest, by, &v)?;
                return Ok(ExitCode::SUCCESS);
            }
            let had = Kept::find(&v, r.id())?.map(|k| k.ring);
            let done = or_notes(&remote, remote.unshare(&r, &name, &(&rest).into(), by, &v))?;
            if !rest.json {
                say(&done.notes);
            }
            let ring = Kept::find(&v, r.id())?.ok_or("the list was not kept")?.ring;
            let also = had.iter().flat_map(|h| &h.members);
            let also = also.filter(|(n, m)| **n != name && !ring.has(m.key));
            let mut out = vec![name.clone()];
            out.extend(also.map(|(n, _)| n.clone()));
            if rest.json {
                after(&r, &v, &done, json!({ "out": out }))?;
                return Ok(ExitCode::from(u8::from(!done.doubts.is_empty())));
            }
            let out = out.join(", ");
            println!(
                "out: {out}. What is made private from now on is for {} alone. What was there before, whoever could read it may have kept: change secrets among it. To keep someone off the host as well: `sc-host account off`",
                names(&ring)
            );
            if !done.doubts.is_empty() {
                say_doubts(&done.doubts, &own_name(&r, &v)?, done.mine);
                return Ok(ExitCode::from(1));
            }
        }
        PrivateCmd::Restore { rev } => {
            let r = Repo::discover(&std::env::current_dir()?)?;
            let done = r.restore_private(rev.as_deref(), by, &vault()?)?;
            println!(
                "[{} {}] {} private file(s) of commit {}, by {}",
                done.branch,
                &done.commit[..12],
                done.files,
                &done.from[..12],
                clean_line(&done.from_by)
            );
            for (id, who, why) in &done.left_out {
                println!(
                    "  left out: what {} by {} did to private files ({why})",
                    &id[..12],
                    clean_line(who)
                );
            }
            println!("`sc push` brings it to the others");
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// What this person is called among those who can read.
fn own_name(r: &Repo, v: &Vault) -> Res<String> {
    let me = Me::in_vault(v)?.public;
    let kept = Kept::find(v, r.id())?;
    let name = kept.as_ref().and_then(|k| k.name_of(me));
    Ok(name.unwrap_or("someone").into())
}

/// Says what came of accepting `who`, called `name`.
fn accepted(r: &Repo, v: &Vault, name: &str, who: Person, found: &Absorbed) -> Res<()> {
    let Some(kept) = Kept::find(v, r.id())? else {
        println!(
            "accepted. Nothing from {name} waits for you in this repository yet: `sc pull` takes it when it is there"
        );
        return Ok(());
    };
    let ring = &kept.ring;
    if Me::in_vault(v)?.public == who {
        println!(
            "sent: {} can read this repository's private files",
            names(ring)
        );
        return Ok(());
    }
    if let Some(by) = &found.taken_out_by {
        return Err(format!(
            "nothing was changed: {by} took {} out of those who can read this repository's private files, who are {} now. Ask them. If {name} is right, and {by} is not: the same with --again",
            kept.name_of(who).unwrap_or(name),
            names(ring)
        )
        .into());
    }
    if !ring.has(who) {
        println!(
            "accepted, but nothing from {name} waits for you here that counts: those who can read the private files are {}",
            names(ring)
        );
        return Ok(());
    }
    println!(
        "accepted: {} can read this repository's private files. Those of {} commit(s) are in your vault now, and those of this one in the folder{}",
        names(ring),
        found.opened,
        if found.locked + found.broken > 0 {
            format!(
                "; those of {} could not be opened",
                found.locked + found.broken
            )
        } else {
            String::new()
        }
    );
    Ok(())
}
