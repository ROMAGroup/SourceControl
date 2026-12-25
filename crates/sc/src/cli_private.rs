//! `sc private ...`: who can read a repository's private files on a host that
//! cannot (docs/private-files.md).

use crate::cli_repo::{or_notes, vault_opt};
use clap::Subcommand;
use sc::access::clean_line;
use sc::config;
use sc::remote::Remote;
use sc::repo::{Absorbed, By, Repo};
use sc::ring::{Choice, Kept, Me, Person, Ring};
use sc::vault::Vault;
use std::path::PathBuf;
use std::process::ExitCode;

/// What to do about private files.
#[derive(Subcommand)]
pub enum PrivateCmd {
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
}

impl From<Rest> for Choice {
    fn from(r: Rest) -> Choice {
        Choice {
            keep: r.keep,
            with_theirs: r.with_theirs,
        }
    }
}

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn vault() -> Res<Vault> {
    vault_opt()?.ok_or_else(|| {
        "private files need a vault: `sc private setup` makes one for you (or set SC_VAULT_DIR and SC_VAULT_KEY_FILE)".into()
    })
}

/// This repository and its host.
fn here() -> Res<(Repo, Remote)> {
    let r = Repo::discover(&std::env::current_dir()?)?;
    let url = r.host_remote().ok_or(
        "this repository has no host as its remote (`sc remote sc://...`); between folders, private files go from vault to vault",
    )?;
    let remote = Remote::open(&url)?;
    Ok((r, remote))
}

fn setup(recovery_out: Option<PathBuf>) -> Res<()> {
    let (dir, key_at) = config::home_vault_paths().ok_or("no home directory: set SC_HOME")?;
    if dir.exists() || key_at.exists() {
        return Err(format!(
            "there is a vault or key already: {} and {}",
            dir.display(),
            key_at.display()
        )
        .into());
    }
    std::fs::create_dir_all(dir.parent().ok_or("no home directory")?)?;
    let key = config::write_new_key(&key_at)?;
    let made = match &recovery_out {
        None => Vault::init(&dir, &key).map(drop).map_err(Into::into),
        Some(out) => config::write_new_key_kind(out, config::KeyKind::Recovery)
            .map_err(Into::into)
            .and_then(|rk| {
                Vault::init_with_recovery(&dir, &key, &rk)
                    .map(drop)
                    .map_err(|e| {
                        let _ = std::fs::remove_file(out);
                        e.into()
                    })
            }),
    };
    if let Err(e) = made {
        // Nothing was sealed with it yet.
        let _ = std::fs::remove_file(&key_at);
        return Err(e);
    }
    println!(
        "your vault is {}, its key {}",
        dir.display(),
        key_at.display()
    );
    if let Some(out) = recovery_out {
        println!(
            "recovery key: {}. {}",
            out.display(),
            crate::RECOVERY_ADVICE
        );
    }
    Ok(())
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
    if by.agent.is_some() && !matches!(cmd, PrivateCmd::Members { .. } | PrivateCmd::Key) {
        return Err(
            "a person decides who can read private files, and which count, not an agent".into(),
        );
    }
    match cmd {
        PrivateCmd::Setup { recovery_out, .. } => setup(recovery_out)?,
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
            let done = or_notes(&remote, remote.share(&r, &name, who, &rest.into(), by, &v))?;
            say(&done.notes);
            let me = own_name(&r, &v)?;
            println!(
                "{name} can read this repository's private files once they accept your key. Send it to them yourself:\n\n  sc private accept --name {me} {}",
                Me::in_vault(&v)?.public
            );
            say_doubts(&done.doubts, &me, done.mine);
        }
        PrivateCmd::Accept { key, name, again } => {
            let who = Person::read(&key)?;
            let (r, remote) = here()?;
            let v = vault()?;
            let (found, done) = or_notes(&remote, remote.accept(&r, &name, who, again, by, &v))?;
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
            let had = Kept::find(&v, r.id())?.map(|k| k.ring);
            let done = or_notes(&remote, remote.unshare(&r, &name, &rest.into(), by, &v))?;
            say(&done.notes);
            let ring = Kept::find(&v, r.id())?.ok_or("the list was not kept")?.ring;
            let also = had.iter().flat_map(|h| &h.members);
            let also = also.filter(|(n, m)| **n != name && !ring.has(m.key));
            let mut out = vec![name.clone()];
            out.extend(also.map(|(n, _)| n.clone()));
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
