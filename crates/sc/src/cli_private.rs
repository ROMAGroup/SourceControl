//! `sc private ...`: who can read a repository's private files on a host that
//! cannot (docs/private-files.md).

use crate::cli_repo::vault_opt;
use clap::Subcommand;
use sc::access::clean_line;
use sc::config;
use sc::remote::Remote;
use sc::repo::{By, Repo};
use sc::ring::{Me, Person, Ring};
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
    },
    /// Take what someone shared with you, after they told you their key. With
    /// your own key: begin on your own where nobody you work with has private
    /// files yet, or send the host again who can read yours
    Accept {
        /// Their key
        key: String,
        /// Who it is
        #[arg(long, default_value = "someone")]
        name: String,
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
    },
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

/// The members, for a sentence. Other members chose the names.
fn names(ring: &Ring) -> String {
    let all: Vec<String> = ring.members.keys().map(|n| clean_line(n)).collect();
    all.join(", ")
}

pub fn run(cmd: PrivateCmd, by: &By) -> ExitCode {
    match run_inner(cmd, by) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sc: {e}");
            let code = e
                .downcast_ref::<sc::remote::RemoteError>()
                .map_or(2, sc::remote::RemoteError::exit_code);
            ExitCode::from(code)
        }
    }
}

fn run_inner(cmd: PrivateCmd, by: &By) -> Res<()> {
    // Who can read what is a person's decision, as approvals are.
    if by.agent.is_some() && !matches!(cmd, PrivateCmd::Members { .. } | PrivateCmd::Key) {
        return Err("a person decides who can read private files, not an agent".into());
    }
    match cmd {
        PrivateCmd::Setup { recovery_out, .. } => setup(recovery_out)?,
        PrivateCmd::Key => {
            println!("{}", Me::in_vault(&vault()?)?.public);
            eprintln!(
                "Send it to someone who can read the private files, in a way in which they know it is you."
            );
        }
        PrivateCmd::Share { name, key } => {
            let who = Person::read(&key)?;
            let (r, remote) = here()?;
            let mine = remote.share(&r, &name, who, by, &vault()?)?;
            println!(
                "{name} can read this repository's private files once they accept your key. Send it to them yourself:\n\n  sc private accept --name {} {mine}",
                by.person.as_deref().unwrap_or("someone"),
            );
        }
        PrivateCmd::Accept { key, name } => {
            let who = Person::read(&key)?;
            let (r, remote) = here()?;
            let v = vault()?;
            let found = remote.accept(&r, &name, who, by, &v)?;
            match Ring::find(&v, r.id())? {
                Some(ring) if ring.has(who) && Me::in_vault(&v)?.public == who => {
                    println!(
                        "sent: {} can read this repository's private files",
                        names(&ring)
                    );
                }
                None => println!(
                    "accepted. Nothing from {name} waits for you in this repository yet: `sc pull` takes it when it is there"
                ),
                Some(ring) if !ring.has(who) => println!(
                    "accepted, but nothing from {name} waits for you here that counts: those who can read the private files are {}",
                    names(&ring)
                ),
                Some(ring) => println!(
                    "accepted: {} can read this repository's private files. Those of {} commit(s) are in your vault now, and those of this one in the folder{}",
                    names(&ring),
                    found.opened,
                    if found.locked + found.broken > 0 {
                        format!(
                            "; those of {} could not be opened",
                            found.locked + found.broken
                        )
                    } else {
                        String::new()
                    }
                ),
            }
        }
        PrivateCmd::Members { json } => {
            let (r, _) = here()?;
            let ring = Ring::find(&vault()?, r.id())?
                .ok_or("you cannot read this repository's private files (or it has none yet)")?;
            if json {
                println!("{}", serde_json::to_string(&ring.members)?);
            } else {
                for (name, key) in &ring.members {
                    // Another member chose it.
                    println!("{}  {key}", clean_line(name));
                }
            }
        }
        PrivateCmd::Remove { name } => {
            let (r, remote) = here()?;
            remote.unshare(&r, &name, by, &vault()?)?;
            println!(
                "{name} cannot read what is made private from now on. What was there before, {name} may have kept: change secrets among it. To keep {name} off the host as well: `sc-host account off`"
            );
        }
    }
    Ok(())
}
