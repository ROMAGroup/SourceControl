//! `sc private` on a person's own vault: how it stands, and making, backing up
//! and bringing it back (docs/private-files.md, "Keys and backups").

use crate::cli_private::{Res, here, vault};
use crate::cli_repo::{or_notes, vault_opt};
use sc::config;
use sc::own::{Did, Own, State, Written};
use sc::remote::Remote;
use sc::repo::{By, Repo};
use sc::ring::{Kept, Me, Member, Person};
use sc::vault::Vault;
use serde::Serialize;
use serde_json::json;
use std::path::{Path, PathBuf};

/// This person's own vault, which these commands change.
fn own() -> Res<Own> {
    if config::vault_is_named() {
        return Err(format!(
            "{}, {} or {} is set, so that vault is used and not the one in your home directory. Unset them, or use `sc vault` for that one",
            config::VAULT_DIR,
            config::VAULT_KEY_FILE,
            config::VAULT_KEY
        )
        .into());
    }
    Own::find().ok_or_else(|| "no home directory: set SC_HOME".into())
}

pub fn print(v: &impl Serialize) -> Res<()> {
    println!("{}", serde_json::to_string(v)?);
    Ok(())
}

/// Where a new recovery key is, and what to know about that place.
fn say_recovery(out: &Path, w: &Written) {
    println!(
        "recovery key: {}. {}",
        out.display(),
        crate::RECOVERY_ADVICE
    );
    if w.same_disk {
        println!("It is on the same disk as the vault now: if that disk goes, both do.");
    }
    if w.others_can_read {
        println!("Others who use this computer can read that file: its disk has no permissions.");
    }
}

fn say_kept(did: &Did) {
    for p in &did.kept {
        println!("what was there before is kept: {}", p.display());
    }
}

pub fn setup(recovery_out: Option<PathBuf>, put_aside: bool, json: bool) -> Res<()> {
    let own = own()?;
    let did = own.setup(recovery_out.as_deref(), put_aside)?;
    // So that there is one to show from now on.
    let me = Me::in_vault(&vault()?)?.public;
    if json {
        return print(&json!({ "did": did, "key": me }));
    }
    println!(
        "your vault is {}, its key {}",
        own.vault.display(),
        own.key.display()
    );
    if let (Some(out), Some(w)) = (&recovery_out, &did.recovery) {
        say_recovery(out, w);
    }
    say_kept(&did);
    Ok(())
}

pub fn recovery(out: Option<PathBuf>, check: Option<PathBuf>, json: bool) -> Res<()> {
    let own = own()?;
    if let Some(file) = check {
        let others_can_read = own.check_recovery(&file)?;
        if json {
            return print(&json!({ "opens": true, "others_can_read": others_can_read }));
        }
        println!("{} opens your vault", file.display());
        return Ok(());
    }
    let out = out.ok_or("say where: --out FILE")?;
    let did = own.new_recovery(&out)?;
    if json {
        return print(&json!({ "did": did }));
    }
    if let Some(w) = &did.recovery {
        say_recovery(&out, w);
    }
    say_kept(&did);
    println!(
        "The recovery key before this one opens only that old vault: delete both once you stored the new one"
    );
    Ok(())
}

pub fn close_key(json: bool) -> Res<()> {
    let own = own()?;
    own.close_key()?;
    if json {
        return print(&json!({ "closed": true }));
    }
    println!("only you can read {} now. {SEEN}", own.key.display());
    Ok(())
}

pub fn backup(to: PathBuf, json: bool) -> Res<()> {
    let made = own()?.backup(&to)?;
    if json {
        return print(&made);
    }
    println!(
        "copied: {} ({} bytes). It is encrypted, and opens with the recovery key: keep that somewhere else",
        made.folder.display(),
        made.bytes
    );
    for d in &made.damaged {
        println!("damaged, in your vault as well: {d}");
    }
    Ok(())
}

pub fn recover(file: PathBuf, from: Option<PathBuf>, json: bool) -> Res<()> {
    let own = own()?;
    let did = own.recover(&file, from.as_deref())?;
    let me = Me::in_vault(&vault()?)?.public;
    if json {
        return print(&json!({ "did": did, "key": me }));
    }
    println!(
        "your vault is {} again, with a new everyday key in {}. The recovery key stays the same, and so does the key you gave others",
        own.vault.display(),
        own.key.display()
    );
    say_kept(&did);
    if did.others_can_read {
        println!(
            "Others may have read the recovery key where it lies: `sc private recovery --out FILE` makes another one, best on another disk"
        );
    }
    if from.is_some() {
        println!(
            "Now run `sc pull` in each of your repositories before you commit there: it brings who can read by now, and what came after the copy was made, as far as it was pushed"
        );
    }
    Ok(())
}

/// What `sc private status --json` says. It holds no secret.
#[derive(Serialize)]
struct Status {
    /// An agent asks: it hears of the vault it was given and of no other, and
    /// changes nothing here.
    for_agent: bool,
    vault: VaultIs,
    /// This person's key for others, if they have one yet.
    key: Option<Person>,
    /// `null` outside a repository.
    repository: Option<Here>,
    /// What the host said (`--fetch`).
    asked: Option<Asked>,
}

#[derive(Serialize)]
struct VaultIs {
    state: State,
    /// Why it does not open.
    why: Option<String>,
    /// The key file is only a link, and that is why. Nothing is lost, and `why`
    /// says what to do.
    key_is_link: bool,
    /// `SC_VAULT_DIR` and the like name another than the person's own.
    named_by_environment: bool,
    folder: Option<PathBuf>,
    key_file: Option<PathBuf>,
    /// Whether it has a recovery key; `null` when it does not open.
    recovery: Option<bool>,
    /// A step was cut off. The next one puts it right.
    unfinished: bool,
}

#[derive(Serialize)]
struct Here {
    /// It has a host, through which private files are shared.
    host: bool,
    /// The commit has private files that never came to the folder.
    missing: bool,
    /// Somebody has a list of who can read here, as far as this copy knows.
    others_have_some: bool,
    members: Vec<Reader>,
    /// The newest first.
    changes: Vec<Change>,
    doubts: Vec<Doubt>,
}

#[derive(Serialize)]
struct Reader {
    name: String,
    key: Person,
    me: bool,
    /// On whose word they are there, by name.
    word: Vec<String>,
}

#[derive(Serialize)]
struct Change {
    time: u64,
    what: String,
}

/// `name` may go by another list, which `by` made.
#[derive(Serialize)]
pub struct Doubt {
    name: String,
    by: String,
}

/// Those of [`Kept::doubts`], for a program.
pub fn doubts(all: Vec<(String, String)>) -> Vec<Doubt> {
    all.into_iter()
        .map(|(name, by)| Doubt { name, by })
        .collect()
}

#[derive(Serialize)]
struct Asked {
    notes: Vec<String>,
    /// Somebody whose key was not accepted here lets this person read. Whose key
    /// that is only they can say, so it is not told as if the host knew.
    someone_waits: bool,
    /// Who made another list than the one this person goes by.
    another_list_by: Option<String>,
}

/// Finds the vault that counts for whoever asks, and says how it stands.
fn vault_is(agent: bool) -> Res<(VaultIs, Option<Vault>)> {
    let named = config::vault_is_named();
    let own = Own::find().filter(|_| !agent && !named);
    let (mut state, mut why) = own.as_ref().map_or((State::None, None), Own::state);
    let mut v = None;
    if own.is_none() || state == State::Ready {
        match vault_opt() {
            Ok(found) => v = found,
            Err(e) => (state, why) = (State::Closed, Some(e.to_string())),
        }
    }
    if v.is_some() {
        state = State::Ready;
    }
    let key = match &own {
        Some(o) => Some(o.key.clone()),
        None => std::env::var_os(config::VAULT_KEY_FILE).map(PathBuf::from),
    };
    let link = key.and_then(|k| std::fs::symlink_metadata(k).ok());
    let is = VaultIs {
        state,
        why,
        key_is_link: state == State::Closed && link.is_some_and(|m| m.is_symlink()),
        named_by_environment: named,
        folder: own.as_ref().map(|o| o.vault.clone()),
        key_file: own.as_ref().map(|o| o.key.clone()),
        recovery: v.as_ref().map(Vault::has_recovery).transpose()?,
        unfinished: own.as_ref().is_some_and(Own::unfinished),
    };
    Ok((is, v))
}

/// Who can read the private files of `r`, as `v` knows.
fn repository(r: &Repo, v: Option<&Vault>, me: Option<Person>) -> Res<Here> {
    let kept = v.map(|v| Kept::find(v, r.id())).transpose()?.flatten();
    let mut here = Here {
        host: r.host_remote().is_some(),
        missing: r.lacks_private()?,
        others_have_some: r.someones_ring()?,
        members: Vec::new(),
        changes: Vec::new(),
        doubts: Vec::new(),
    };
    if let Some(k) = &kept {
        let reader = |(name, m): (&String, &Member)| Reader {
            name: name.clone(),
            key: m.key,
            me: Some(m.key) == me,
            word: k.ring.word(m),
        };
        here.members = k.ring.members.iter().map(reader).collect();
        let last = k.log.iter().rev().take(20).cloned();
        here.changes = last.map(|(time, what)| Change { time, what }).collect();
        here.doubts = doubts(me.map_or_else(Vec::new, |me| k.doubts(me)));
    }
    Ok(here)
}

/// Asks the host who can read now.
fn ask(r: &Repo, remote: &Remote, by: &By, v: &Vault) -> Res<Asked> {
    let (found, notes) = or_notes(remote, remote.look_private(r, by, v))?;
    let kept = Kept::find(v, r.id())?;
    let name = |p| {
        let name = kept.as_ref().and_then(|k| k.name_of(p));
        name.unwrap_or("someone").to_string()
    };
    Ok(Asked {
        notes,
        someone_waits: found.stranger.is_some(),
        another_list_by: found.other.map(name),
    })
}

/// How things stand, for people and programs. Changes nothing but what
/// `fetch` learns.
pub fn status(fetch: bool, json: bool, by: &By) -> Res<()> {
    let for_agent = by.agent.is_some();
    let (vault, v) = vault_is(for_agent)?;
    let me = v.as_ref().map(Me::find).transpose()?.flatten();
    let key = me.map(|m| m.public);
    let asked = match fetch {
        false => None,
        true => {
            let (r, remote) = here()?;
            let v = v.as_ref();
            let v = v.ok_or("the host is asked about private files with a vault that opens")?;
            Some(ask(&r, &remote, by, v)?)
        }
    };
    let r = Repo::discover(&std::env::current_dir()?).ok();
    let r = r.map(|r| repository(&r, v.as_ref(), key)).transpose()?;
    let all = Status {
        for_agent,
        vault,
        key,
        repository: r,
        asked,
    };
    if json {
        return print(&all);
    }
    say_status(&all);
    Ok(())
}

fn say_status(all: &Status) {
    let vault = &all.vault;
    println!(
        "{}",
        match (vault.state, vault.recovery) {
            (State::None, _) => "no vault: `sc private setup` makes one".to_string(),
            (State::Ready, Some(true)) => "your vault opens, and has a recovery key".into(),
            (State::Ready, _) => "your vault opens. It has NO recovery key: if this computer is lost, so is what only you had. `sc private recovery --out FILE` makes one".into(),
            (State::KeyGone, _) => format!("your vault is here, and its key is gone. {LOST_KEY}"),
            (State::VaultGone, _) => "your vault is gone, and its key is here. `sc private recover --recovery-key FILE --from FOLDER` brings back a copy. Without a copy: `sc private setup --put-aside`, and somebody who can read the files lets you in again".into(),
            (State::KeyOpen, _) => format!(
                "your everyday key is not used: {}. `sc private close-key` does it too. {SEEN}",
                vault.why.as_deref().unwrap_or_default()
            ),
            (State::Closed, _) if vault.key_is_link => format!(
                "your vault does not open: {}",
                vault.why.as_deref().unwrap_or_default()
            ),
            (State::Closed, _) => format!(
                "your vault does not open: {}. {LOST_KEY}",
                vault.why.as_deref().unwrap_or_default()
            ),
        }
    );
    if vault.unfinished {
        println!("a step on it was cut off: do it once more");
    }
    if let Some(key) = all.key {
        println!("your key, for others: {key}");
    }
    for n in all.asked.iter().flat_map(|a| &a.notes) {
        println!("{n}");
    }
    let Some(r) = &all.repository else { return };
    let names: Vec<&str> = r.members.iter().map(|m| m.name.as_str()).collect();
    if !names.is_empty() {
        println!(
            "who can read this repository's private files: {}",
            names.join(", ")
        );
    } else if r.others_have_some {
        println!("others have private files here, and you cannot read them yet");
    } else {
        println!("nobody shares private files here yet: the first to push one can read them");
    }
    if r.missing {
        println!(
            "private files of this commit are not in your folder. They count as there, and nothing deletes them"
        );
    }
}

const LOST_KEY: &str = "`sc private recover --recovery-key FILE` gets in with the recovery key. Without that nobody can, and there is no reset: `sc private setup --put-aside` begins anew, and somebody who can read the files lets you in again";
const SEEN: &str = "If somebody may have read it, change the passwords among your private files (\"Think a key was seen?\" in docs/private-files.md)";
