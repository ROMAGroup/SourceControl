//! A person's own vault and its key, in their SourceControl folder: made,
//! backed up, and brought back after a loss (docs/private-files.md, "Keys and
//! backups"; why it is built this way: docs/security/research/keys-in-the-app.md).
//!
//! What holds for all of it:
//! - no key leaves this module but into its file, and nothing here prints one;
//! - nothing that may hold somebody's data is deleted, only renamed;
//! - the new vault and key are whole before anything old moves, so one that is
//!   cut off can be done again.

use crate::config::{self, ConfigError, KeyKind};
use crate::crypto::{self, Key};
use crate::lockfile;
use crate::vault::{Slot, Vault, VaultError, retry_io};
use serde::Serialize;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Why a step was not done.
#[derive(Debug, thiserror::Error)]
pub enum OwnError {
    /// The vault.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// A key file.
    #[error(transparent)]
    Key(#[from] ConfigError),
    /// The disk.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Something a person can put right.
    #[error("{0}")]
    Not(String),
}

type Result<T> = std::result::Result<T, OwnError>;

fn not<T>(why: impl Into<String>) -> Result<T> {
    Err(OwnError::Not(why.into()))
}

/// How a person's vault and key stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// Neither is there.
    None,
    /// The key opens the vault.
    Ready,
    /// The vault is there and its key is not.
    KeyGone,
    /// The key is there and its vault is not.
    VaultGone,
    /// Both are there, and others on this computer can read or change the key,
    /// so it is not used ([`Own::close_key`]).
    KeyOpen,
    /// Both are there, and the key does not open the vault.
    Closed,
}

/// Where a person's own vault and its key are.
#[derive(Debug, Clone)]
pub struct Own {
    /// The vault.
    pub vault: PathBuf,
    /// The everyday key.
    pub key: PathBuf,
}

/// A recovery key that was just written.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Written {
    /// It is on the same disk as the vault it opens, so both can go at once.
    pub same_disk: bool,
    /// Others who use this computer can read it: that disk has no permissions.
    pub others_can_read: bool,
}

/// What a step did besides.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Did {
    /// The recovery key, when one was written.
    pub recovery: Option<Written>,
    /// What was there before, by its new name.
    pub kept: Vec<PathBuf>,
    /// The recovery key that was read lies where others can read it.
    pub others_can_read: bool,
}

/// A copy of a vault.
#[derive(Debug, Clone, Serialize)]
pub struct Copied {
    /// Its folder.
    pub folder: PathBuf,
    /// Bytes in it.
    pub bytes: u64,
    /// What does not open in it, nor in the vault itself.
    pub damaged: Vec<String>,
}

fn there(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

fn stamp() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let t = crate::repo::utc_time(now.map_or(0, |d| d.as_secs()));
    let digits: String = t.chars().filter(char::is_ascii_digit).collect();
    let mut rnd = [0u8; 2];
    // Only so that two in one second differ.
    let _ = getrandom::fill(&mut rnd);
    format!("{digits}-{}", crypto::hex(&rnd))
}

/// `path` with `end` after its name.
fn beside(path: &Path, end: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(end);
    path.with_file_name(name)
}

impl Own {
    /// This person's.
    pub fn find() -> Option<Own> {
        config::home_vault_paths().map(|(vault, key)| Own { vault, key })
    }

    fn new_vault(&self) -> PathBuf {
        beside(&self.vault, ".new")
    }

    fn new_key(&self) -> PathBuf {
        beside(&self.key, ".new")
    }

    /// How they stand. `Err`: why the key does not open the vault, or cannot
    /// be read, goes beside [`State::Closed`].
    pub fn state(&self) -> (State, Option<String>) {
        match (there(&self.vault), there(&self.key)) {
            (false, false) => (State::None, None),
            (true, false) => (State::KeyGone, None),
            (false, true) => (State::VaultGone, None),
            (true, true) => match self.open() {
                Ok(_) => (State::Ready, None),
                Err(OwnError::Key(ConfigError::KeyOpen { how, .. })) => (State::KeyOpen, Some(how)),
                Err(e) => (State::Closed, Some(e.to_string())),
            },
        }
    }

    fn open(&self) -> Result<Vault> {
        Ok(Vault::open(&self.vault, &config::load_key(&self.key)?)?)
    }

    /// One at a time, for everything that changes which vault or key is there.
    fn alone(&self) -> Result<lockfile::Held> {
        if let Some(dir) = self.key.parent() {
            fs::create_dir_all(dir)?;
        }
        let at = beside(&self.key, ".lock");
        let held = lockfile::lock(&at, lockfile::wait()?)?;
        held.ok_or(OwnError::Vault(VaultError::Locked(at)))
    }

    /// Whether a step was cut off here. The next one puts that right.
    pub fn unfinished(&self) -> bool {
        there(&self.new_vault()) || there(&self.new_key())
    }

    /// Ends what a step left that was cut off (see [`Own::install`]).
    fn settle(&self) -> Result<()> {
        let (vault, key) = (self.new_vault(), self.new_key());
        let opens =
            |k: &Path, v: &Path| config::load_key(k).is_ok_and(|k| Vault::open(v, &k).is_ok());
        if opens(&key, &self.vault) {
            // A new key for the vault in place.
            self.aside(&self.key, "old")?;
            retry_io(|| fs::rename(&key, &self.key))?;
        } else if !there(&self.vault) && opens(&key, &vault) {
            self.aside(&self.key, "old")?;
            retry_io(|| fs::rename(&key, &self.key))?;
            retry_io(|| fs::rename(&vault, &self.vault))?;
        } else if !there(&self.vault) && opens(&self.key, &vault) {
            retry_io(|| fs::rename(&vault, &self.vault))?;
        }
        // What is left never came into use.
        self.aside(&key, "unused")?;
        self.aside(&vault, "unused")?;
        Ok(())
    }

    /// Puts the new vault and key, both whole, in the place of what is there.
    /// Cut off anywhere in it, [`Own::settle`] goes on: until the last rename
    /// one of the two keys opens the new vault.
    fn install(&self, why: &str) -> Result<Vec<PathBuf>> {
        let old = self.aside(&self.vault, why)?;
        let kept = old.into_iter().chain(self.aside(&self.key, why)?).collect();
        retry_io(|| fs::rename(self.new_key(), &self.key))?;
        retry_io(|| fs::rename(self.new_vault(), &self.vault))?;
        Ok(kept)
    }

    /// Makes `f`'s vault and key as the new ones. If it fails, what it made is
    /// gone: nothing was sealed with it yet.
    fn build(&self, f: impl FnOnce(&Path, &Key) -> Result<()>) -> Result<()> {
        let key = config::write_new_key(&self.new_key())?;
        let made = f(&self.new_vault(), &key).and_then(|()| {
            let read = config::load_key(&self.new_key())?;
            Vault::open(&self.new_vault(), &read)?.counter()?;
            Ok(())
        });
        if made.is_err() {
            let _ = fs::remove_file(self.new_key());
            let _ = fs::remove_dir_all(self.new_vault());
        }
        made
    }

    /// Makes a vault and its key, and a recovery key in `recovery`. With
    /// `put_aside`, a vault or key that is there is renamed first.
    pub fn setup(&self, recovery: Option<&Path>, put_aside: bool) -> Result<Did> {
        let _alone = self.alone()?;
        self.settle()?;
        if !put_aside && (there(&self.vault) || there(&self.key)) {
            return not(format!(
                "there is a vault or key already: {} and {}",
                self.vault.display(),
                self.key.display()
            ));
        }
        let mut did = Did::default();
        let made = self.build(|vault, key| {
            let Some(out) = recovery else {
                return Ok(Vault::init(vault, key).map(drop)?);
            };
            let give = |rk: &Key| Ok(Vault::init_with_recovery(vault, key, rk).map(drop)?);
            did.recovery = Some(self.write_recovery(out, give, vault)?);
            Ok(())
        });
        if let Err(e) = made {
            if let (Some(_), Some(out)) = (&did.recovery, recovery) {
                let _ = fs::remove_file(out);
            }
            return Err(e);
        }
        did.kept = self.install("before")?;
        Ok(did)
    }

    /// Writes a new recovery key to `out`, lets `give` make it one of `vault`,
    /// and shows with the file itself that it opens it. Otherwise the file is
    /// gone again.
    fn write_recovery(
        &self,
        out: &Path,
        give: impl FnOnce(&Key) -> Result<()>,
        vault: &Path,
    ) -> Result<Written> {
        let same_disk = self.place(out)?;
        let rk = config::write_new_key_kind(out, KeyKind::Recovery)?;
        let proven = give(&rk).and_then(|()| {
            let (read, others_can_read) = config::load_recovery_key(out)?;
            opens_it(vault, &read)?;
            Ok(Written {
                same_disk,
                others_can_read,
            })
        });
        // Not if it is the vault's by now: it may be the only way in.
        let in_use = vault == self.vault && Vault::open(vault, &rk).is_ok();
        if proven.is_err() && !in_use {
            let _ = fs::remove_file(out);
        }
        proven
    }

    /// Whether a key or a copy may go to `out`, and whether that is on the
    /// vault's own disk.
    fn place(&self, out: &Path) -> Result<bool> {
        let dir = match out.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let Ok(dir) = fs::canonicalize(dir) else {
            return not(format!("there is no folder {}", dir.display()));
        };
        if there(&self.vault) {
            outside(&self.vault, out)?;
        }
        let home = self.key.parent().unwrap_or(Path::new("."));
        let home = fs::canonicalize(home)?;
        for d in dir.ancestors() {
            if d == home {
                return not(format!(
                    "{} is where the vault and its key are: what is lost with them is no backup. Take another folder, best on another disk",
                    home.display()
                ));
            }
            if d.join(crate::repo::DIR).join("config.json").is_file() || there(&d.join(".git")) {
                return not(format!(
                    "{} is in a repository, whose files others get. Take a folder outside it",
                    dir.display()
                ));
            }
        }
        Ok(same_disk(&dir, &home))
    }

    /// Gives the vault another recovery key, in `out`. The one before opens
    /// only the old vault, which stays beside it.
    pub fn new_recovery(&self, out: &Path) -> Result<Did> {
        let _alone = self.alone()?;
        self.settle()?;
        let v = config::remember(self.open()?)?;
        let mut kept = Vec::new();
        let give = |rk: &Key| {
            kept.push(v.set_key(Slot::Recovery, rk)?);
            Ok(())
        };
        let written = self.write_recovery(out, give, &self.vault)?;
        Ok(Did {
            recovery: Some(written),
            kept,
            others_can_read: false,
        })
    }

    /// Whether the key in `file` is the vault's recovery key. Changes nothing.
    /// `true`: others can read the file.
    pub fn check_recovery(&self, file: &Path) -> Result<bool> {
        let (rk, others) = config::load_recovery_key(file)?;
        opens_it(&self.vault, &rk)?;
        Ok(others)
    }

    /// A new everyday key, by the recovery key in `file`: for the vault that is
    /// here, or for the copy of one in `from`, which takes its place here.
    pub fn recover(&self, file: &Path, from: Option<&Path>) -> Result<Did> {
        let _alone = self.alone()?;
        self.settle()?;
        let (rk, others_can_read) = config::load_recovery_key(file)?;
        let kept = match from {
            None if !there(&self.vault) => {
                return not(format!(
                    "there is no vault in {}. A recovery key opens a vault and holds none: say where a copy of yours is (--from)",
                    self.vault.display()
                ));
            }
            None => {
                let v = config::remember(opens_it(&self.vault, &rk)?)?;
                let nk = config::write_new_key(&self.new_key())?;
                let retired = match v.set_key(Slot::Primary, &nk) {
                    Ok(r) => r,
                    Err(e) => {
                        // Only while the vault in place is still the old one.
                        if Vault::open(&self.vault, &rk).is_ok()
                            && Vault::open(&self.vault, &nk).is_err()
                        {
                            let _ = fs::remove_file(self.new_key());
                        }
                        return Err(e.into());
                    }
                };
                let old = self.aside(&self.key, "old")?;
                retry_io(|| fs::rename(self.new_key(), &self.key))?;
                [Some(retired), old].into_iter().flatten().collect()
            }
            Some(from) => {
                if self.state().0 == State::KeyOpen {
                    return not(
                        "your key opens your vault, and is not used because others can read it: `sc private close-key` puts that right. Nothing was changed",
                    );
                }
                if self.state().0 == State::Ready {
                    return not(format!(
                        "your vault in {} opens with its key, and may have more than the copy: nothing was changed",
                        self.vault.display()
                    ));
                }
                let copy = opens_it(from, &rk)?;
                self.build(|vault, key| Ok(copy.restore_to(vault, key).map(drop)?))?;
                self.install("before")?
            }
        };
        Ok(Did {
            recovery: None,
            kept,
            others_can_read,
        })
    }

    /// Lets only this person open the everyday key, which others can. What it
    /// opens stays the same.
    pub fn close_key(&self) -> Result<()> {
        let _alone = self.alone()?;
        if config::close_key(&self.key)? {
            return not(format!(
                "others can still read {}: its disk has no permissions, or the file is somebody else's. Move your SourceControl folder to another disk (SC_HOME)",
                self.key.display()
            ));
        }
        self.open().map(drop)
    }

    /// Copies the vault, encrypted as it is, into a new folder in `to`.
    pub fn backup(&self, to: &Path) -> Result<Copied> {
        let _alone = self.alone()?;
        self.settle()?;
        let v = config::remember(self.open()?)?;
        if !v.has_recovery()? {
            return not(
                "the vault has no recovery key, so a copy could not be opened once this computer is gone. Make one first: `sc private recovery --out FILE`",
            );
        }
        let folder = to.join(format!("sourcecontrol-vault-{}", stamp()));
        self.place(&folder)?;
        let bytes = v.copy_to(&folder)?;
        let copy = Vault::open(&folder, &config::load_key(&self.key)?)?;
        Ok(Copied {
            damaged: copy.verify()?,
            folder,
            bytes,
        })
    }

    /// Renames `path`, if it is there, to a name that says why. Its new name.
    fn aside(&self, path: &Path, why: &str) -> Result<Option<PathBuf>> {
        if !there(path) {
            return Ok(None);
        }
        let to = beside(path, &format!(".{why}-{}", stamp()));
        retry_io(|| fs::rename(path, &to))?;
        Ok(Some(to))
    }
}

/// The vault in `dir`, opened with its recovery key `rk` and no other.
fn opens_it(dir: &Path, rk: &Key) -> Result<Vault> {
    match Vault::open(dir, rk) {
        Ok(v) if v.opened_with() == Slot::Recovery => Ok(v),
        Ok(_) | Err(VaultError::WrongKey) => not(format!(
            "that is not the recovery key of the vault in {}",
            dir.display()
        )),
        Err(e) => Err(e.into()),
    }
}

/// Refuses a key path inside the vault directory, or inside a `<vault>.*`
/// sibling (the rotation copy or a retired vault): the file would be moved or
/// deleted with that directory, and synced to the server with it.
pub fn outside(vault_dir: &Path, out: &Path) -> Result<()> {
    let vdir = fs::canonicalize(vault_dir)?;
    let name = vdir
        .file_name()
        .map(|n| format!("{}.", n.to_string_lossy()));
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let out_parent = fs::canonicalize(parent)?;
    for a in out_parent.ancestors() {
        let sibling = a.parent() == vdir.parent()
            && name.as_deref().is_some_and(|n| {
                a.file_name()
                    .is_some_and(|f| f.to_string_lossy().starts_with(n))
            });
        if a == vdir || sibling {
            return not(format!(
                "refusing to write a key to {}: it is inside the vault directory (or a copy of it), \
which is moved during rotation and synced to the server. Choose a path outside {}.",
                out.display(),
                vault_dir.display()
            ));
        }
    }
    Ok(())
}

/// Whether two folders, both real paths, are on one disk.
#[cfg(unix)]
fn same_disk(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let on = |p: &Path| fs::metadata(p).map(|m| m.dev()).ok();
    on(a) == on(b)
}

/// The same by drive letter or share: `\\?\C:` at the front of a real path.
/// Two letters on one disk (partitions) count as two disks here.
#[cfg(not(unix))]
fn same_disk(a: &Path, b: &Path) -> bool {
    a.components().next() == b.components().next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    struct Desk {
        tmp: tempfile::TempDir,
        own: Own,
    }

    fn desk() -> Desk {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir(tmp.path().join("stick")).unwrap();
        Desk {
            own: Own {
                vault: home.join("vault"),
                key: home.join("vault.key"),
            },
            tmp,
        }
    }

    impl Desk {
        fn stick(&self, name: &str) -> PathBuf {
            self.tmp.path().join("stick").join(name)
        }

        /// With a vault that has something in it.
        fn begun(&self) -> PathBuf {
            let rk = self.stick("recovery.key");
            self.own.setup(Some(&rk), false).unwrap();
            self.put("plan", b"mine");
            rk
        }

        fn put(&self, name: &str, what: &[u8]) {
            self.own.open().unwrap().put(name, what).unwrap();
        }

        fn has(&self, name: &str) -> Option<Vec<u8>> {
            let mut out = Vec::new();
            let v = self.own.open().unwrap();
            v.get(name, &mut out).ok().map(|_| out)
        }

        fn names(&self) -> BTreeSet<String> {
            let all = fs::read_dir(self.own.key.parent().unwrap()).unwrap();
            all.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        }
    }

    #[test]
    fn t453_a_recovery_key_is_shown_to_work_before_it_is_called_one() {
        let d = desk();
        let rk = d.begun();
        assert_eq!(d.own.state().0, State::Ready);
        assert!(!d.own.check_recovery(&rk).unwrap());
        // Another vault's is not this one's, nor is the everyday key.
        let other = desk();
        let wrong = other.begun();
        let said = d.own.check_recovery(&wrong).unwrap_err().to_string();
        assert!(said.contains("not the recovery key"), "{said}");
        assert!(d.own.check_recovery(&d.own.key).is_err());

        // A new one works, and the one before does not.
        let second = d.stick("second.key");
        let did = d.own.new_recovery(&second).unwrap();
        assert!(did.recovery.is_some() && did.kept.len() == 1);
        d.own.check_recovery(&second).unwrap();
        assert!(d.own.check_recovery(&rk).is_err());
        assert_eq!(d.has("plan").unwrap(), b"mine");
        // Never over a file that is there.
        assert!(d.own.new_recovery(&rk).is_err());
        d.own.check_recovery(&second).unwrap();
    }

    #[test]
    fn t453_folders_on_one_disk_are_known_from_those_on_two() {
        let d = tempfile::tempdir().unwrap();
        let real = |p: &Path| fs::canonicalize(p).unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        assert!(same_disk(&real(&a), &real(&b)));
        // Another disk, where there is one to look at.
        #[cfg(target_os = "linux")]
        assert!(!same_disk(&real(&a), Path::new("/proc")));
        #[cfg(windows)]
        for letter in 'C'..='Z' {
            let root = PathBuf::from(format!("{letter}:\\"));
            // The front of a path has its letter behind `\\?\`.
            if let Ok(other) = fs::canonicalize(&root) {
                let own = real(&a).to_string_lossy().contains(&format!("{letter}:"));
                assert_eq!(same_disk(&real(&a), &other), own, "{letter}");
            }
        }
    }

    #[test]
    fn t453_no_backup_goes_beside_what_it_is_for_or_into_a_repository() {
        let d = desk();
        let home = d.own.key.parent().unwrap().to_path_buf();
        fs::create_dir_all(home.join("deep")).unwrap();
        let repo = d.stick("repo");
        fs::create_dir_all(repo.join(".sc")).unwrap();
        fs::write(repo.join(".sc/config.json"), "{}").unwrap();
        let git = d.stick("git");
        fs::create_dir_all(git.join(".git")).unwrap();
        fs::create_dir(git.join("in")).unwrap();
        let bad = [
            home.join("r.key"),
            home.join("deep/r.key"),
            repo.join("r.key"),
            git.join("in/r.key"),
            d.stick("no-such-folder/r.key"),
        ];
        for out in &bad {
            assert!(d.own.setup(Some(out), false).is_err(), "{out:?}");
            assert!(!there(out), "{out:?}");
            assert_eq!(d.own.state().0, State::None, "{out:?}");
            assert!(!d.own.unfinished(), "{out:?}");
        }
        d.begun();
        fs::create_dir_all(&home).unwrap();
        for out in bad.iter().chain([&d.own.vault.join("r.key")]) {
            assert!(d.own.new_recovery(out).is_err(), "{out:?}");
            assert!(d.own.backup(out).is_err(), "{out:?}");
            assert!(!there(out), "{out:?}");
        }
        assert_eq!(d.has("plan").unwrap(), b"mine");
    }

    #[test]
    fn t453_a_copy_and_the_recovery_key_bring_back_what_a_lost_computer_had() {
        let d = desk();
        let rk = d.begun();
        // No piece like another, or it would be stored once.
        let big: Vec<u8> = (0..800_000u32).flat_map(u32::to_le_bytes).collect();
        d.put("big", &big);
        let copy = d.own.backup(&d.stick("")).unwrap();
        assert!(copy.damaged.is_empty() && copy.bytes > 3_000_000);
        d.put("later", b"not in the copy");
        let before = files(&copy.folder);

        let next = desk();
        let did = next.own.recover(&rk, Some(&copy.folder)).unwrap();
        assert!(did.kept.is_empty());
        assert_eq!(next.has("plan").unwrap(), b"mine");
        assert_eq!(next.has("big").unwrap(), big);
        assert_eq!(next.has("later"), None);
        next.put("more", b"works");
        next.own.check_recovery(&rk).unwrap();
        assert_eq!(files(&copy.folder), before, "the copy is only read");

        // One that opens is not replaced by an older one.
        let said = d.own.recover(&rk, Some(&copy.folder)).unwrap_err();
        assert!(said.to_string().contains("opens with its key"), "{said}");
        assert_eq!(d.has("later").unwrap(), b"not in the copy");
    }

    fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            match p.is_dir() {
                true => out.extend(files(&p)),
                false => out.push((p.clone(), fs::read(&p).unwrap())),
            }
        }
        out.sort();
        out
    }

    #[test]
    fn t453_a_copy_without_a_recovery_key_is_refused() {
        let d = desk();
        d.own.setup(None, false).unwrap();
        let said = d.own.backup(&d.stick("")).unwrap_err().to_string();
        assert!(said.contains("no recovery key"), "{said}");
        d.own.new_recovery(&d.stick("r.key")).unwrap();
        d.own.backup(&d.stick("")).unwrap();
    }

    #[test]
    fn t453_a_damaged_vault_says_so_in_its_copy() {
        let d = desk();
        d.begun();
        d.put("other", &[1; 5000]);
        let (hurt, bytes) = files(&d.own.vault.join("objects")).pop().unwrap();
        fs::write(&hurt, &bytes[1..]).unwrap();
        assert!(!d.own.backup(&d.stick("")).unwrap().damaged.is_empty());
    }

    #[test]
    fn t454_a_lost_key_is_replaced_and_nothing_is_deleted() {
        let d = desk();
        let rk = d.begun();
        let lost = d.stick("the-old-key");
        fs::rename(&d.own.key, &lost).unwrap();
        assert_eq!(d.own.state().0, State::KeyGone);
        // Without the right one nothing happens.
        let other = desk().begun();
        assert!(d.own.recover(&other, None).is_err());
        assert!(d.own.setup(None, false).is_err());
        assert_eq!(d.own.state().0, State::KeyGone);

        let did = d.own.recover(&rk, None).unwrap();
        assert_eq!(d.has("plan").unwrap(), b"mine");
        assert_eq!(did.kept.len(), 1);
        // The old key opens the old vault, and no longer the new one.
        let old = config::load_key(&lost).unwrap();
        assert!(Vault::open(&did.kept[0], &old).is_ok());
        assert!(Vault::open(&d.own.vault, &old).is_err());

        // A key that is not the vault's is kept too.
        fs::remove_file(&d.own.key).unwrap();
        config::write_new_key(&d.own.key).unwrap();
        let (state, why) = d.own.state();
        assert!(state == State::Closed && why.is_some());
        let stray = fs::read(&d.own.key).unwrap();
        let did = d.own.recover(&rk, None).unwrap();
        assert!(
            did.kept
                .iter()
                .any(|p| fs::read(p).is_ok_and(|b| b == stray))
        );
        assert_eq!(d.has("plan").unwrap(), b"mine");
    }

    #[test]
    fn t454_beginning_anew_keeps_the_old_vault_and_key() {
        let d = desk();
        d.begun();
        let key = config::load_key(&d.own.key).unwrap();
        assert!(d.own.setup(None, false).is_err());
        let did = d.own.setup(Some(&d.stick("new.key")), true).unwrap();
        assert_eq!(did.kept.len(), 2);
        assert_eq!(d.has("plan"), None);
        let mut out = Vec::new();
        let old = Vault::open(&did.kept[0], &key).unwrap();
        old.get("plan", &mut out).unwrap();
        assert_eq!(out, b"mine");
        assert_eq!(
            config::load_key(&did.kept[1]).unwrap().expose(),
            key.expose()
        );
    }

    /// Lets everybody who uses this computer read `p`.
    fn open_to_all(p: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(windows)]
        {
            let mut c = std::process::Command::new("icacls");
            let o = c.arg(p).args(["/grant", "*S-1-5-32-545:R"]).output();
            assert!(o.unwrap().status.success());
        }
    }

    /// Whoever has such a key from before is not locked out: one step, and
    /// nothing is lost or replaced.
    #[test]
    fn t456_a_key_that_others_can_read_is_closed_to_them_and_works_again() {
        let d = desk();
        let rk = d.begun();
        let copy = d.own.backup(&d.stick("")).unwrap().folder;
        open_to_all(&d.own.key);
        let (state, why) = d.own.state();
        assert_eq!(state, State::KeyOpen);
        let how = why.unwrap();
        let named = if cfg!(windows) { "icacls" } else { "chmod 600" };
        assert!(how.contains(named), "{how}");
        // The vault here has more than an old copy: that does not replace it.
        let before = (d.names(), fs::read(&d.own.key).unwrap());
        assert!(d.own.recover(&rk, Some(&copy)).is_err());
        assert!(d.own.backup(&d.stick("")).is_err());
        d.own.close_key().unwrap();
        assert_eq!(d.own.state(), (State::Ready, None));
        assert_eq!((d.names(), fs::read(&d.own.key).unwrap()), before);
        assert_eq!(d.has("plan").unwrap(), b"mine");
        // Also when there is nothing to do.
        d.own.close_key().unwrap();
        // A recovery key that lies open is closed and read.
        open_to_all(&rk);
        assert!(!d.own.check_recovery(&rk).unwrap());
    }

    /// Cut off after each step of [`Own::install`]: the next command goes on,
    /// what was there is still there, and no key that opens anything is lost.
    #[test]
    fn t454_cut_off_between_any_two_renames_it_goes_on() {
        for first in [true, false] {
            for cut in 0..=4 {
                let d = desk();
                if first {
                    drop(d.own.alone().unwrap());
                } else {
                    d.begun();
                }
                let new = config::write_new_key(&d.own.new_key()).unwrap();
                Vault::init(&d.own.new_vault(), &new)
                    .unwrap()
                    .put("new", &b"new"[..])
                    .unwrap();
                let o = &d.own;
                let steps: [&dyn Fn(); 4] = [
                    &|| drop(o.aside(&o.vault, "before").unwrap()),
                    &|| drop(o.aside(&o.key, "before").unwrap()),
                    &|| fs::rename(o.new_key(), &o.key).unwrap(),
                    &|| fs::rename(o.new_vault(), &o.vault).unwrap(),
                ];
                for s in &steps[..cut] {
                    s();
                }
                assert_eq!(o.unfinished(), cut < 4);
                o.settle().unwrap();
                assert!(!o.unfinished(), "{first} {cut}");
                assert_eq!(o.state().0, State::Ready, "{first} {cut}");
                let is_new = first || cut > 0;
                assert_eq!(d.has("new").is_some(), is_new, "{first} {cut}");
                if !first {
                    let kept = d.names();
                    let old = kept.iter().any(|n| n.starts_with("vault.before-"));
                    assert_eq!(old, is_new, "{kept:?}");
                    assert_eq!(d.has("plan").is_some(), !is_new);
                }
            }
        }
        // And between the two halves of a new key for the vault in place.
        let d = desk();
        let rk = d.begun();
        let v = Vault::open(&d.own.vault, &config::load_recovery_key(&rk).unwrap().0).unwrap();
        let nk = config::write_new_key(&d.own.new_key()).unwrap();
        v.set_key(Slot::Primary, &nk).unwrap();
        assert_eq!(d.own.state().0, State::Closed);
        d.own.settle().unwrap();
        assert_eq!(d.has("plan").unwrap(), b"mine");
    }

    #[cfg(unix)]
    #[test]
    fn a_recovery_key_that_others_can_read_is_made_the_owners_again() {
        use std::os::unix::fs::PermissionsExt;
        let d = desk();
        let rk = d.begun();
        fs::set_permissions(&rk, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!d.own.check_recovery(&rk).unwrap());
        assert_eq!(
            fs::metadata(&rk).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
