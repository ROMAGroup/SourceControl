//! Configuration comes only from environment variables, never from files in
//! the repository. `.env.example` at the repo root lists every variable with
//! fake values.

use crate::crypto::{self, Key};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

/// Directory of the local vault.
pub const VAULT_DIR: &str = "SC_VAULT_DIR";
/// Path to the vault key file.
pub const VAULT_KEY_FILE: &str = "SC_VAULT_KEY_FILE";
/// Key files hold this prefix then 64 hex characters. The prefix lets the
/// secret scanner recognise a key pasted anywhere else.
pub const KEY_PREFIX: &str = "sc-vault-key-v1:";
const MAX_KEY_FILE: u64 = 256;

/// Configuration errors. Messages name the variable, never its secret value.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// A required variable is not set.
    #[error("environment variable {0} is not set (see .env.example)")]
    Missing(&'static str),
    /// Key file problem.
    #[error("key file {path}: {msg}")]
    KeyFile {
        /// Key file path.
        path: PathBuf,
        /// What is wrong.
        msg: String,
    },
    /// Others on this computer can read or change the key file.
    #[error("key file {path}: {how}")]
    KeyOpen {
        /// Key file path.
        path: PathBuf,
        /// That it is so, and what closes it to them.
        how: String,
    },
}

/// Where this client remembers each vault's highest index counter (T5).
pub const VAULT_SEEN: &str = "SC_VAULT_SEEN";

/// The client's file of vault counters: `SC_VAULT_SEEN`, else next to the
/// everyday key file as `<key file>.seen` (the key never goes to the server,
/// so neither does this), else `~/.sc/vault-seen`. `None` when there is no
/// key file and no home directory.
pub fn vault_seen_file() -> Option<PathBuf> {
    if let Ok(p) = path_var(VAULT_SEEN) {
        return Some(p);
    }
    if let Ok(k) = path_var(VAULT_KEY_FILE) {
        let mut name = k.file_name()?.to_os_string();
        name.push(".seen");
        return Some(k.with_file_name(name));
    }
    if let Some((_, k)) = home_vault() {
        return Some(k.with_extension("key.seen"));
    }
    std::env::home_dir().map(|h| h.join(".sc").join("vault-seen"))
}

/// Attaches the client's counter file to `v` (see [`vault_seen_file`]).
/// A relative `SC_VAULT_SEEN` is refused: it would name a different file in
/// each working directory, and each would remember less (RB-23).
pub fn remember(v: crate::vault::Vault) -> Result<crate::vault::Vault, crate::vault::VaultError> {
    if let Ok(p) = path_var(VAULT_SEEN)
        && p.is_relative()
    {
        return Err(crate::vault::VaultError::Setup(format!(
            "{VAULT_SEEN} must be an absolute path, not {}",
            p.display()
        )));
    }
    match vault_seen_file() {
        Some(p) => v.remember_in(&p),
        None => Ok(v),
    }
}

/// Reads a required path from the environment.
pub fn path_var(name: &'static str) -> Result<PathBuf, ConfigError> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or(ConfigError::Missing(name))
}

fn key_err(path: &Path, msg: impl Into<String>) -> ConfigError {
    ConfigError::KeyFile {
        path: path.to_path_buf(),
        msg: msg.into(),
    }
}

/// Which kind of key a key file holds. The prefix tells them apart, so a
/// recovery key is never mistaken for an everyday key, and lets the secret
/// scanner recognise either one pasted anywhere public.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// Everyday vault key (`sc-vault-key-v1:`).
    Vault,
    /// Recovery key (`sc-recovery-key-v1:`), kept apart from the everyday key.
    Recovery,
    /// A person's approval signing key (`sc-approver-key-v1:`): the Ed25519
    /// seed behind `sc approve`. Agents are never given one.
    Approver,
    /// A check runner's signing key (`sc-runner-key-v1:`): signs the
    /// results of `sc verify`. Held by CI or a person, never by an agent.
    Runner,
}

impl KeyKind {
    /// Text prefix of this kind of key.
    pub fn prefix(self) -> &'static str {
        match self {
            KeyKind::Vault => KEY_PREFIX,
            KeyKind::Recovery => RECOVERY_PREFIX,
            KeyKind::Approver => APPROVER_PREFIX,
            KeyKind::Runner => RUNNER_PREFIX,
        }
    }
}

/// Prefix of runner key files.
pub const RUNNER_PREFIX: &str = "sc-runner-key-v1:";
/// Prefix of approver key files.
pub const APPROVER_PREFIX: &str = "sc-approver-key-v1:";
/// Prefix of recovery key files.
pub const RECOVERY_PREFIX: &str = "sc-recovery-key-v1:";
/// The vault key as text (for example from `bw get notes ...`), instead of a
/// file. Never both.
pub const VAULT_KEY: &str = "SC_VAULT_KEY";

/// True when a vault and a key for it are set for this program, so it can
/// read what is private.
pub fn vault_is_set() -> bool {
    let set = |k| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    set(VAULT_DIR) && (set(VAULT_KEY_FILE) || set(VAULT_KEY)) || home_vault().is_some()
}

static FOR_AGENT: AtomicBool = AtomicBool::new(false);

/// Says that this program runs for an agent. It then uses a vault only if one
/// was set for it, never the person's own in their home directory.
pub fn for_agent(yes: bool) {
    FOR_AGENT.store(yes, Relaxed);
}

/// Where `sc private setup` puts a person's own vault and its key.
pub fn home_vault_paths() -> Option<(PathBuf, PathBuf)> {
    let home = crate::access::home().ok()?;
    Some((home.join("vault"), home.join("vault.key")))
}

/// Whether the environment names a vault or a key for one.
pub fn vault_is_named() -> bool {
    let named = [VAULT_DIR, VAULT_KEY_FILE, VAULT_KEY];
    named.iter().any(|k| std::env::var_os(k).is_some())
}

/// That vault and key, if they are there and the environment names no other.
fn home_vault() -> Option<(PathBuf, PathBuf)> {
    if vault_is_named() || FOR_AGENT.load(Relaxed) {
        return None;
    }
    home_vault_paths().filter(|(dir, key)| dir.join("vault.json").is_file() && key.is_file())
}

/// The vault's directory: `SC_VAULT_DIR`, or the person's own.
pub fn vault_dir() -> Result<PathBuf, ConfigError> {
    path_var(VAULT_DIR).or_else(|e| home_vault().map(|v| v.0).ok_or(e))
}

/// Parses key text: prefix, then 64 hex characters.
pub fn parse_key(text: &str, kind: KeyKind) -> Result<Key, String> {
    let hex = text
        .trim()
        .strip_prefix(kind.prefix())
        .ok_or_else(|| format!("does not start with {}", kind.prefix()))?;
    let mut bytes = crypto::unhex(hex).ok_or("not hex")?;
    let key = Key::from_slice(&bytes).map_err(|_| "must be 64 hex characters".to_string());
    zeroize::Zeroize::zeroize(&mut bytes);
    key
}

/// Loads an everyday vault key file. See [`load_key_kind`].
pub fn load_key(path: &Path) -> Result<Key, ConfigError> {
    load_key_kind(path, KeyKind::Vault)
}

/// Loads a key file. Refuses one that others on the computer can read, like
/// ssh.
pub fn load_key_kind(path: &Path, kind: KeyKind) -> Result<Key, ConfigError> {
    let f = fs::File::open(path).map_err(|e| key_err(path, e.to_string()))?;
    match open_to_others(path, &f)? {
        Some(how) => Err(ConfigError::KeyOpen {
            path: path.to_path_buf(),
            how,
        }),
        None => read_key(path, f, kind),
    }
}

/// What to do when others on this computer can read or change the key file
/// `f`; `None` when nobody can. The system and its administrators don't count.
fn open_to_others(path: &Path, f: &fs::File) -> Result<Option<String>, ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = f.metadata().map_err(|e| key_err(path, e.to_string()))?;
        let loose = m.permissions().mode() & 0o077 != 0;
        Ok(loose.then(|| "readable by other users; run `chmod 600` on it".into()))
    }
    #[cfg(windows)]
    {
        let (others, me) = sc_rights::who_else(f).map_err(|e| key_err(path, e.to_string()))?;
        // Without the beginning that lets a path be long: `icacls` takes none.
        let at = path.to_string_lossy();
        let at = Path::new(at.strip_prefix(r"\\?\").unwrap_or(&at));
        Ok((!others.is_empty()).then(|| {
            format!(
                "others who use this computer can read or change it ({}). This lets only you: {}",
                others.join(", "),
                sc_rights::how_to_close(at, &others, &me)
            )
        }))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, f);
        Ok(None)
    }
}

fn read_key(path: &Path, f: fs::File, kind: KeyKind) -> Result<Key, ConfigError> {
    let mut raw = Vec::new();
    {
        use std::io::Read;
        f.take(MAX_KEY_FILE + 1)
            .read_to_end(&mut raw)
            .map_err(|e| key_err(path, e.to_string()))?;
    }
    let result = if raw.len() as u64 > MAX_KEY_FILE {
        Err(key_err(path, "too large to be a key file"))
    } else {
        std::str::from_utf8(&raw)
            .map_err(|_| key_err(path, "not text"))
            .and_then(|t| parse_key(t, kind).map_err(|m| key_err(path, m)))
    };
    zeroize::Zeroize::zeroize(&mut raw);
    result
}

/// Loads a recovery key. Where others can read the file, it is made the
/// owner's first; a disk without permissions (many USB sticks) cannot do that,
/// and there it is read all the same: whoever needs it has nothing else.
/// `true`: others can read it still.
pub fn load_recovery_key(path: &Path) -> Result<(Key, bool), ConfigError> {
    let loose = close_key(path)?;
    let f = fs::File::open(path).map_err(|e| key_err(path, e.to_string()))?;
    Ok((read_key(path, f, KeyKind::Recovery)?, loose))
}

/// Lets only this person open the key file, if others can. `true`: they can
/// still, as on a disk without permissions.
pub fn close_key(path: &Path) -> Result<bool, ConfigError> {
    let loose = || {
        let f = fs::File::open(path).map_err(|e| key_err(path, e.to_string()))?;
        Ok(open_to_others(path, &f)?.is_some())
    };
    if !loose()? {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(windows)]
    let _ = sc_rights::close_to_others(path);
    loose()
}

/// The everyday vault key from `SC_VAULT_KEY` (key text) or
/// `SC_VAULT_KEY_FILE` (path). Setting both is an error, so it is always
/// clear which key is in use.
pub fn vault_key_from_env() -> Result<Key, ConfigError> {
    let text = std::env::var(VAULT_KEY).ok().filter(|v| !v.is_empty());
    let file = std::env::var_os(VAULT_KEY_FILE).filter(|v| !v.is_empty());
    match (text, file) {
        (Some(mut t), Some(_)) => {
            zeroize::Zeroize::zeroize(&mut t);
            Err(ConfigError::KeyFile {
                path: PathBuf::from(VAULT_KEY),
                msg: format!("set {VAULT_KEY} or {VAULT_KEY_FILE}, not both"),
            })
        }
        (Some(mut t), None) => {
            let r = parse_key(&t, KeyKind::Vault).map_err(|m| ConfigError::KeyFile {
                path: PathBuf::from(VAULT_KEY),
                msg: m,
            });
            zeroize::Zeroize::zeroize(&mut t);
            r
        }
        (None, Some(f)) => load_key(Path::new(&f)),
        (None, None) => match home_vault() {
            Some((_, key)) => load_key(&key),
            None => Err(ConfigError::Missing(VAULT_KEY_FILE)),
        },
    }
}

/// Writes a new random everyday key file. See [`write_new_key_kind`].
pub fn write_new_key(path: &Path) -> Result<Key, ConfigError> {
    write_new_key_kind(path, KeyKind::Vault)
}

/// Writes a new random key file readable only by its owner. Refuses to
/// overwrite an existing file.
pub fn write_new_key_kind(path: &Path, kind: KeyKind) -> Result<Key, ConfigError> {
    let key = Key::generate().map_err(|e| key_err(path, e.to_string()))?;
    let made = make_private(path);
    let mut f = made.map_err(|e| key_err(path, e.to_string()))?;
    let mut body = crypto::hex(key.expose());
    let mut hex = format!("{}{}\n", kind.prefix(), body);
    zeroize::Zeroize::zeroize(&mut body);
    let res = f.write_all(hex.as_bytes()).and_then(|_| f.sync_all());
    zeroize::Zeroize::zeroize(&mut hex);
    res.map_err(|e| key_err(path, e.to_string()))?;
    Ok(key)
}

/// A new file that only this person can open, where the disk can say so.
#[cfg(windows)]
fn make_private(path: &Path) -> std::io::Result<fs::File> {
    sc_rights::create_new(path)
}

/// A new file that only this person can open, where the disk can say so.
#[cfg(not(windows))]
fn make_private(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_key_round_trips_and_is_not_overwritten() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        let k = write_new_key(&p).unwrap();
        assert_eq!(load_key(&p).unwrap().expose(), k.expose());
        assert!(write_new_key(&p).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn world_readable_key_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        write_new_key(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_key(&p).unwrap_err().to_string().contains("chmod 600"));
    }

    /// `icacls` on the file `p`, as a person would run it.
    #[cfg(windows)]
    fn icacls(p: &Path, args: &[&str]) {
        let mut c = std::process::Command::new("icacls");
        let o = c.arg(p).args(args).output().unwrap();
        assert!(o.status.success(), "{o:?}");
    }

    /// On Windows a folder hands its access list to what is made in it. A key
    /// does not take it, and one that did is refused with what puts it right.
    #[cfg(windows)]
    #[test]
    fn t446_keys_on_windows_are_for_one_person() {
        let d = tempfile::tempdir().unwrap();
        icacls(d.path(), &["/grant", "*S-1-5-32-545:(OI)(CI)R"]);
        for kind in [KeyKind::Vault, KeyKind::Approver, KeyKind::Runner] {
            let p = d.path().join(kind.prefix().replace(':', ""));
            let k = write_new_key_kind(&p, kind).unwrap();
            assert_eq!(load_key_kind(&p, kind).unwrap().expose(), k.expose());
            // Copied by hand, it is open to all users.
            let copy = d.path().join("copy");
            fs::write(&copy, fs::read(&p).unwrap()).unwrap();
            let said = load_key_kind(&copy, kind).unwrap_err().to_string();
            assert!(
                said.contains("S-1-5-32-545") && said.contains("icacls"),
                "{said}"
            );
            assert!(!said.contains(&crypto::hex(k.expose())));
            fs::remove_file(&copy).unwrap();
        }
        // A recovery key is closed to others, and read.
        let p = d.path().join("r");
        let k = write_new_key_kind(&p, KeyKind::Recovery).unwrap();
        assert!(!load_recovery_key(&p).unwrap().1);
        icacls(&p, &["/grant", "*S-1-1-0:R"]);
        let (read, others) = load_recovery_key(&p).unwrap();
        assert_eq!(read.expose(), k.expose());
        assert!(!others);
        load_key_kind(&p, KeyKind::Recovery).unwrap();
        // Where this person may not say who reads it, it is read, and said.
        icacls(&p, &["/grant", "*S-1-1-0:R", "/deny", "*S-1-1-0:(WDAC)"]);
        let (read, others) = load_recovery_key(&p).unwrap();
        assert_eq!(read.expose(), k.expose());
        assert!(others);
    }

    /// A FAT or exFAT stick keeps no permissions. A recovery key on one is
    /// read, and that others can read it is said. `SC_TEST_FAT` names a folder
    /// on such a disk; CI makes one on Windows (platforms.yml).
    #[test]
    fn t446_a_disk_without_permissions_is_noticed() {
        let Some(disk) = std::env::var_os("SC_TEST_FAT") else {
            eprintln!("not tested: SC_TEST_FAT names no disk");
            return;
        };
        let d = tempfile::tempdir_in(disk).unwrap();
        let p = d.path().join("recovery.key");
        let k = write_new_key_kind(&p, KeyKind::Recovery).unwrap();
        let (read, others) = load_recovery_key(&p).unwrap();
        assert_eq!(read.expose(), k.expose());
        assert!(others, "nobody was told");
        // The everyday key has no business there.
        let p = d.path().join("vault.key");
        write_new_key(&p).unwrap();
        assert!(load_key(&p).is_err());
    }

    #[test]
    fn kinds_are_not_interchangeable() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("r");
        let k = write_new_key_kind(&p, KeyKind::Recovery).unwrap();
        assert!(load_key(&p).is_err());
        assert_eq!(
            load_key_kind(&p, KeyKind::Recovery).unwrap().expose(),
            k.expose()
        );
        let text = format!("{KEY_PREFIX}{}", crypto::hex(k.expose()));
        assert!(parse_key(&text, KeyKind::Vault).is_ok());
        assert!(parse_key(&text, KeyKind::Recovery).is_err());
    }

    #[test]
    fn bad_key_text_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&p).unwrap().write_all(b"abcd").unwrap();
        assert!(load_key(&p).is_err());
    }
}
