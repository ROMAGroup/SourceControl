//! Configuration comes only from environment variables, never from files in
//! the repository. `.env.example` at the repo root lists every variable with
//! fake values.

use crate::crypto::{self, Key};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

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

/// Loads a key file. On Unix, refuses a file other users can read, like ssh.
pub fn load_key(path: &Path) -> Result<Key, ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|e| key_err(path, e.to_string()))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(key_err(
                path,
                "readable by other users; run `chmod 600` on it",
            ));
        }
    }
    let mut raw = Vec::new();
    {
        use std::io::Read;
        fs::File::open(path)
            .and_then(|f| f.take(MAX_KEY_FILE + 1).read_to_end(&mut raw))
            .map_err(|e| key_err(path, e.to_string()))?;
    }
    let result = (|| {
        if raw.len() as u64 > MAX_KEY_FILE {
            return Err(key_err(path, "too large to be a key file"));
        }
        let text = std::str::from_utf8(&raw).map_err(|_| key_err(path, "not text"))?;
        let hex = text
            .trim()
            .strip_prefix(KEY_PREFIX)
            .ok_or_else(|| key_err(path, format!("does not start with {KEY_PREFIX}")))?;
        let mut bytes = crypto::unhex(hex).ok_or_else(|| key_err(path, "not hex"))?;
        let key = Key::from_slice(&bytes).map_err(|_| key_err(path, "must be 64 hex characters"));
        zeroize::Zeroize::zeroize(&mut bytes);
        key
    })();
    zeroize::Zeroize::zeroize(&mut raw);
    result
}

/// Writes a new random key file readable only by its owner. Refuses to
/// overwrite an existing file.
pub fn write_new_key(path: &Path) -> Result<Key, ConfigError> {
    let key = Key::generate().map_err(|e| key_err(path, e.to_string()))?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| key_err(path, e.to_string()))?;
    let mut hex = format!("{KEY_PREFIX}{}\n", crypto::hex(key.expose()));
    let res = f.write_all(hex.as_bytes()).and_then(|_| f.sync_all());
    zeroize::Zeroize::zeroize(&mut hex);
    res.map_err(|e| key_err(path, e.to_string()))?;
    Ok(key)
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
