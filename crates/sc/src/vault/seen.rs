//! The client's memory of each vault's highest index counter (threat T5).
//!
//! The server stores the vault, so it can serve an older copy of it: every
//! object and the index still authenticate, and entries written since are
//! simply gone. The index carries a counter that every write raises. This
//! file is kept by the client, outside the vault, and records the highest
//! counter seen per vault; a lower counter later means the storage went
//! back in time. Design: docs/design.md ("Vault rollback").
//!
//! Format: a header line, then one line per vault, least recently raised
//! first: `<vault id> <counter>`. The vault id is a MAC under the vault's
//! data key, so it says nothing about the vault and the server cannot pick
//! it. Lines that do not parse are dropped (a torn or edited file never
//! stops a vault from opening; it only forgets).

use super::VaultError;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const HEADER: &str = "sc-vault-seen 1";
/// The file is never read past this many bytes.
const MAX_BYTES: u64 = 1 << 20;
/// Vaults remembered; the least recently raised are forgotten first.
pub(super) const MAX_VAULTS: usize = 4096;

/// Where the client remembers counters, and the counters it has read.
pub(super) struct Seen {
    pub(super) path: PathBuf,
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    path.with_file_name(name)
}

/// Reads the file into (order, counters). A missing file is empty.
fn read(path: &Path) -> Result<Vec<(String, u64)>, VaultError> {
    // Checked before opening: opening a FIFO would wait forever.
    match fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(VaultError::Setup(format!(
                "{} is not a plain file; point SC_VAULT_SEEN at a file",
                path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    }
    let f = fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(MAX_BYTES).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Ok(Vec::new());
    }
    let mut out: Vec<(String, u64)> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    for line in lines {
        let Some((id, n)) = line.split_once(' ') else {
            continue;
        };
        let (Ok(n), true) = (n.parse::<u64>(), is_id(id)) else {
            continue;
        };
        // A repeated id keeps its highest counter, at its last place.
        if let Some(i) = at.remove(id) {
            let (_, old) = out.remove(i);
            for v in at.values_mut() {
                if *v > i {
                    *v -= 1;
                }
            }
            at.insert(id.to_owned(), out.len());
            out.push((id.to_owned(), n.max(old)));
        } else {
            at.insert(id.to_owned(), out.len());
            out.push((id.to_owned(), n));
        }
    }
    Ok(out)
}

fn is_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Seen {
    /// The highest counter remembered for `id`, or 0.
    pub(super) fn get(&self, id: &str) -> Result<u64, VaultError> {
        Ok(read(&self.path)?
            .into_iter()
            .find(|(i, _)| i == id)
            .map_or(0, |(_, n)| n))
    }

    /// Remembers `counter` for `id` unless a higher one is already there.
    /// Returns the highest now remembered (another process may have raised
    /// it past `counter`).
    pub(super) fn raise(&self, id: &str, counter: u64) -> Result<u64, VaultError> {
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let lock = lock_path(&self.path);
        let wait = crate::lockfile::wait()?;
        let _held = crate::lockfile::lock(&lock, wait)?.ok_or(VaultError::Locked(lock))?;
        let mut all = read(&self.path)?;
        let old = all.iter().position(|(i, _)| i == id);
        let have = old.map_or(0, |i| all[i].1);
        if have >= counter {
            return Ok(have);
        }
        if let Some(i) = old {
            all.remove(i);
        }
        all.push((id.to_owned(), counter));
        let skip = all.len().saturating_sub(MAX_VAULTS);
        let mut text = String::with_capacity(16 + all.len() * 80);
        text.push_str(HEADER);
        text.push('\n');
        for (i, n) in &all[skip..] {
            text.push_str(&format!("{i} {n}\n"));
        }
        super::write_atomic(&self.path, text.as_bytes())?;
        Ok(counter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> String {
        format!("{:064x}", n)
    }

    #[test]
    fn raise_keeps_the_highest_and_forgets_the_oldest() {
        let d = tempfile::tempdir().unwrap();
        let s = Seen {
            path: d.path().join("a").join("seen"),
        };
        assert_eq!(s.get(&id(1)).unwrap(), 0);
        assert_eq!(s.raise(&id(1), 5).unwrap(), 5);
        assert_eq!(s.raise(&id(1), 3).unwrap(), 5, "never lowered");
        assert_eq!(s.get(&id(1)).unwrap(), 5);
        for n in 2..=(MAX_VAULTS as u32 + 1) {
            let i = format!("{:064x}", n);
            s.raise(&i, 1).unwrap();
        }
        assert_eq!(
            s.get(&id(1)).unwrap(),
            0,
            "least recently raised goes first"
        );
        assert_eq!(s.get(&format!("{:064x}", MAX_VAULTS + 1)).unwrap(), 1);
    }

    #[test]
    fn junk_lines_are_dropped_not_fatal() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("seen");
        let good = id(7);
        fs::write(
            &p,
            format!("{HEADER}\nnot a line\n{good} 9\n{good} 4\nzz 3\n{good} x\n{good}"),
        )
        .unwrap();
        let s = Seen { path: p.clone() };
        assert_eq!(s.get(&good).unwrap(), 9, "a repeat keeps the highest");
        fs::write(&p, "garbage").unwrap();
        assert_eq!(
            s.get(&good).unwrap(),
            0,
            "a bad header forgets, never fails"
        );
    }
}
