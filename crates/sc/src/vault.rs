//! Encrypted, content-addressed store for private files and secrets.
//!
//! Everything under a vault directory is ciphertext (or a keyed hash), so the
//! directory can be copied to a server that never holds the key. Layout:
//!
//! ```text
//! <vault>/vault.json             format version and wrapped key slots, with MACs
//! <vault>/index                  sealed JSON: name -> manifest id, plus a counter
//! <vault>/objects/ab/cdef...     sealed chunks and manifests, named by private id
//! ```
//!
//! Key slots (like LUKS or BitLocker): objects are sealed under subkeys of a
//! random **data key** nobody sees. `vault.json` stores the data key wrapped
//! under each user key: `primary` (everyday, for example kept in Bitwarden)
//! and optionally `recovery` (kept somewhere else). Losing one is
//! recoverable with the other; see `docs/security/research/key-recovery.md`.
//!
//! Each blob is split into chunks of [`CHUNK_SIZE`]. Each chunk and the
//! manifest listing them is sealed separately, with its id in the AAD, so a
//! swapped, truncated or reordered object fails to open.

use crate::crypto::{self, CryptoError, Key, ObjectId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

mod seen;

/// Plaintext bytes per chunk.
pub const CHUNK_SIZE: usize = 1 << 20;
/// On-disk format version written to `vault.json`.
///
/// 3: the index lock is an OS lock on `index.lock`, and the file stays.
/// Format 2 treated that file's existence as the lock, so an older `sc`
/// must refuse a format 3 vault instead of racing with this one. A format 2
/// vault is marked 3 (under the lock) the first time this build opens it.
pub const FORMAT: u32 = 3;
/// The slot header before the lock changed; read, and upgraded on open.
const SLOTS_FORMAT_2: u32 = 2;
/// Longest allowed entry name, in bytes.
pub const MAX_NAME: usize = 256;
/// Largest manifest or index we will decrypt and parse, in bytes.
const MAX_META: u64 = 64 << 20;
/// Largest sealed chunk we will read.
const MAX_SEALED_CHUNK: u64 = (padme(CHUNK_SIZE + 4) + crypto::SEAL_OVERHEAD) as u64;

/// Padmé padding length (Nikitin et al., "Reducing Metadata Leakage from
/// Encrypted Files and Communication with PURBs", PETS 2019): rounds a length
/// up so the stored size leaks only O(log log n) bits, with at most about 12%
/// overhead. Applied to `4-byte length || plaintext`.
pub const fn padme(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    let e = usize::BITS - 1 - len.leading_zeros(); // floor(log2 len)
    let s = u32::BITS - 1 - e.leading_zeros() + 1; // floor(log2 e) + 1
    let last_bits = e - s;
    let mask = (1usize << last_bits) - 1;
    (len + mask) & !mask
}

/// Smallest padded object, so tiny secrets all look the same size.
const MIN_PADDED: usize = 256;

fn pad(plain: &[u8]) -> Vec<u8> {
    let target = padme(plain.len() + 4).max(MIN_PADDED);
    let mut v = Vec::with_capacity(target);
    // Object plaintext is at most MAX_META (64 MiB), so its length fits in u32.
    v.extend_from_slice(&(plain.len() as u32).to_be_bytes());
    v.extend_from_slice(plain);
    v.resize(target, 0);
    v
}

fn unpad(mut padded: Vec<u8>) -> Option<Vec<u8>> {
    let len = u32::from_be_bytes(padded.get(..4)?.try_into().ok()?) as usize;
    if 4 + len > padded.len() {
        return None;
    }
    padded.truncate(4 + len);
    padded.drain(..4);
    Some(padded)
}

/// Errors from vault operations.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    /// File system error.
    #[error("vault I/O error: {0}")]
    Io(#[from] io::Error),
    /// The key does not match this vault.
    #[error("wrong vault key")]
    WrongKey,
    /// Data on disk failed authentication or did not parse.
    #[error("vault data is corrupt or was tampered with: {0}")]
    Corrupt(String),
    /// No entry with that name.
    #[error("no vault entry named {0:?}")]
    NotFound(String),
    /// Name is empty, too long or has control characters.
    #[error("invalid entry name")]
    BadName,
    /// Another writer kept the index lock for the whole wait.
    #[error(
        "another writer is still changing the vault ({0}) after waiting SC_LOCK_WAIT seconds (default 60). It is running: a writer that stops releases the lock by itself. Retry, or set SC_LOCK_WAIT higher"
    )]
    Locked(PathBuf),
    /// A vault already exists or the directory is not a vault.
    #[error("{0}")]
    Setup(String),
    /// Crypto failure other than authentication.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The index counter is lower than one this client saw before: the
    /// storage served an older copy of the vault (T5).
    #[error(
        "vault {dir} went back in time: its index counter is {found}, but this client already saw {seen}. Whoever stores it served an older copy, so entries written since may be missing. Do not write to it until you know why. {fix}"
    )]
    RolledBack {
        /// The vault directory.
        dir: PathBuf,
        /// Highest counter seen before.
        seen: u64,
        /// Counter on disk now.
        found: u64,
        /// What to do if the older copy is wanted.
        fix: String,
    },
}

#[derive(Serialize, Deserialize, Clone)]
struct HeaderV2 {
    format: u32,
    slots: Vec<SlotRecord>,
    /// MAC (under a data-key subkey) over the sorted slot names, so a server
    /// cannot silently drop or add a slot.
    names_mac: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct SlotRecord {
    name: String,
    /// Data key sealed under the slot key, with the slot name in the AAD.
    wrapped: String,
    /// MAC (under a data-key subkey) over name and wrapped, so anyone holding
    /// any slot's key can check every other slot is intact.
    check: String,
}

/// Header written before key slots existed (format 1): the user key was
/// the data key, with a keyed-hash key check.
#[derive(Deserialize)]
struct LegacyHeader {
    key_check: String,
}

/// Which key slot a vault was opened with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    /// The everyday key.
    Primary,
    /// The recovery key.
    Recovery,
}

impl Slot {
    fn name(self) -> &'static str {
        match self {
            Slot::Primary => "primary",
            Slot::Recovery => "recovery",
        }
    }
}

fn slot_aad(name: &str) -> Vec<u8> {
    format!("sc-keyslot-v1:{name}").into_bytes()
}

fn mac(data: &Key, label: &str, parts: &[&[u8]]) -> String {
    let k = data.derive(label);
    let mut h = blake3::Hasher::new_keyed(k.expose());
    for p in parts {
        h.update(&(p.len() as u64).to_be_bytes());
        h.update(p);
    }
    crypto::hex(h.finalize().as_bytes())
}

fn slot_check(data: &Key, name: &str, wrapped: &str) -> String {
    mac(
        data,
        "vault slot check",
        &[name.as_bytes(), wrapped.as_bytes()],
    )
}

fn names_mac(data: &Key, slots: &[SlotRecord]) -> String {
    let mut names: Vec<&[u8]> = slots.iter().map(|s| s.name.as_bytes()).collect();
    names.sort();
    mac(data, "vault slot names", &names)
}

fn wrap(user: &Key, slot: Slot, data_key: &Key) -> Result<SlotRecord, VaultError> {
    let sealed = crypto::seal(
        &user.derive("vault keyslot wrap"),
        &slot_aad(slot.name()),
        data_key.expose(),
    )?;
    let wrapped = crypto::hex(&sealed);
    Ok(SlotRecord {
        name: slot.name().to_string(),
        check: slot_check(data_key, slot.name(), &wrapped),
        wrapped,
    })
}

fn unwrap_slot(user: &Key, rec: &SlotRecord) -> Option<Key> {
    let sealed = crypto::unhex(&rec.wrapped)?;
    let mut raw = crypto::open(
        &user.derive("vault keyslot wrap"),
        &slot_aad(&rec.name),
        &sealed,
    )
    .ok()?;
    let k = Key::from_slice(&raw).ok();
    zeroize::Zeroize::zeroize(&mut raw);
    k
}

fn legacy_key_check(master: &Key) -> String {
    crypto::hex(&crypto::private_id(
        &master.derive("vault key check"),
        b"sc-vault",
    ))
}

#[derive(Serialize, Deserialize, Default)]
struct Index {
    /// Bumped on every write. Lets a client notice a rolled-back index.
    counter: u64,
    entries: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    len: u64,
    chunks: Vec<String>,
}

/// An open vault.
pub struct Vault {
    dir: PathBuf,
    /// The key the vault was opened with. Kept so a key change can re-wrap a
    /// new data key for the slot we hold, and to detect a rotation by
    /// another process.
    user: Key,
    data: Key,
    enc: Key,
    ids: Key,
    opened_with: Slot,
    /// Opened from a format-1 header (no slots yet).
    legacy: bool,
    /// Names this vault (a MAC under the data key) in the seen file.
    id: String,
    /// Highest index counter this handle has read or written (T5).
    high: Mutex<u64>,
    /// The client's file of highest counters, if attached.
    seen: Option<seen::Seen>,
}

/// Contents to store ([`Vault::put_all`]).
pub enum Source<'a> {
    /// In memory.
    Bytes(&'a [u8]),
    /// Read piece by piece when their turn comes. The function opens the
    /// reader; a read error, also one at the end, stops the whole write.
    Open(Box<dyn Fn() -> io::Result<Box<dyn Read + 'a>> + 'a>),
}

/// One entry in [`Vault::list`].
#[derive(Debug, Serialize)]
pub struct Entry {
    /// Entry name.
    pub name: String,
    /// Plaintext length in bytes.
    pub len: u64,
}

/// The vault error inside a read error from [`EntryReader`], or the read
/// error itself.
pub(crate) fn from_read(e: io::Error) -> VaultError {
    e.downcast().unwrap_or_else(VaultError::Io)
}

/// Reads one entry ([`Vault::open_entry`]).
pub struct EntryReader<'a> {
    vault: &'a Vault,
    /// Bytes the manifest says are still to come.
    left: u64,
    chunks: std::vec::IntoIter<String>,
    now: io::Cursor<Vec<u8>>,
}

impl EntryReader<'_> {
    /// Bytes still to come, as the manifest says.
    pub fn left(&self) -> u64 {
        self.left
    }
}

impl Read for EntryReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let damaged = |why: &str| io::Error::other(VaultError::Corrupt(why.into()));
        loop {
            let n = self.now.read(buf)?;
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            let Some(c) = self.chunks.next() else {
                if self.left > 0 {
                    return Err(damaged("entry shorter than its manifest"));
                }
                return Ok(0);
            };
            let data = parse_id(&c)
                .and_then(|id| self.vault.get_object(&id, MAX_SEALED_CHUNK))
                .map_err(io::Error::other)?;
            self.left = self
                .left
                .checked_sub(data.len() as u64)
                .ok_or_else(|| damaged("entry longer than its manifest"))?;
            self.now = io::Cursor::new(data);
        }
    }
}

/// Objects one write has sealed and flushed, still under temporary names.
/// They get their own names only once the whole write is known to be good,
/// so one that fails (a file that changed while it was read, a rotated
/// vault) leaves nothing. Taking objects back after they were placed would
/// not do: another writer may have found one there and relied on it.
#[derive(Default)]
struct Unplaced {
    ids: HashSet<ObjectId>,
    /// Temporary and final path.
    files: Vec<(PathBuf, PathBuf)>,
}

impl Unplaced {
    /// Gives every object its name and flushes the directories, so an index
    /// written after this never names an object a crash can take away.
    fn place(mut self) -> io::Result<()> {
        #[cfg(unix)]
        let dirs: HashSet<PathBuf> = self
            .files
            .iter()
            .filter_map(|(_, path)| path.parent().map(Path::to_path_buf))
            .collect();
        while let Some((tmp, path)) = self.files.last() {
            retry_io(|| fs::rename(tmp, path))?;
            self.files.pop();
        }
        #[cfg(unix)]
        for d in dirs {
            File::open(d)?.sync_all()?;
        }
        Ok(())
    }
}

impl Drop for Unplaced {
    fn drop(&mut self) {
        for (tmp, _) in &self.files {
            let _ = fs::remove_file(tmp);
        }
    }
}

fn check_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || name
            .chars()
            .any(|c| c.is_control() || crate::text::is_format_char(c))
    {
        return Err(VaultError::BadName);
    }
    Ok(())
}

/// Runs a file operation, retrying briefly on Windows when another handle is
/// in the way (for at least 2 s, longer on a busy machine). On Windows,
/// replacing a file that another thread or process has open, renaming a
/// directory with a file open inside it, or opening a file that is being
/// replaced, fails with "access denied" (os error 5) or a sharing violation
/// (32) for a moment; on Unix all of them just work. Without the retry,
/// parallel readers and writers of one vault fail at random on Windows
/// (`rt_parallel_writers_*`).
pub(crate) fn retry_io<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut attempt = 0u64;
    loop {
        match op() {
            Err(e)
                if cfg!(windows)
                    && attempt < 200
                    && matches!(e.raw_os_error(), Some(5 | 32 | 33)) =>
            {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(attempt.min(10)));
            }
            r => return r,
        }
    }
}

/// Writes `data` to `path` so that a crash leaves either the old file or the
/// new one, never a partial file.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    write_atomic_as(path, data, false)
}

/// [`write_atomic`]; with `owner_only`, nobody else on this computer may read
/// the file (on Windows the folder decides).
pub(crate) fn write_atomic_as(path: &Path, data: &[u8], owner_only: bool) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
    let tmp = dir.join(format!(".tmp-{}", crypto::hex(&rnd)));
    let result = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if owner_only {
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        }
        #[cfg(not(unix))]
        let _ = owner_only;
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        retry_io(|| fs::rename(&tmp, path))?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// The counter after `c`. Only a key holder can write the index, so a
/// counter at the top means a damaged or hostile index, not a busy vault.
fn next_counter(c: u64) -> Result<u64, VaultError> {
    c.checked_add(1)
        .ok_or_else(|| VaultError::Corrupt("index counter is at its maximum".into()))
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, VaultError> {
    let f = retry_io(|| File::open(path))?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(VaultError::Corrupt(format!(
            "{} is larger than allowed",
            path.display()
        )));
    }
    Ok(buf)
}

/// The vault's index lock (`index.lock`; see [`crate::lockfile`]).
type IndexLock = crate::lockfile::Held;

/// Where the lock of the vault in `dir` lives: next to the vault, as
/// `<vault>.lock`, not inside it. A rotation renames the vault directory
/// while holding the lock; Windows refuses to rename a directory with a
/// file open inside it (RV-17), and a writer waiting through a rotation
/// must wait on the same lock as writers after it. The real path is used,
/// so a vault reached through a symlink has one lock.
pub fn lock_path(dir: &Path) -> Result<PathBuf, VaultError> {
    let real = fs::canonicalize(dir)?;
    let name = real
        .file_name()
        .ok_or_else(|| VaultError::Setup("vault path has no name".into()))?
        .to_string_lossy()
        .into_owned();
    Ok(real
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!("{name}.lock")))
}

/// Takes the lock of the vault in `dir`, waiting up to `max`.
fn lock_dir_for(dir: &Path, max: std::time::Duration) -> Result<Option<IndexLock>, VaultError> {
    Ok(crate::lockfile::lock(&lock_path(dir)?, max)?)
}

/// Takes the lock of the vault in `dir`, waiting up to `SC_LOCK_WAIT`.
fn lock_dir(dir: &Path) -> Result<IndexLock, VaultError> {
    let wait = crate::lockfile::wait()?;
    lock_dir_for(dir, wait)?.ok_or_else(|| VaultError::Locked(lock_path(dir).unwrap_or_default()))
}

impl Vault {
    /// Creates a new, empty vault in `dir` (which may exist but must be empty).
    pub fn init(dir: &Path, primary: &Key) -> Result<Vault, VaultError> {
        Vault::create(dir, primary, None)
    }

    /// Creates a new vault unlockable by `primary` or by `recovery`.
    pub fn init_with_recovery(
        dir: &Path,
        primary: &Key,
        recovery: &Key,
    ) -> Result<Vault, VaultError> {
        Vault::create(dir, primary, Some(recovery))
    }

    fn create(dir: &Path, primary: &Key, recovery: Option<&Key>) -> Result<Vault, VaultError> {
        if recovery.is_some_and(|r| crypto::ct_eq(r.expose(), primary.expose())) {
            return Err(VaultError::Setup(
                "the recovery key must differ from the primary key".into(),
            ));
        }
        fs::create_dir_all(dir)?;
        if fs::read_dir(dir)?.next().is_some() {
            return Err(VaultError::Setup(format!(
                "{} is not empty; refusing to create a vault there",
                dir.display()
            )));
        }
        fs::create_dir(dir.join("objects"))?;
        let data = Key::generate()?;
        let mut slots = vec![wrap(primary, Slot::Primary, &data)?];
        if let Some(r) = recovery {
            slots.push(wrap(r, Slot::Recovery, &data)?);
        }
        write_header(dir, &data, slots)?;
        let v = Vault::from_parts(dir, primary.clone(), data, Slot::Primary, false);
        v.write_index(&Index::default())?;
        Ok(v)
    }

    /// Opens an existing vault with either its primary or its recovery key.
    /// Fails with [`VaultError::WrongKey`] if the key matches no slot, and
    /// with [`VaultError::Corrupt`] if the key matches but the slot list was
    /// changed by someone without a key (a slot removed, added or renamed).
    pub fn open(dir: &Path, key: &Key) -> Result<Vault, VaultError> {
        let (data, slot, legacy) = unlock(dir, key)?;
        if !legacy {
            upgrade_if_free(dir, &data);
        }
        Ok(Vault::from_parts(dir, key.clone(), data, slot, legacy))
    }

    /// The slot this vault was opened with.
    pub fn opened_with(&self) -> Slot {
        self.opened_with
    }

    /// Whether the vault has a recovery slot that is intact: its record
    /// verifies under the data key. A damaged or replaced slot counts as
    /// missing. (Whether the recovery key itself still exists, only its
    /// holder can say.)
    pub fn has_recovery(&self) -> Result<bool, VaultError> {
        self.ensure_current()?;
        if self.legacy {
            return Ok(false);
        }
        let Header::Slots { slots, .. } = read_header(&self.dir)? else {
            return Ok(false);
        };
        Ok(slots.iter().any(|s| {
            s.name == Slot::Recovery.name()
                && crypto::ct_eq(
                    s.check.as_bytes(),
                    slot_check(&self.data, &s.name, &s.wrapped).as_bytes(),
                )
        }))
    }

    /// Fails if the vault on disk is no longer the one this handle opened,
    /// for example because another process rotated it since. Writing with a
    /// stale data key would leave entries nobody can read.
    fn ensure_current(&self) -> Result<(), VaultError> {
        match unlock(&self.dir, &self.user) {
            Ok((data, _, _)) if crypto::ct_eq(data.expose(), self.data.expose()) => Ok(()),
            Ok(_) | Err(VaultError::WrongKey) => Err(self.changed()),
            Err(e) => Err(e),
        }
    }

    /// The error of a handle whose vault on disk has another data key.
    fn changed(&self) -> VaultError {
        VaultError::Setup(format!(
            "{} changed (rotated or re-keyed) since it was opened; open it again. If nobody changed its keys, treat it as tampered with",
            self.dir.display()
        ))
    }

    /// Whether the vault on disk has another data key than this handle. An
    /// unreadable or damaged `vault.json` is not that: it is `false`.
    fn key_changed(&self) -> bool {
        match unlock(&self.dir, &self.user) {
            Ok((data, _, _)) => !crypto::ct_eq(data.expose(), self.data.expose()),
            Err(e) => matches!(e, VaultError::WrongKey),
        }
    }

    /// Explains why reading the index or an object failed with `e`. Readers
    /// take no lock, so another process may have changed the vault's keys
    /// since this handle opened it: everything there is then sealed under
    /// another key, and is not damaged (issue #93). Always an error, and
    /// never data: whoever stores the vault can swap `vault.json` too, and
    /// so choose this message over the one about tampering (T142).
    fn explain(&self, e: VaultError) -> VaultError {
        let unreadable = match &e {
            VaultError::Corrupt(_) => true,
            VaultError::Io(io) => io.kind() == io::ErrorKind::NotFound,
            _ => false,
        };
        if unreadable && self.key_changed() {
            self.changed()
        } else {
            e
        }
    }

    /// Replaces the key for one slot. Every entry is re-encrypted under a new
    /// data key (see [`Vault::rotate`]), so the old key stops working even
    /// against an older copy of `vault.json` kept by a server or a backup.
    /// The key this vault was opened with keeps its slot: open with the
    /// recovery key to replace the primary key, or with the primary key to
    /// replace the recovery key. To replace both, use [`Vault::rotate`].
    ///
    /// Returns the path of the old vault, kept until a person deletes it.
    /// The old key still opens that copy.
    pub fn set_key(&self, slot: Slot, new_key: &Key) -> Result<PathBuf, VaultError> {
        if slot == self.opened_with {
            return Err(VaultError::Setup(format!(
                "this vault was opened with the {0} key; open it with the other key to replace the {0} key, or use rotate to replace both",
                slot.name()
            )));
        }
        if crypto::ct_eq(new_key.expose(), self.user.expose()) {
            return Err(VaultError::Setup(
                "the primary and recovery keys must differ".into(),
            ));
        }
        let (primary, recovery) = match slot {
            Slot::Primary => (new_key, &self.user),
            Slot::Recovery => (&self.user, new_key),
        };
        let (_, retired) = self.rotate_inner(primary, Some(recovery))?;
        Ok(retired)
    }

    /// For a leaked key: copies every entry into a new vault under a new data
    /// key and new primary and recovery keys, then swaps it into place. The
    /// old vault is kept, renamed, and its path returned: delete it once the
    /// new keys are safely stored. Anything an attacker already copied stays
    /// readable to them; nothing can undo that.
    pub fn rotate(
        self,
        new_primary: &Key,
        new_recovery: Option<&Key>,
    ) -> Result<(Vault, PathBuf), VaultError> {
        self.rotate_inner(new_primary, new_recovery)
    }

    fn rotate_inner(
        &self,
        new_primary: &Key,
        new_recovery: Option<&Key>,
    ) -> Result<(Vault, PathBuf), VaultError> {
        // Work on the real directory, so a symlinked vault path keeps
        // pointing at the rotated vault.
        let dir = fs::canonicalize(&self.dir)?;
        let lock = self.lock()?;
        self.ensure_current()?;
        let name = dir
            .file_name()
            .ok_or_else(|| VaultError::Setup("vault path has no name".into()))?
            .to_string_lossy()
            .into_owned();
        let parent = dir.parent().unwrap_or(Path::new("."));
        let tmp = parent.join(format!("{name}.rotating"));
        // symlink_metadata: a planted symlink counts as existing and is
        // never followed.
        if fs::symlink_metadata(&tmp).is_ok() {
            return Err(VaultError::Setup(format!(
                "{} exists from an unfinished rotation; check it and delete it, then retry",
                tmp.display()
            )));
        }
        let mut rnd = [0u8; 4];
        getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let retired = parent.join(format!("{name}.retired-{}-{stamp}", crypto::hex(&rnd)));
        if fs::symlink_metadata(&retired).is_ok() {
            return Err(VaultError::Setup(format!(
                "{} already exists; retry",
                retired.display()
            )));
        }

        let built = self.copy_into(&tmp, new_primary, new_recovery);
        let mut new = match built {
            Ok(v) => v,
            Err(e) => {
                // Only reached once `tmp` was free, so whatever is there now
                // is our partial copy.
                let _ = fs::remove_dir_all(&tmp);
                return Err(e);
            }
        };
        // Windows will not rename a directory while a file inside it is open,
        // and readers take no lock: wait for them (RV-22, RV-23).
        if let Err(e) = retry_io(|| fs::rename(&dir, &retired)) {
            let _ = fs::remove_dir_all(&tmp);
            return Err(e.into());
        }
        if let Err(e) = retry_io(|| fs::rename(&tmp, &dir)) {
            // Put the old vault back; the copy stays at `tmp` for a person.
            let back = retry_io(|| fs::rename(&retired, &dir));
            return Err(VaultError::Setup(format!(
                "could not move the rotated vault into place ({e}); {}",
                match back {
                    Ok(()) => format!(
                        "the old vault is unchanged and the new copy is at {}",
                        tmp.display()
                    ),
                    Err(b) => format!(
                        "and could not restore the old vault ({b}): it is at {}, the new copy at {}",
                        retired.display(),
                        tmp.display()
                    ),
                }
            )));
        }
        // The lock lives next to the vault, so it covered the swap; release
        // it. A writer that was waiting on it then finds a changed vault
        // (`ensure_current`) and stops before writing.
        drop(lock);
        // The copy was built at `tmp` and locked as `<name>.rotating.lock`;
        // nobody else knew that name, so its lock file can go.
        let _ = fs::remove_file(parent.join(format!("{name}.rotating.lock")));
        new.dir = self.dir.clone();
        // The new vault has a new id; it is remembered from its next read.
        new.seen = self.seen.as_ref().map(|s| seen::Seen {
            path: s.path.clone(),
        });
        Ok((new, retired))
    }

    /// Fills a new vault at `tmp` with every entry of this one, under a new
    /// data key, with a higher counter.
    fn copy_into(
        &self,
        tmp: &Path,
        new_primary: &Key,
        new_recovery: Option<&Key>,
    ) -> Result<Vault, VaultError> {
        let new = Vault::create(tmp, new_primary, new_recovery)?;
        let old_index = self.read_index()?;
        for entry in old_index.entries.keys() {
            let (r, w) = io::pipe()?;
            let copied = std::thread::scope(|s| {
                let reader = s.spawn(|| self.get(entry, w));
                let put = new.put(entry, r);
                let got = reader
                    .join()
                    .map_err(|_| VaultError::Corrupt("copy thread panicked".into()))?;
                got.and(put)
            });
            copied?;
        }
        let mut idx = new.read_index()?;
        idx.counter = next_counter(idx.counter.max(old_index.counter))?;
        new.write_index(&idx)?;
        Ok(new)
    }

    /// Makes a new vault in `dir` with every entry of this one, opened by
    /// `primary` and by the key this one was opened with, its recovery key.
    /// This one is only read: it may be a copy on a disk that lets nobody write.
    pub fn restore_to(&self, dir: &Path, primary: &Key) -> Result<Vault, VaultError> {
        if self.opened_with != Slot::Recovery {
            return Err(VaultError::Setup(
                "open the copy with its recovery key".into(),
            ));
        }
        self.copy_into(dir, primary, Some(&self.user))
    }

    /// Copies what is stored, encrypted as it is, to `dst`, which must not be
    /// there yet. No writer changes the vault meanwhile. `dst` has its name only
    /// once it is whole. Returns the bytes copied.
    pub fn copy_to(&self, dst: &Path) -> Result<u64, VaultError> {
        let mut part = dst.file_name().unwrap_or_default().to_os_string();
        part.push(".part");
        let part = dst.with_file_name(part);
        for p in [dst, part.as_path()] {
            if fs::symlink_metadata(p).is_ok() {
                return Err(VaultError::Setup(format!(
                    "{} is there already",
                    p.display()
                )));
            }
        }
        let _lock = self.lock()?;
        self.ensure_current()?;
        let done = self.copy_files(&part).and_then(|n| {
            retry_io(|| fs::rename(&part, dst))?;
            Ok(n)
        });
        if done.is_err() {
            let _ = fs::remove_dir_all(&part);
        }
        done
    }

    fn copy_files(&self, to: &Path) -> Result<u64, VaultError> {
        fs::create_dir(to)?;
        let copy = |from: &Path, to: &Path| -> Result<u64, VaultError> {
            // Only what `sc` puts there: a link could lead anywhere.
            if !fs::symlink_metadata(from)?.file_type().is_file() {
                return Err(VaultError::Corrupt(format!(
                    "{} is no plain file",
                    from.display()
                )));
            }
            let mut out = OpenOptions::new().write(true).create_new(true).open(to)?;
            let n = io::copy(&mut File::open(from)?, &mut out)?;
            out.sync_all()?;
            Ok(n)
        };
        let mut bytes = copy(&self.dir.join("vault.json"), &to.join("vault.json"))?;
        bytes += copy(&self.dir.join("index"), &to.join("index"))?;
        fs::create_dir(to.join("objects"))?;
        for shard in fs::read_dir(self.dir.join("objects"))? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            let into = to.join("objects").join(shard.file_name());
            fs::create_dir(&into)?;
            for o in fs::read_dir(shard.path())? {
                let o = o?;
                // Not yet, or never, an object.
                if !o.file_name().to_string_lossy().starts_with(".tmp-") {
                    bytes += copy(&o.path(), &into.join(o.file_name()))?;
                }
            }
        }
        Ok(bytes)
    }

    fn from_parts(dir: &Path, user: Key, data: Key, opened_with: Slot, legacy: bool) -> Vault {
        Vault {
            dir: dir.to_path_buf(),
            user,
            enc: data.derive("vault object encryption"),
            ids: data.derive("vault object id"),
            id: mac(&data, "vault id", &[]),
            data,
            opened_with,
            legacy,
            high: Mutex::new(0),
            seen: None,
        }
    }

    /// Remembers this vault's highest index counter in `path`, a file the
    /// client keeps outside every vault, and checks the vault against it now
    /// and on every later read (threat T5). Without it, a handle still
    /// catches a rollback between its own reads, but not between runs.
    ///
    /// The file must be outside the vault and its `<vault>.*` siblings,
    /// which the storage controls (RB-9). Writes refuse to start unless the
    /// file can be updated; reads still check when it cannot (RB-3, RB-4).
    pub fn remember_in(mut self, path: &Path) -> Result<Vault, VaultError> {
        let path = std::path::absolute(path)?;
        seen::refuse_inside(&self.dir, &path)?;
        self.seen = Some(seen::Seen { path });
        self.read_index()?;
        Ok(self)
    }

    /// Checks `counter` against the highest seen (or against `floor`, a
    /// highest seen earlier; see [`Vault::read_index`]) and raises the
    /// highest seen. Called with every counter read from or written to disk.
    fn note_counter(&self, counter: u64, floor: Option<u64>) -> Result<(), VaultError> {
        let mut high = self.high.lock().unwrap_or_else(|p| p.into_inner());
        let remembered = match &self.seen {
            Some(s) => s.get(&self.id)?,
            None => 0,
        };
        let seen = floor.unwrap_or((*high).max(remembered));
        if counter < seen {
            return Err(VaultError::RolledBack {
                dir: self.dir.clone(),
                seen,
                found: counter,
                fix: match &self.seen {
                    Some(s) => format!(
                        "If you restored it from a backup on purpose, delete the line starting with {} from {}.",
                        self.id,
                        s.path.display()
                    ),
                    None => "If you restored it on purpose, open it again.".into(),
                },
            });
        }
        *high = (*high).max(counter);
        // Best effort: the check above already ran. Writes made sure the
        // file can be updated before they changed anything (RB-3); a read
        // that cannot update it still checked against it (RB-4). A failed
        // update is tried again on the next read or write.
        if let Some(s) = &self.seen
            && counter > remembered
        {
            let _ = s.raise(&self.id, counter);
        }
        Ok(())
    }
}

/// `vault.json` as read from disk.
enum Header {
    /// Format 1, before key slots: the user key is the data key.
    Legacy(LegacyHeader),
    /// Current format.
    Slots {
        slots: Vec<SlotRecord>,
        names_mac: String,
    },
}

#[derive(Deserialize)]
struct FormatOnly {
    format: u32,
}

/// The format-1 version number, still read so older vaults open.
const LEGACY_FORMAT: u32 = 1;

fn write_header(dir: &Path, data: &Key, slots: Vec<SlotRecord>) -> Result<(), VaultError> {
    let h = HeaderV2 {
        format: FORMAT,
        names_mac: names_mac(data, &slots),
        slots,
    };
    let json = serde_json::to_vec_pretty(&h).map_err(|e| VaultError::Setup(e.to_string()))?;
    write_atomic(&dir.join("vault.json"), &json)?;
    Ok(())
}

fn read_header(dir: &Path) -> Result<Header, VaultError> {
    let raw = read_capped(&dir.join("vault.json"), 4096).map_err(|e| match e {
        VaultError::Io(io) if io.kind() == io::ErrorKind::NotFound => {
            VaultError::Setup(format!("{} is not a vault (no vault.json)", dir.display()))
        }
        other => other,
    })?;
    let corrupt = |e: serde_json::Error| VaultError::Corrupt(format!("vault.json: {e}"));
    let format = serde_json::from_slice::<FormatOnly>(&raw)
        .map_err(corrupt)?
        .format;
    match format {
        FORMAT | SLOTS_FORMAT_2 => {
            let h: HeaderV2 = serde_json::from_slice(&raw).map_err(corrupt)?;
            Ok(Header::Slots {
                slots: h.slots,
                names_mac: h.names_mac,
            })
        }
        LEGACY_FORMAT => Ok(Header::Legacy(
            serde_json::from_slice(&raw).map_err(corrupt)?,
        )),
        other => Err(VaultError::Setup(format!(
            "vault format {other} is not supported by this build (expects {FORMAT})"
        ))),
    }
}

/// Finds the data key `key` unlocks in the vault at `dir`, checking that the
/// slot list is the one the data key's holder wrote.
fn format_of(dir: &Path) -> Result<u32, VaultError> {
    let raw = read_capped(&dir.join("vault.json"), 4096)?;
    Ok(serde_json::from_slice::<FormatOnly>(&raw)
        .map_err(|e| VaultError::Corrupt(format!("vault.json: {e}")))?
        .format)
}

/// Marks a format 2 vault as format 3, so an older `sc` (which used the
/// lock file's existence as the lock) refuses it instead of racing. The
/// caller holds the lock. Only if the header still holds the data key this
/// caller unlocked: a rotation may have replaced the vault meanwhile, and
/// its header must never be overwritten with the old one.
fn upgrade_locked(dir: &Path, data: &Key) -> Result<(), VaultError> {
    if format_of(dir)? != SLOTS_FORMAT_2 {
        return Ok(());
    }
    let Header::Slots {
        slots,
        names_mac: mac,
    } = read_header(dir)?
    else {
        return Ok(());
    };
    // Same slots, same MAC: only the version number changes. The MAC
    // covers the slots, so it must still verify under this data key.
    if !crypto::ct_eq(mac.as_bytes(), names_mac(data, &slots).as_bytes()) {
        return Ok(()); // not the vault this caller opened; leave it alone
    }
    write_header(dir, data, slots)
}

/// On open: the same upgrade, but only if it costs nothing. Opening to read
/// must not wait for a writer or fail on a read-only copy (RV-5); every
/// write does the upgrade under its own lock before writing.
fn upgrade_if_free(dir: &Path, data: &Key) {
    if !matches!(format_of(dir), Ok(SLOTS_FORMAT_2)) {
        return;
    }
    if let Ok(Some(_lock)) = lock_dir_for(dir, std::time::Duration::ZERO) {
        let _ = upgrade_locked(dir, data);
    }
}

fn unlock(dir: &Path, key: &Key) -> Result<(Key, Slot, bool), VaultError> {
    match read_header(dir)? {
        Header::Legacy(h) => {
            if crypto::ct_eq(h.key_check.as_bytes(), legacy_key_check(key).as_bytes()) {
                Ok((key.clone(), Slot::Primary, true))
            } else {
                Err(VaultError::WrongKey)
            }
        }
        Header::Slots {
            slots,
            names_mac: mac_on_disk,
        } => {
            for rec in &slots {
                let slot = match rec.name.as_str() {
                    "primary" => Slot::Primary,
                    "recovery" => Slot::Recovery,
                    _ => continue,
                };
                let Some(data) = unwrap_slot(key, rec) else {
                    continue;
                };
                let own_ok = crypto::ct_eq(
                    rec.check.as_bytes(),
                    slot_check(&data, &rec.name, &rec.wrapped).as_bytes(),
                );
                let names_ok =
                    crypto::ct_eq(mac_on_disk.as_bytes(), names_mac(&data, &slots).as_bytes());
                if !(own_ok && names_ok) {
                    return Err(VaultError::Corrupt(
                        "key slots in vault.json were removed, added or renamed without a key"
                            .into(),
                    ));
                }
                return Ok((data, slot, false));
            }
            Err(VaultError::WrongKey)
        }
    }
}

impl Vault {
    fn object_path(&self, id: &ObjectId) -> PathBuf {
        let h = crypto::hex(id);
        self.dir.join("objects").join(&h[..2]).join(&h[2..])
    }

    fn aad(id: &ObjectId) -> Vec<u8> {
        let mut a = b"sc-obj-v1:".to_vec();
        a.extend_from_slice(id);
        a
    }

    /// Stores one object and returns its id. Identical plaintext is stored
    /// once, but an existing copy is only trusted after it opens and matches;
    /// a damaged copy is replaced.
    /// Seals one object into `made`, unless the vault or `made` has it.
    fn put_object(&self, plain: &[u8], made: &mut Unplaced) -> Result<ObjectId, VaultError> {
        let id = crypto::private_id(&self.ids, plain);
        let path = self.object_path(&id);
        if made.ids.contains(&id) || (path.exists() && self.get_object(&id, MAX_META).is_ok()) {
            return Ok(id);
        }
        let sealed = crypto::seal(&self.enc, &Self::aad(&id), &pad(plain))?;
        let dir = path.parent().expect("an object is in a shard");
        fs::create_dir_all(dir)?;
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
        let tmp = dir.join(format!(".tmp-{}", crypto::hex(&rnd)));
        made.files.push((tmp.clone(), path));
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(&sealed)?;
        f.sync_all()?;
        made.ids.insert(id);
        Ok(id)
    }

    fn get_object(&self, id: &ObjectId, cap: u64) -> Result<Vec<u8>, VaultError> {
        self.open_object(id, cap).map_err(|e| self.explain(e))
    }

    fn open_object(&self, id: &ObjectId, cap: u64) -> Result<Vec<u8>, VaultError> {
        let path = self.object_path(id);
        // Objects and shard directories are always plain files and directories
        // we created. A symlink means someone rearranged the store.
        for p in [path.parent().unwrap_or(&path), path.as_path()] {
            if fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(VaultError::Corrupt(format!("{} is a symlink", p.display())));
            }
        }
        let sealed = read_capped(&path, cap)?;
        let corrupt = || VaultError::Corrupt(format!("object {}", crypto::hex(id)));
        let padded = crypto::open(&self.enc, &Self::aad(id), &sealed).map_err(|_| corrupt())?;
        let plain = unpad(padded).ok_or_else(corrupt)?;
        if !crypto::ct_eq(&crypto::private_id(&self.ids, &plain), id) {
            return Err(VaultError::Corrupt(format!(
                "object {} id mismatch",
                crypto::hex(id)
            )));
        }
        Ok(plain)
    }

    /// Reads the index and checks its counter against the highest seen. A
    /// reader can lose a race: it reads counter n, another process writes
    /// n + 1 and remembers it, then this check sees n < n + 1. So a low
    /// counter is read once more, and that read is held only to the highest
    /// seen before it began: that much was on disk by then, and a counter
    /// on disk only goes up unless the storage goes back in time. (Held to
    /// a fresh highest instead, a busy vault fails it again.)
    fn read_index(&self) -> Result<Index, VaultError> {
        let index = self.load_index()?;
        match self.note_counter(index.counter, None) {
            Ok(()) => Ok(index),
            Err(VaultError::RolledBack { seen, .. }) => {
                let again = self.load_index()?;
                self.note_counter(again.counter, Some(seen))?;
                Ok(again)
            }
            Err(e) => Err(e),
        }
    }

    fn load_index(&self) -> Result<Index, VaultError> {
        self.open_index().map_err(|e| self.explain(e))
    }

    fn open_index(&self) -> Result<Index, VaultError> {
        let sealed = read_capped(&self.dir.join("index"), MAX_META)?;
        let plain = crypto::open(&self.enc, b"sc-index-v1", &sealed)
            .map_err(|_| VaultError::Corrupt("index".into()))?;
        serde_json::from_slice(&plain).map_err(|e| VaultError::Corrupt(format!("index: {e}")))
    }

    fn write_index(&self, index: &Index) -> Result<(), VaultError> {
        // A write must be remembered, or the index from before it passes:
        // refuse before changing anything if the counter file cannot be
        // updated (RB-3).
        if let Some(s) = &self.seen {
            s.writable()?;
        }
        let json = serde_json::to_vec(index).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        // `load_index` reads at most MAX_META: an index past that could
        // never be opened again, rotation included.
        let size = (json.len() + crypto::SEAL_OVERHEAD) as u64;
        if size > MAX_META {
            return Err(VaultError::Setup(format!(
                "the vault is full: its index would be {size} bytes, over the {MAX_META} this build can read back. Nothing was written"
            )));
        }
        let sealed = crypto::seal(&self.enc, b"sc-index-v1", &json)?;
        write_atomic(&self.dir.join("index"), &sealed)?;
        // Remember the counter just written: a server that serves the index
        // from before this write must not pass for current.
        self.note_counter(index.counter, None)
    }

    fn lock(&self) -> Result<IndexLock, VaultError> {
        lock_dir(&self.dir)
    }

    /// Takes the lock for a write, then checks the vault on disk is still
    /// the one this handle opened and is in this build's format. A format 1
    /// vault is not written: an older build reads it and locks it the old
    /// way, so the two could both write (RV-2).
    fn lock_for_write(&self) -> Result<IndexLock, VaultError> {
        if self.legacy {
            return Err(VaultError::Setup(format!(
                "{} uses vault format 1, which older sc builds lock differently. Move it to format 3 first: `sc vault rotate` (keeps a copy of the old vault)",
                self.dir.display()
            )));
        }
        let lock = self.lock()?;
        self.ensure_current()?;
        upgrade_locked(&self.dir, &self.data)?;
        Ok(lock)
    }

    /// Writes an entry's chunks and manifest into `made`; returns the
    /// manifest id. The entry is not visible until the index names it.
    fn store(&self, mut reader: impl Read, made: &mut Unplaced) -> Result<ObjectId, VaultError> {
        let mut chunks = Vec::new();
        let mut len = 0u64;
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let mut filled = 0;
            while filled < CHUNK_SIZE {
                let n = reader.read(&mut buf[filled..])?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            // Short of a chunk only after a read gave nothing: the reader
            // always sees its end, where it may still report an error.
            if filled == 0 {
                break;
            }
            len += filled as u64;
            chunks.push(crypto::hex(&self.put_object(&buf[..filled], made)?));
            if filled < CHUNK_SIZE {
                break;
            }
        }
        let manifest = serde_json::to_vec(&Manifest { len, chunks })
            .map_err(|e| VaultError::Corrupt(e.to_string()))?;
        self.put_object(&manifest, made)
    }

    /// Stores everything `reader` yields under `name`, replacing any old entry.
    /// Returns the index counter after the write.
    pub fn put(&self, name: &str, reader: impl Read) -> Result<u64, VaultError> {
        check_name(name)?;
        // Checked again under the lock; this one avoids writing objects
        // under a stale key.
        self.ensure_current()?;
        let mut made = Unplaced::default();
        let mid = self.store(reader, &mut made)?;
        // If the vault was rotated meanwhile this fails, and what was just
        // sealed under the retired key goes with `made` (RV-1).
        let _lock = self.lock_for_write()?;
        let mut index = self.read_index()?;
        index.counter = next_counter(index.counter)?;
        made.place()?;
        index.entries.insert(name.to_string(), crypto::hex(&mid));
        self.write_index(&index)?;
        Ok(index.counter)
    }

    /// Stores many entries with one index write: all of them appear
    /// together, or (on any error) none do. Returns the index counter.
    pub fn put_many(&self, items: &[(String, &[u8])]) -> Result<u64, VaultError> {
        let items: Vec<(String, Source)> = items
            .iter()
            .map(|(name, data)| (name.clone(), Source::Bytes(data)))
            .collect();
        self.put_all(&items)
    }

    /// [`Vault::put_many`] for contents of any size: each is read and sealed
    /// chunk by chunk, so memory stays flat and no plaintext is written.
    pub fn put_all(&self, items: &[(String, Source)]) -> Result<u64, VaultError> {
        for (name, _) in items {
            check_name(name)?;
        }
        self.ensure_current()?;
        let mut ids = Vec::with_capacity(items.len());
        let mut made = Unplaced::default();
        for (name, source) in items {
            let mid = match source {
                Source::Bytes(data) => self.store(*data, &mut made)?,
                Source::Open(open) => open()
                    .map_err(VaultError::Io)
                    .and_then(|r| self.store(r, &mut made))
                    .map_err(|e| match e {
                        VaultError::Io(io) => from_read(io),
                        e => e,
                    })?,
            };
            ids.push((name.clone(), mid));
        }
        let _lock = self.lock_for_write()?;
        let mut index = self.read_index()?;
        index.counter = next_counter(index.counter)?;
        made.place()?;
        for (name, mid) in ids {
            index.entries.insert(name, crypto::hex(&mid));
        }
        self.write_index(&index)?;
        Ok(index.counter)
    }

    /// Stores `data` under `name` unless there is an entry of that name
    /// already, which then stays as it is.
    pub fn put_new(&self, name: &str, data: &[u8]) -> Result<bool, VaultError> {
        check_name(name)?;
        self.ensure_current()?;
        let mut made = Unplaced::default();
        let mid = self.store(data, &mut made)?;
        let _lock = self.lock_for_write()?;
        let mut index = self.read_index()?;
        if index.entries.contains_key(name) {
            return Ok(false);
        }
        index.counter = next_counter(index.counter)?;
        made.place()?;
        index.entries.insert(name.to_string(), crypto::hex(&mid));
        self.write_index(&index)?;
        Ok(true)
    }

    /// Those of `names` that are no entry here, with one look at the index.
    pub fn missing(&self, mut names: Vec<String>) -> Result<Vec<String>, VaultError> {
        let index = self.read_index()?;
        names.retain(|n| !index.entries.contains_key(n));
        Ok(names)
    }

    /// Whether an entry with this name exists.
    pub fn contains(&self, name: &str) -> Result<bool, VaultError> {
        Ok(self.read_index()?.entries.contains_key(name))
    }

    fn manifest(&self, name: &str) -> Result<Manifest, VaultError> {
        let index = self.read_index()?;
        let hex = index
            .entries
            .get(name)
            .ok_or_else(|| VaultError::NotFound(name.to_string()))?;
        let id = parse_id(hex)?;
        let raw = self.get_object(&id, MAX_META)?;
        serde_json::from_slice(&raw).map_err(|e| VaultError::Corrupt(format!("manifest: {e}")))
    }

    /// Writes the entry's plaintext to `out`, checking every chunk first.
    /// On error, `out` may hold a prefix; callers writing files should write
    /// to a temporary file and rename on success.
    pub fn get(&self, name: &str, mut out: impl Write) -> Result<u64, VaultError> {
        let m = self.manifest(name)?;
        let mut written = 0u64;
        for c in &m.chunks {
            let data = self.get_object(&parse_id(c)?, MAX_SEALED_CHUNK)?;
            written += data.len() as u64;
            if written > m.len {
                return Err(VaultError::Corrupt("entry longer than its manifest".into()));
            }
            out.write_all(&data)?;
        }
        if written != m.len {
            return Err(VaultError::Corrupt(
                "entry shorter than its manifest".into(),
            ));
        }
        Ok(written)
    }

    /// Plaintext length of an entry.
    pub fn len_of(&self, name: &str) -> Result<u64, VaultError> {
        Ok(self.manifest(name)?.len)
    }

    /// The entry's plaintext as a reader, one checked chunk in memory at a
    /// time. An entry longer or shorter than its manifest says is an error
    /// from the read that notices.
    pub fn open_entry(&self, name: &str) -> Result<EntryReader<'_>, VaultError> {
        let m = self.manifest(name)?;
        Ok(EntryReader {
            vault: self,
            left: m.len,
            chunks: m.chunks.into_iter(),
            now: io::Cursor::new(Vec::new()),
        })
    }

    /// Removes an entry from the index. Its objects stay until a future
    /// garbage collection, so an entry removed by mistake can be recovered.
    pub fn remove(&self, name: &str) -> Result<u64, VaultError> {
        let _lock = self.lock_for_write()?;
        let mut index = self.read_index()?;
        if index.entries.remove(name).is_none() {
            return Err(VaultError::NotFound(name.to_string()));
        }
        index.counter = next_counter(index.counter)?;
        self.write_index(&index)?;
        Ok(index.counter)
    }

    /// Lists entries in name order.
    pub fn list(&self) -> Result<Vec<Entry>, VaultError> {
        let index = self.read_index()?;
        index
            .entries
            .keys()
            .map(|name| {
                Ok(Entry {
                    name: name.clone(),
                    len: self.manifest(name)?.len,
                })
            })
            .collect()
    }

    /// The index write counter. A client that remembers the highest counter it
    /// has seen can detect a server serving an older index.
    pub fn counter(&self) -> Result<u64, VaultError> {
        Ok(self.read_index()?.counter)
    }

    /// Checks the whole vault: every entry in the index can be read back in
    /// full (catches deleted objects), and every stored object opens (catches
    /// damage to objects no entry uses yet). Returns a description of each
    /// problem; empty means healthy.
    pub fn verify(&self) -> Result<Vec<String>, VaultError> {
        let mut bad = Vec::new();
        let index = self.read_index()?;
        for name in index.entries.keys() {
            if let Err(e) = self.get(name, io::sink()) {
                bad.push(format!("entry {name:?}: {e}"));
            }
        }
        for shard in fs::read_dir(self.dir.join("objects"))? {
            let shard = shard?;
            let ft = shard.file_type()?;
            if !ft.is_dir() {
                bad.push(format!(
                    "objects/{}: not a plain directory",
                    shard.file_name().to_string_lossy()
                ));
                continue;
            }
            for obj in fs::read_dir(shard.path())? {
                let obj = obj?;
                if !obj.file_type()?.is_file() {
                    bad.push(format!(
                        "objects/{}/{}: not a plain file",
                        shard.file_name().to_string_lossy(),
                        obj.file_name().to_string_lossy()
                    ));
                    continue;
                }
                let name = format!(
                    "{}{}",
                    shard.file_name().to_string_lossy(),
                    obj.file_name().to_string_lossy()
                );
                if name.contains(".tmp-") {
                    continue;
                }
                let ok = parse_id(&name)
                    .and_then(|id| self.get_object(&id, MAX_META))
                    .is_ok();
                if !ok {
                    bad.push(name);
                }
            }
        }
        // Keys changed while this ran: what did not open is not damaged. The
        // check writers use, not `key_changed`: between a rotation's two
        // renames `vault.json` is missing, and that is no damage list either.
        if !bad.is_empty() {
            self.ensure_current()?;
        }
        Ok(bad)
    }
}

fn parse_id(hex: &str) -> Result<ObjectId, VaultError> {
    crypto::unhex(hex)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| VaultError::Corrupt(format!("bad object id {hex:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Objects have only temporary names until a write is known to be good,
    /// one for the same contents however often they come, and none at all
    /// when it is not.
    #[test]
    fn a_write_places_nothing_before_it_is_good() {
        let (d, _, v) = setup();
        let files = || {
            let mut out = Vec::new();
            for shard in fs::read_dir(d.path().join("v/objects")).unwrap() {
                for o in fs::read_dir(shard.unwrap().path()).unwrap() {
                    out.push(o.unwrap().file_name().to_string_lossy().into_owned());
                }
            }
            out
        };
        let was = files();
        let zeros = vec![0u8; 3 * CHUNK_SIZE];
        let store = || {
            let mut made = Unplaced::default();
            v.store(&zeros[..], &mut made).unwrap();
            made
        };
        let made = store();
        let now = files();
        assert_eq!(now.len(), was.len() + 2, "a chunk and a manifest");
        assert_eq!(now.iter().filter(|f| f.starts_with(".tmp-")).count(), 2);
        drop(made);
        assert_eq!(files().len(), was.len());
        store().place().unwrap();
        let now = files();
        assert_eq!(now.len(), was.len() + 2);
        assert!(!now.iter().any(|f| f.starts_with(".tmp-")));
    }

    /// T103 for the write a commit and a push make: when the keys change
    /// while it seals its files, it is refused, and the vault holds nothing
    /// sealed under the old key.
    #[test]
    fn a_commits_write_leaves_nothing_in_a_vault_rotated_meanwhile() {
        let (d, k, v) = setup();
        v.put("kept", &b"kept"[..]).unwrap();
        let dir = d.path().join("v");
        let new = Key::generate().unwrap();
        let rotate_then_read = || -> io::Result<Box<dyn Read>> {
            let other = Vault::open(&dir, &k).unwrap();
            other.rotate(&new, None).unwrap();
            Ok(Box::new(&b"sealed under the old key"[..]))
        };
        let items = [
            ("one".to_string(), Source::Bytes(b"sealed before")),
            ("two".to_string(), Source::Open(Box::new(rotate_then_read))),
        ];
        let r = v.put_all(&items);
        assert!(matches!(r, Err(VaultError::Setup(_))), "{r:?}");
        let v = Vault::open(&dir, &new).unwrap();
        assert_eq!(v.verify().unwrap(), Vec::<String>::new());
        let names: Vec<_> = v.list().unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["kept"]);
    }

    /// An entry whose chunks hold more or less than its manifest says is
    /// damaged, however it is read.
    #[test]
    fn an_entry_of_another_length_than_its_manifest_is_refused() {
        let (_d, _, v) = setup();
        v.put("a", &[7u8; 1000][..]).unwrap();
        let chunks = v.manifest("a").unwrap().chunks;
        for (len, fine) in [(999, false), (1000, true), (1001, false)] {
            let chunks = chunks.clone();
            let raw = serde_json::to_vec(&Manifest { len, chunks }).unwrap();
            let mut made = Unplaced::default();
            let id = v.put_object(&raw, &mut made).unwrap();
            made.place().unwrap();
            let mut index = v.read_index().unwrap();
            index.entries.insert("b".into(), crypto::hex(&id));
            index.counter = next_counter(index.counter).unwrap();
            v.write_index(&index).unwrap();
            let mut out = Vec::new();
            let read = v.open_entry("b").unwrap().read_to_end(&mut out);
            assert_eq!(read.is_ok(), fine, "{len}");
            if let Err(e) = read {
                assert!(matches!(from_read(e), VaultError::Corrupt(_)));
            }
            assert_eq!(v.get("b", io::sink()).is_ok(), fine, "{len}");
        }
    }

    fn setup() -> (tempfile::TempDir, Key, Vault) {
        let d = tempfile::tempdir().unwrap();
        let k = Key::generate().unwrap();
        let v = Vault::init(&d.path().join("v"), &k).unwrap();
        (d, k, v)
    }

    /// RB-21 on rotation (#37 review): a counter at its maximum is a
    /// corrupt index there too, not a wrap to 0 or a panic.
    #[test]
    fn rotation_refuses_a_counter_at_its_maximum() {
        let (_d, _k, v) = setup();
        v.put("a", &b"1"[..]).unwrap();
        let mut idx = v.read_index().unwrap();
        idx.counter = u64::MAX;
        v.write_index(&idx).unwrap();
        let r = v.rotate(&Key::generate().unwrap(), None);
        assert!(
            matches!(r, Err(VaultError::Corrupt(ref m)) if m.contains("maximum")),
            "{:?}",
            r.err()
        );
    }

    /// Audit 2026-12-17 (B1): the index was written at any size but read
    /// back only up to 64 MiB, so a large enough write made the vault
    /// unreadable for good, rotation included. Such a write is refused and
    /// the vault stays as it was.
    #[test]
    fn an_index_too_large_to_read_back_is_not_written() {
        let (d, k, v) = setup();
        v.put("a", &b"kept"[..]).unwrap();
        let before = v.counter().unwrap();
        let mut idx = v.read_index().unwrap();
        idx.counter = idx.counter.checked_add(1).unwrap();
        let id = "0".repeat(64);
        for i in 0..250_000 {
            idx.entries.insert(format!("{i:0>255}"), id.clone());
        }
        let r = v.write_index(&idx);
        assert!(
            matches!(r, Err(VaultError::Setup(ref m)) if m.contains("full")),
            "{:?}",
            r.err().map(|e| e.to_string())
        );
        let again = Vault::open(&d.path().join("v"), &k).unwrap();
        assert_eq!(again.counter().unwrap(), before);
        let mut out = Vec::new();
        again.get("a", &mut out).unwrap();
        assert_eq!(out, b"kept");
    }

    #[test]
    fn put_get_list_remove() {
        let (_d, _k, v) = setup();
        assert_eq!(v.put("a", &b"hello"[..]).unwrap(), 1);
        let mut out = Vec::new();
        v.get("a", &mut out).unwrap();
        assert_eq!(out, b"hello");
        assert_eq!(v.list().unwrap()[0].len, 5);
        v.remove("a").unwrap();
        assert!(matches!(
            v.get("a", Vec::new()),
            Err(VaultError::NotFound(_))
        ));
        assert_eq!(v.counter().unwrap(), 2);
    }

    #[test]
    fn multi_chunk_and_empty() {
        let (_d, _k, v) = setup();
        let big: Vec<u8> = (0..CHUNK_SIZE * 2 + 17)
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        v.put("big", &big[..]).unwrap();
        v.put("empty", &b""[..]).unwrap();
        let mut out = Vec::new();
        v.get("big", &mut out).unwrap();
        assert_eq!(out, big);
        let mut e = Vec::new();
        assert_eq!(v.get("empty", &mut e).unwrap(), 0);
    }

    #[test]
    fn wrong_key_rejected() {
        let (d, _k, _v) = setup();
        let other = Key::generate().unwrap();
        assert!(matches!(
            Vault::open(&d.path().join("v"), &other),
            Err(VaultError::WrongKey)
        ));
    }

    #[test]
    fn init_refuses_non_empty_dir() {
        let (d, k, _v) = setup();
        assert!(matches!(
            Vault::init(&d.path().join("v"), &k),
            Err(VaultError::Setup(_))
        ));
    }

    #[test]
    fn bad_names() {
        let (_d, _k, v) = setup();
        assert!(matches!(v.put("", &b""[..]), Err(VaultError::BadName)));
        assert!(matches!(v.put("a\nb", &b""[..]), Err(VaultError::BadName)));
        assert!(matches!(
            v.put(&"x".repeat(300), &b""[..]),
            Err(VaultError::BadName)
        ));
    }

    #[test]
    fn no_plaintext_on_disk() {
        let (d, _k, v) = setup();
        let marker = b"VERY-SECRET-MARKER-1234567890";
        v.put("NAME-MARKER", &marker[..]).unwrap();
        for e in walk(d.path()) {
            let bytes = fs::read(&e).unwrap();
            assert!(!contains(&bytes, marker), "plaintext in {}", e.display());
            assert!(!contains(&bytes, b"NAME-MARKER"), "name in {}", e.display());
        }
    }

    #[test]
    fn concurrent_writer_waits_and_is_not_lost() {
        let (_d, _k, v) = setup();
        let held = v.lock().unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            drop(held);
        });
        let t0 = std::time::Instant::now();
        v.put("a", &b"x"[..]).unwrap();
        assert!(
            t0.elapsed() >= std::time::Duration::from_millis(100),
            "it waited"
        );
        t.join().unwrap();
        let mut out = Vec::new();
        v.get("a", &mut out).unwrap();
        assert_eq!(out, b"x");
    }

    #[test]
    fn padme_overhead_is_bounded_and_pad_round_trips() {
        for len in [0usize, 1, 5, 255, 256, 1000, 4097, 1 << 20, (1 << 20) + 4] {
            let p = padme(len);
            assert!(
                p >= len && p as f64 <= len as f64 * 1.13 + 1.0,
                "{len} -> {p}"
            );
            let data = vec![7u8; len.min(5000)];
            assert_eq!(unpad(pad(&data)).unwrap(), data);
        }
        assert_eq!(pad(b"a").len(), pad(&[1u8; 200]).len());
    }

    pub(crate) fn walk(p: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for e in fs::read_dir(p).unwrap() {
            let e = e.unwrap().path();
            if e.is_dir() {
                out.extend(walk(&e));
            } else {
                out.push(e);
            }
        }
        out
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// RV-24: the last resort of a rotation. The copy cannot move into place
    /// because a reader never lets go of it, and another reader is still in
    /// the old vault when that rename gives up. Putting the old vault back
    /// must wait for that reader, or no vault is left at the path.
    #[cfg(windows)]
    #[test]
    fn rv_24_a_failed_swap_puts_the_old_vault_back_despite_a_reader() {
        let d = tempfile::tempdir().unwrap();
        let (dir, copy) = (d.path().join("v"), d.path().join("v.rotating"));
        let (old_key, new_key) = (Key::generate().unwrap(), Key::generate().unwrap());
        let v = Vault::init(&dir, &old_key).unwrap();
        v.put("a", &b"1"[..]).unwrap();

        let wait_for = |what: &str, f: &dyn Fn() -> bool| {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !f() {
                assert!(std::time::Instant::now() < end, "never saw {what}");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        };
        let (finished, rotation_over) = std::sync::mpsc::channel::<()>();
        let err = std::thread::scope(|s| {
            s.spawn(|| {
                let rotation_over = rotation_over;
                let header = copy.join("vault.json");
                wait_for("the copy", &|| header.exists());
                let in_copy = retry_io(|| File::open(&header)).unwrap();
                wait_for("the old vault moved away", &|| !dir.exists());
                let retired = fs::read_dir(d.path())
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .find(|p| p.to_string_lossy().contains("v.retired-"))
                    .unwrap();
                let in_old = File::open(retired.join("index")).unwrap();
                // Give up on a rename at the same time as the rotation does,
                // then stay 0.5 s more: past the end of its second rename,
                // well inside the roll-back's own wait of about 2 s. A share
                // of the first wait would not do: on a busy machine that one
                // can be slow and the roll-back quick.
                retry_io(|| fs::rename(&retired, d.path().join("elsewhere"))).unwrap_err();
                std::thread::sleep(std::time::Duration::from_millis(500));
                drop(in_old);
                let _ = rotation_over.recv();
                drop(in_copy);
            });
            let r = v.rotate(&new_key, None);
            drop(finished);
            r.map(|_| ()).unwrap_err().to_string()
        });

        assert!(err.contains("the old vault is unchanged"), "{err}");
        for (path, key) in [(&dir, &old_key), (&copy, &new_key)] {
            let mut out = Vec::new();
            Vault::open(path, key).unwrap().get("a", &mut out).unwrap();
            assert_eq!(out, b"1", "{}", path.display());
        }
    }
}
