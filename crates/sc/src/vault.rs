//! Encrypted, content-addressed store for private files and secrets.
//!
//! Everything under a vault directory is ciphertext (or a keyed hash), so the
//! directory can be copied to a server that never holds the key. Layout:
//!
//! ```text
//! <vault>/vault.json             format version and a key check (keyed hash)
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
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Plaintext bytes per chunk.
pub const CHUNK_SIZE: usize = 1 << 20;
/// On-disk format version written to `vault.json`.
pub const FORMAT: u32 = 1;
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
    /// Another process holds the index lock.
    #[error("vault is locked by another writer ({0}); retry, or delete it if no writer is running")]
    Locked(PathBuf),
    /// A vault already exists or the directory is not a vault.
    #[error("{0}")]
    Setup(String),
    /// Crypto failure other than authentication.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

#[derive(Serialize, Deserialize)]
struct Header {
    format: u32,
    slots: Vec<SlotRecord>,
}

#[derive(Serialize, Deserialize, Clone)]
struct SlotRecord {
    name: String,
    /// Data key sealed under the slot key, with the slot name in the AAD.
    wrapped: String,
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

fn wrap(user: &Key, slot: Slot, data_key: &Key) -> Result<SlotRecord, VaultError> {
    let sealed = crypto::seal(
        &user.derive("vault keyslot wrap"),
        &slot_aad(slot.name()),
        data_key.expose(),
    )?;
    Ok(SlotRecord {
        name: slot.name().to_string(),
        wrapped: crypto::hex(&sealed),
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
    data: Key,
    enc: Key,
    ids: Key,
    opened_with: Slot,
}

/// One entry in [`Vault::list`].
#[derive(Debug, Serialize)]
pub struct Entry {
    /// Entry name.
    pub name: String,
    /// Plaintext length in bytes.
    pub len: u64,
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

/// Writes `data` to `path` so that a crash leaves either the old file or the
/// new one, never a partial file.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
    let tmp = dir.join(format!(".tmp-{}", crypto::hex(&rnd)));
    let result = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, VaultError> {
    let f = File::open(path)?;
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

struct IndexLock(PathBuf);

impl Drop for IndexLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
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
        write_header(
            dir,
            &Header {
                format: FORMAT,
                slots,
            },
        )?;
        let v = Vault::from_parts(dir, data, Slot::Primary);
        v.write_index(&Index::default())?;
        Ok(v)
    }

    /// Opens an existing vault with either its primary or its recovery key.
    /// Fails with [`VaultError::WrongKey`] if the key matches no slot.
    pub fn open(dir: &Path, key: &Key) -> Result<Vault, VaultError> {
        let header = read_header(dir)?;
        for rec in &header.slots {
            let slot = match rec.name.as_str() {
                "primary" => Slot::Primary,
                "recovery" => Slot::Recovery,
                _ => continue,
            };
            if let Some(data) = unwrap_slot(key, rec) {
                return Ok(Vault::from_parts(dir, data, slot));
            }
        }
        Err(VaultError::WrongKey)
    }

    /// The slot this vault was opened with.
    pub fn opened_with(&self) -> Slot {
        self.opened_with
    }

    /// Whether the vault has a recovery slot.
    pub fn has_recovery(&self) -> Result<bool, VaultError> {
        Ok(read_header(&self.dir)?
            .slots
            .iter()
            .any(|s| s.name == "recovery"))
    }

    /// Replaces (or adds) one slot so that `new_key` unlocks the vault there.
    /// The old key for that slot stops working. Data is not re-encrypted: if
    /// the old key leaked, use [`Vault::rotate`] instead.
    pub fn set_key(&self, slot: Slot, new_key: &Key) -> Result<(), VaultError> {
        let _lock = self.lock()?;
        let mut header = read_header(&self.dir)?;
        let other: Vec<&SlotRecord> = header
            .slots
            .iter()
            .filter(|s| s.name != slot.name())
            .collect();
        if other.iter().any(|s| unwrap_slot(new_key, s).is_some()) {
            return Err(VaultError::Setup(
                "the primary and recovery keys must differ".into(),
            ));
        }
        let rec = wrap(new_key, slot, &self.data)?;
        header.slots.retain(|s| s.name != slot.name());
        header.slots.push(rec);
        header.slots.sort_by(|a, b| a.name.cmp(&b.name).reverse());
        write_header(&self.dir, &header)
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
        let _lock = self.lock()?;
        let name = self
            .dir
            .file_name()
            .ok_or_else(|| VaultError::Setup("vault path has no name".into()))?
            .to_string_lossy()
            .into_owned();
        let parent = self.dir.parent().unwrap_or(Path::new("."));
        let tmp = parent.join(format!("{name}.rotating"));
        if tmp.exists() {
            return Err(VaultError::Setup(format!(
                "{} exists from an unfinished rotation; check it and delete it, then retry",
                tmp.display()
            )));
        }
        let new = Vault::create(&tmp, new_primary, new_recovery)?;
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
        idx.counter = idx.counter.max(old_index.counter) + 1;
        new.write_index(&idx)?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let retired = parent.join(format!("{name}.retired-{stamp}"));
        fs::rename(&self.dir, &retired)?;
        fs::rename(&tmp, &self.dir)?;
        // The lock file moved with the old vault; remove it there.
        let _ = fs::remove_file(retired.join("index.lock"));
        let v = Vault::open(&self.dir, new_primary)?;
        Ok((v, retired))
    }

    fn from_parts(dir: &Path, data: Key, opened_with: Slot) -> Vault {
        Vault {
            dir: dir.to_path_buf(),
            enc: data.derive("vault object encryption"),
            ids: data.derive("vault object id"),
            data,
            opened_with,
        }
    }
}

fn write_header(dir: &Path, h: &Header) -> Result<(), VaultError> {
    let json = serde_json::to_vec_pretty(h).map_err(|e| VaultError::Setup(e.to_string()))?;
    write_atomic(&dir.join("vault.json"), &json)?;
    Ok(())
}

fn read_header(dir: &Path) -> Result<Header, VaultError> {
    {
        let raw = read_capped(&dir.join("vault.json"), 4096).map_err(|e| match e {
            VaultError::Io(io) if io.kind() == io::ErrorKind::NotFound => {
                VaultError::Setup(format!("{} is not a vault (no vault.json)", dir.display()))
            }
            other => other,
        })?;
        let header: Header =
            serde_json::from_slice(&raw).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        if header.format != FORMAT {
            return Err(VaultError::Setup(format!(
                "vault format {} is not supported by this build (expects {FORMAT})",
                header.format
            )));
        }
        Ok(header)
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
    fn put_object(&self, plain: &[u8]) -> Result<ObjectId, VaultError> {
        let id = crypto::private_id(&self.ids, plain);
        let path = self.object_path(&id);
        if path.exists() && self.get_object(&id, MAX_META).is_ok() {
            return Ok(id);
        }
        let sealed = crypto::seal(&self.enc, &Self::aad(&id), &pad(plain))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_atomic(&path, &sealed)?;
        Ok(id)
    }

    fn get_object(&self, id: &ObjectId, cap: u64) -> Result<Vec<u8>, VaultError> {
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

    fn read_index(&self) -> Result<Index, VaultError> {
        let sealed = read_capped(&self.dir.join("index"), MAX_META)?;
        let plain = crypto::open(&self.enc, b"sc-index-v1", &sealed)
            .map_err(|_| VaultError::Corrupt("index".into()))?;
        serde_json::from_slice(&plain).map_err(|e| VaultError::Corrupt(format!("index: {e}")))
    }

    fn write_index(&self, index: &Index) -> Result<(), VaultError> {
        let json = serde_json::to_vec(index).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        let sealed = crypto::seal(&self.enc, b"sc-index-v1", &json)?;
        write_atomic(&self.dir.join("index"), &sealed)?;
        Ok(())
    }

    fn lock(&self) -> Result<IndexLock, VaultError> {
        let p = self.dir.join("index.lock");
        match OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(_) => Ok(IndexLock(p)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(VaultError::Locked(p)),
            Err(e) => Err(e.into()),
        }
    }

    /// Stores everything `reader` yields under `name`, replacing any old entry.
    /// Returns the index counter after the write.
    pub fn put(&self, name: &str, mut reader: impl Read) -> Result<u64, VaultError> {
        check_name(name)?;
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
            if filled == 0 {
                break;
            }
            len += filled as u64;
            chunks.push(crypto::hex(&self.put_object(&buf[..filled])?));
            if filled < CHUNK_SIZE {
                break;
            }
        }
        let manifest = serde_json::to_vec(&Manifest { len, chunks })
            .map_err(|e| VaultError::Corrupt(e.to_string()))?;
        let mid = self.put_object(&manifest)?;
        let _lock = self.lock()?;
        let mut index = self.read_index()?;
        index.counter += 1;
        index.entries.insert(name.to_string(), crypto::hex(&mid));
        self.write_index(&index)?;
        Ok(index.counter)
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

    /// Removes an entry from the index. Its objects stay until a future
    /// garbage collection, so an entry removed by mistake can be recovered.
    pub fn remove(&self, name: &str) -> Result<u64, VaultError> {
        let _lock = self.lock()?;
        let mut index = self.read_index()?;
        if index.entries.remove(name).is_none() {
            return Err(VaultError::NotFound(name.to_string()));
        }
        index.counter += 1;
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

    fn setup() -> (tempfile::TempDir, Key, Vault) {
        let d = tempfile::tempdir().unwrap();
        let k = Key::generate().unwrap();
        let v = Vault::init(&d.path().join("v"), &k).unwrap();
        (d, k, v)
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
    fn concurrent_writer_is_refused_not_lost() {
        let (_d, _k, v) = setup();
        let _held = v.lock().unwrap();
        assert!(matches!(v.put("a", &b"x"[..]), Err(VaultError::Locked(_))));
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
}
