//! Private files on a shared repository that cannot read them
//! (docs/private-files.md).
//!
//! They travel as ordinary public files on a branch of their own, [`SEALED`],
//! already encrypted when they get there. So everything a push does (going on
//! after a break, room, limits, the record, backups) holds for them without
//! a second way in, and the shared side needs no key and no new trust.
//!
//! ```text
//! p/<ab>/<token>/<part>   the private files a commit with that token brought
//! r/<number>/<person>     the ring of keys, for one member (crate::ring)
//! ```
//! Files are only ever added there, and the shared side sees to that
//! ([`Repo::check_sealed`]).

use super::*;
use crate::crypto::{Key, SEAL_OVERHEAD};
use crate::ring::{self, Me, Opened, Person, Ring, RingError};
use crate::vault::CHUNK_SIZE;
use std::cell::RefCell;
use std::rc::Rc;

/// The branch with the encrypted private files.
pub const SEALED: &str = "sc/private-files";
const PACK: &[u8] = b"sc-pack-1\n";
const RING: &[u8] = b"sc-ring-1\n";
const KEY_ID: usize = 16;
const SALT: usize = 16;
const PACK_HEAD: usize = PACK.len() + KEY_ID + SALT;
const SEALED_CHUNK: u64 = (CHUNK_SIZE + SEAL_OVERHEAD) as u64;
/// A pack is ended when it has this much, so that a large commit can go on
/// after a break and fits wherever a file fits.
const PART: u64 = if cfg!(test) { 3 << 20 } else { 512 << 20 };
/// So nothing in the branch is taken for private by its own rules.
const VISIBILITY: &str = "public **\n";

impl From<RingError> for RepoError {
    fn from(e: RingError) -> RepoError {
        match e {
            RingError::Vault(e) => e.into(),
            RingError::Crypto(e) => RepoError::Corrupt(e.to_string()),
            RingError::Bad(m) => RepoError::Usage(m),
        }
    }
}

/// The beginning of what is inside a pack.
#[derive(Serialize, Deserialize)]
struct Head {
    /// All private files of the commit, path to hash; in the first part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    files: Option<BTreeMap<String, String>>,
    /// Hash and size of what follows, one after the other.
    blobs: Vec<(String, u64)>,
}

/// What [`Repo::open_sealed`] found.
#[derive(Debug, Default)]
pub struct Absorbed {
    /// Commits whose private files are in the vault now.
    pub opened: usize,
    /// Commits whose files this person has no key for.
    pub locked: usize,
    /// Commits whose encrypted files are not what `sc` puts there: cut,
    /// changed, or never any. Whoever may push can add such.
    pub broken: usize,
    /// A ring waits that says it is from this person, whom nobody here knows.
    pub stranger: Option<Person>,
    /// There are rings, and none of them is for this person.
    pub left_out: bool,
}

fn aad(repo: &str, token: &str, salt: &[u8], chunk: u64, last: bool) -> Vec<u8> {
    let mut a = format!("sourcecontrol pack v1\n{repo}\n{token}\n").into_bytes();
    a.extend_from_slice(salt);
    a.extend_from_slice(&chunk.to_be_bytes());
    a.push(u8::from(last));
    a
}

fn pack_key(k: &Key) -> Key {
    k.derive("sourcecontrol pack v1")
}

/// Encrypts what is written to it, chunk by chunk.
struct Sealer<W> {
    out: W,
    key: Key,
    repo: String,
    token: String,
    salt: Vec<u8>,
    chunk: u64,
    now: zeroize::Zeroizing<Vec<u8>>,
}

impl<W: Write> Sealer<W> {
    fn new(mut out: W, (id, key): &(String, Key), repo: &str, token: &str) -> Result<Sealer<W>> {
        let mut salt = vec![0u8; SALT];
        getrandom::fill(&mut salt).map_err(|_| io::Error::other("random failed"))?;
        out.write_all(PACK)?;
        out.write_all(&crypto::unhex(id).unwrap_or_default())?;
        out.write_all(&salt)?;
        Ok(Sealer {
            out,
            key: pack_key(key),
            repo: repo.into(),
            token: token.into(),
            salt,
            chunk: 0,
            now: zeroize::Zeroizing::new(Vec::with_capacity(CHUNK_SIZE)),
        })
    }

    fn put(&mut self, last: bool) -> io::Result<()> {
        let a = aad(&self.repo, &self.token, &self.salt, self.chunk, last);
        let sealed = crypto::seal(&self.key, &a, &self.now).map_err(io::Error::other)?;
        self.chunk += 1;
        self.now.clear();
        self.out.write_all(&sealed)
    }

    /// The last chunk, longer than it need be: its size says little.
    fn end(mut self) -> io::Result<()> {
        let len = self.now.len();
        let padded = vault::padme(len).clamp(256, CHUNK_SIZE);
        self.now.resize(padded.max(len), 0);
        self.put(true)
    }
}

impl<W: Write> Write for Sealer<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        // Only when more comes: the last one is marked.
        if self.now.len() == CHUNK_SIZE && !b.is_empty() {
            self.put(false)?;
        }
        let n = b.len().min(CHUNK_SIZE - self.now.len());
        self.now.extend_from_slice(&b[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

type Plain = Rc<zeroize::Zeroizing<Vec<u8>>>;

/// An encrypted pack, read from any place in it.
struct Pack<'a> {
    repo: &'a Repo,
    blob: String,
    token: String,
    salt: Vec<u8>,
    key: Key,
    chunks: u64,
    /// The chunk read last, and which it is.
    now: RefCell<Option<(u64, Plain)>>,
}

impl<'a> Pack<'a> {
    /// `None`: the ring has no key for it.
    fn of(repo: &'a Repo, blob: &str, token: &str, ring: &Ring) -> Result<Option<Pack<'a>>> {
        let bad = || RepoError::Corrupt(format!("encrypted private files {blob} do not read"));
        let start = BLOB_HEAD.len();
        let (total, head) = repo.object_piece(blob, 0, start + PACK_HEAD)?;
        let head = head
            .strip_prefix(BLOB_HEAD)
            .and_then(|h| h.strip_prefix(PACK))
            .filter(|h| h.len() == KEY_ID + SALT)
            .ok_or_else(bad)?;
        let Some(key) = ring.key(&crypto::hex(&head[..KEY_ID]))? else {
            return Ok(None);
        };
        let body = total - (start + PACK_HEAD) as u64;
        if body == 0 {
            return Err(bad());
        }
        Ok(Some(Pack {
            repo,
            blob: blob.into(),
            token: token.into(),
            salt: head[KEY_ID..].to_vec(),
            key: pack_key(&key),
            chunks: body.div_ceil(SEALED_CHUNK),
            now: RefCell::new(None),
        }))
    }

    fn chunk(&self, n: u64) -> Result<Plain> {
        if let Some((at, c)) = &*self.now.borrow()
            && *at == n
        {
            return Ok(c.clone());
        }
        let from = (BLOB_HEAD.len() + PACK_HEAD) as u64 + n * SEALED_CHUNK;
        let (_, sealed) = self
            .repo
            .object_piece(&self.blob, from, SEALED_CHUNK as usize)?;
        let a = aad(
            &self.repo.id,
            &self.token,
            &self.salt,
            n,
            n + 1 == self.chunks,
        );
        let plain = crypto::open(&self.key, &a, &sealed).map_err(|_| {
            RepoError::Corrupt(format!(
                "encrypted private files {} were changed or cut",
                self.blob
            ))
        })?;
        let plain = Rc::new(zeroize::Zeroizing::new(plain));
        *self.now.borrow_mut() = Some((n, plain.clone()));
        Ok(plain)
    }

    fn head(&self) -> Result<(Head, u64)> {
        let bad = || RepoError::Corrupt("the list in front of private files does not read".into());
        let mut r = self.at(0);
        let mut n = [0u8; 4];
        r.read_exact(&mut n)?;
        let n = u64::from(u32::from_be_bytes(n));
        if n > MAX_META {
            return Err(bad());
        }
        let mut raw = Vec::new();
        r.take(n).read_to_end(&mut raw)?;
        let h: Head = serde_json::from_slice(&raw).map_err(|_| bad())?;
        for (p, hash) in h.files.iter().flatten() {
            check_stored_path(p)?;
            if !is_id(hash) {
                return Err(bad());
            }
        }
        if h.blobs.iter().any(|(b, len)| !is_id(b) || *len > MAX_FILE) {
            return Err(bad());
        }
        Ok((h, 4 + n))
    }

    fn at(&self, from: u64) -> PackReader<'_, 'a> {
        PackReader {
            pack: self,
            at: from,
        }
    }
}

struct PackReader<'p, 'a> {
    pack: &'p Pack<'a>,
    at: u64,
}

impl Read for PackReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.at / CHUNK_SIZE as u64;
        if n >= self.pack.chunks {
            return Ok(0);
        }
        let c = self.pack.chunk(n).map_err(io::Error::other)?;
        let rest = c.get((self.at % CHUNK_SIZE as u64) as usize..);
        let len = rest.unwrap_or_default().read(buf)?;
        self.at += len as u64;
        Ok(len)
    }
}

/// Whether an error is about what stands in a pack, not about this computer.
fn is_bad_pack(e: &RepoError) -> bool {
    use io::ErrorKind::{InvalidData, UnexpectedEof};
    let io = match e {
        RepoError::Corrupt(_) => return true,
        RepoError::Io(e) | RepoError::Vault(VaultError::Io(e)) => e,
        _ => return false,
    };
    let about = |e: &(dyn std::error::Error + Send + Sync + 'static)| {
        matches!(e.downcast_ref(), Some(VaultError::Corrupt(_)))
            || e.downcast_ref().is_some_and(is_bad_pack)
    };
    matches!(io.kind(), InvalidData | UnexpectedEof) || io.get_ref().is_some_and(about)
}

fn pack_dir(token: &str) -> String {
    format!("p/{}/{token}/", &token[..2])
}

fn is_token(t: &str) -> bool {
    t.len() == 32 && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A whole number as this code writes it.
fn number(s: &str) -> Option<u64> {
    s.parse().ok().filter(|n: &u64| n.to_string() == s)
}

/// The files with this beginning.
fn under<'t>(
    tree: &'t BTreeMap<String, String>,
    dir: &'t str,
) -> impl Iterator<Item = (&'t String, &'t String)> {
    tree.range(dir.to_string()..)
        .take_while(move |(p, _)| p.starts_with(dir))
}

fn newest_ring(tree: &BTreeMap<String, String>) -> u64 {
    under(tree, "r/")
        .filter_map(|(p, _)| number(p.split('/').nth(1)?))
        .max()
        .unwrap_or(0)
}

impl Repo {
    fn sealed_tree(&self, tip: Option<&str>) -> Result<BTreeMap<String, String>> {
        match tip {
            Some(t) => self.read_tree(&self.read_commit(t)?.tree),
            None => Ok(BTreeMap::new()),
        }
    }

    fn sealed_tip(&self) -> Result<Option<String>> {
        Ok(self.branches()?.remove(SEALED))
    }

    /// The encrypted files here become those of the shared side, `from`. What
    /// was added here and never got there is made again when it is needed.
    pub fn take_sealed(&self, from: Option<&Repo>, by: &By) -> Result<()> {
        let mut tip = None;
        if let Some(from) = from {
            tip = from.sealed_tip()?;
            if let Some(t) = &tip {
                from.send_objects(self, t)?;
            }
        }
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        if refs.branches.get(SEALED) != tip.as_ref() {
            self.move_branch(&mut refs, SEALED, tip, "pull", by)?;
        }
        Ok(())
    }

    /// The commit under the newest one of ours there.
    pub fn sealed_parent(&self) -> Result<Option<String>> {
        match self.sealed_tip()? {
            Some(t) => Ok(self.read_commit(&t)?.parents.into_iter().next()),
            None => Ok(None),
        }
    }

    /// The highest number of a ring there is, whoever it is for.
    pub fn newest_ring(&self) -> Result<u64> {
        Ok(newest_ring(
            &self.sealed_tree(self.sealed_tip()?.as_deref())?,
        ))
    }

    /// Those of `commits` whose private files are not the ones of a parent.
    /// One made without the vault carries its parent's on unread, and they
    /// went out with that one.
    pub fn with_private(&self, commits: &[String]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for id in commits {
            let c = self.read_commit(id)?;
            let Some(token) = &c.private else { continue };
            let mut carried = false;
            for p in &c.parents {
                carried |= self.read_commit(p)?.private.as_ref() == Some(token);
            }
            if !carried {
                out.push(id.clone());
            }
        }
        Ok(out)
    }

    /// Whether the encrypted files of a commit with this token are here.
    fn has_sealed(&self, token: &str) -> Result<bool> {
        if !is_token(token) {
            return Ok(false);
        }
        let Some(tip) = self.sealed_tip()? else {
            return Ok(false);
        };
        let mut at = self.read_tree_node(&self.read_commit(&tip)?.tree)?;
        for d in ["p", &token[..2], token] {
            match at.dirs.get(d) {
                Some(id) => at = self.read_tree_node(id)?,
                None => return Ok(false),
            }
        }
        Ok(at.files.contains_key("0"))
    }

    /// Takes the newest ring that is for this person and from someone they
    /// know: a member of the ring they have, or without one, anybody they
    /// accepted. `also` counts as known in any case.
    fn take_ring(
        &self,
        v: &Vault,
        me: &Me,
        tree: &BTreeMap<String, String>,
        also: Option<Person>,
        found: &mut Absorbed,
    ) -> Result<Option<Ring>> {
        let mut mine = Ring::find(v, &self.id)?;
        let known = ring::known(v)?;
        let file = me.public.short();
        let mut all: Vec<(u64, &String)> = under(tree, "r/")
            .filter_map(|(p, blob)| {
                let mut parts = p.split('/').skip(1);
                let n = number(parts.next()?)?;
                (parts.next()? == file).then_some((n, blob))
            })
            .collect();
        all.sort_unstable_by_key(|r| std::cmp::Reverse(r.0));
        let have = mine.as_ref().map_or(0, |r| r.number);
        found.left_out = newest_ring(tree) > 0 && all.is_empty() && mine.is_none();
        for (n, blob) in all {
            if n <= have {
                break;
            }
            let (_, raw) = self.object_piece(blob, BLOB_HEAD.len() as u64, 4 << 20)?;
            let trusted = |p: Person| {
                also == Some(p)
                    || match &mine {
                        Some(r) => r.members.values().any(|m| *m == p),
                        None => known.values().any(|k| *k == p),
                    }
            };
            match Ring::open(me, trusted, &self.id, n, &raw) {
                Ok(Opened::Ring(r)) => {
                    r.keep(v)?;
                    mine = Some(*r);
                    found.stranger = None;
                    break;
                }
                Ok(Opened::Stranger(p)) => {
                    found.stranger.get_or_insert(p);
                }
                // Anybody who may push can put rubbish there.
                Err(_) => {}
            }
        }
        Ok(mine)
    }

    /// Opens the encrypted private files here that this vault does not have
    /// yet, as far as this person has the keys, and puts them into the vault.
    pub fn open_sealed(&self, v: &Vault, also: Option<Person>) -> Result<Absorbed> {
        let mut found = Absorbed::default();
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        if tree.is_empty() {
            return Ok(found);
        }
        let me = Me::in_vault(v)?;
        let ring = self.take_ring(v, &me, &tree, also, &mut found)?;
        let mut parts: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
        for (p, blob) in under(&tree, "p/") {
            let token = p.split('/').nth(2).unwrap_or_default();
            parts.entry(token).or_default().push(blob);
        }
        let names: Vec<String> = parts.keys().map(|t| manifest_name(&self.id, t)).collect();
        let lacking: HashSet<String> = v.missing(names)?.into_iter().collect();
        parts.retain(|t, _| lacking.contains(&manifest_name(&self.id, t)));
        let Some(ring) = ring else {
            found.locked = parts.len();
            return Ok(found);
        };
        // A commit's files can be in the packs of those before it.
        let mut waiting = Vec::new();
        for (token, blobs) in parts {
            match self.open_packs(v, &ring, token, &blobs) {
                Ok(Some(f)) => waiting.push((token, f)),
                Ok(None) => found.locked += 1,
                // Or one bad push would keep everybody from pulling.
                Err(e) if is_bad_pack(&e) => found.broken += 1,
                Err(e) => return Err(e),
            }
        }
        let mut whole = Vec::new();
        for (token, files) in waiting {
            let names = files.values().map(|h| blob_name(&self.id, h)).collect();
            if v.missing(names)?.is_empty() {
                let raw = serde_json::to_vec(&PrivateManifest { files })
                    .map_err(|e| RepoError::Corrupt(e.to_string()))?;
                whole.push((manifest_name(&self.id, token), raw));
            } else {
                found.broken += 1;
            }
        }
        found.opened = whole.len();
        if !whole.is_empty() {
            let items: Vec<(String, &[u8])> = whole
                .iter()
                .map(|(n, raw)| (n.clone(), raw.as_slice()))
                .collect();
            v.put_many(&items)?;
        }
        Ok(found)
    }

    /// Puts what the packs of one commit hold into the vault. Returns the
    /// commit's private files, or `None` if the ring lacks a key for them.
    fn open_packs(
        &self,
        v: &Vault,
        ring: &Ring,
        token: &str,
        blobs: &[&String],
    ) -> Result<Option<BTreeMap<String, String>>> {
        let mut files = None;
        let mut locked = false;
        for blob in blobs {
            let Some(pack) = Pack::of(self, blob, token, ring)? else {
                locked = true;
                continue;
            };
            let (head, mut at) = pack.head()?;
            files = files.or(head.files);
            let mut there = Vec::new();
            for (h, len) in head.blobs {
                there.push((h, at, len));
                at += len;
            }
            let names = there.iter().map(|b| blob_name(&self.id, &b.0)).collect();
            let new: HashSet<String> = v.missing(names)?.into_iter().collect();
            let items: Vec<(String, vault::Source)> = there
                .iter()
                .map(|(h, at, len)| (blob_name(&self.id, h), h, *at, *len))
                .filter(|b| new.contains(&b.0))
                .map(|(name, h, at, len)| {
                    let pack = &pack;
                    let open = move || -> io::Result<Box<dyn Read + '_>> {
                        Ok(Box::new(stream::HashFrom {
                            from: pack.at(at).take(len),
                            hash: blake3::Hasher::new(),
                            want: h.clone(),
                        }))
                    };
                    (name, vault::Source::Open(Box::new(open)))
                })
                .collect();
            if !items.is_empty() {
                v.put_all(&items)?;
            }
        }
        if locked {
            return Ok(None);
        }
        let none = || RepoError::Corrupt("private files without a list of them".into());
        files.ok_or_else(none).map(Some)
    }

    fn lacking_path(&self) -> PathBuf {
        self.dir.join("local").join("private-missing")
    }

    /// True when the current commit has private files that are not in the
    /// folder: nobody here could read them when the folder came to it.
    pub(super) fn lacks_private(&self) -> bool {
        self.lacking_path().exists()
    }

    /// Notes whether that is so, now that the folder has the files of `next`.
    pub(super) fn note_lacking(&self, next: &Snapshot) -> Result<()> {
        let private = match self.head()? {
            Some(h) => self.read_commit(&h)?.private.is_some(),
            None => false,
        };
        let at = self.lacking_path();
        if private && next.values().all(|e| e.class == Class::Public) {
            fs::create_dir_all(at.parent().expect("has parent"))?;
            crate::vault::write_atomic(&at, b"")?;
        } else if at.exists() {
            fs::remove_file(&at)?;
        }
        Ok(())
    }

    /// Puts the private files of the current commit into the folder, if they
    /// could not be read here before. Until then `sc status` says nothing of
    /// them. Returns how many.
    pub fn fill_private(&self, v: &Vault) -> Result<usize> {
        let _lock = self.lock()?;
        self.fill(v)
    }

    pub(super) fn fill(&self, v: &Vault) -> Result<usize> {
        if self.bare || !self.lacks_private() {
            return Ok(0);
        }
        let Some(id) = self.head()? else {
            return Ok(0);
        };
        let next = match self.snapshot(&id, Some(v)) {
            Err(RepoError::NotShared(_)) => return Ok(0),
            s => s?,
        };
        let (cur, work) = self.head_and_working()?;
        self.checkout(&cur, &next, &BTreeMap::new(), &work, Some(v))?;
        self.landed(&next)?;
        Ok(next.len() - cur.len())
    }

    /// Stores a public file from what `fill` writes; returns its id.
    fn put_stream(&self, fill: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<String> {
        let dir = self.dir.join("objects");
        let tmp = temp_name(&dir)?;
        let done = (|| {
            let mut to = stream::HashTo {
                out: io::BufWriter::new(
                    OpenOptions::new().write(true).create_new(true).open(&tmp)?,
                ),
                hash: blake3::Hasher::new(),
            };
            to.write_all(BLOB_HEAD)?;
            fill(&mut to)?;
            let id = to.hash.finalize().to_hex().to_string();
            let f = to.out.into_inner().map_err(|e| e.into_error())?;
            f.sync_all()?;
            drop(f);
            let shard = dir.join(&id[..2]);
            fs::create_dir_all(&shard)?;
            vault::retry_io(|| fs::rename(&tmp, self.object_path(&id)))?;
            sync_dirs(&[shard])?;
            Ok(id)
        })();
        if done.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        done
    }

    fn hashes_of(&self, v: &Vault, token: &str) -> Result<BTreeMap<String, String>> {
        let mut raw = Vec::new();
        v.get(&manifest_name(&self.id, token), &mut raw)?;
        let m: PrivateManifest = serde_json::from_slice(&raw)
            .map_err(|e| RepoError::Corrupt(format!("private manifest: {e}")))?;
        Ok(m.files)
    }

    /// Encrypts the private files of `commits` (oldest first) and, if it
    /// changed, the ring, and adds them to what the shared side has. Returns
    /// the branch's new commit, or `None` if there is nothing to add.
    pub fn seal(
        &self,
        v: &Vault,
        me: &Me,
        ring: &Ring,
        commits: &[String],
        by: &By,
    ) -> Result<Option<String>> {
        let tip = self.sealed_tip()?;
        let mut tree = self.sealed_tree(tip.as_deref())?;
        let before = tree.len();
        if ring.number > newest_ring(&tree) {
            for who in ring.members.values() {
                let raw = ring.seal(me, *who)?;
                let id = self.put_stream(|out| Ok(out.write_all(&raw)?))?;
                tree.insert(format!("r/{}/{}", ring.number, who.short()), id);
            }
        }
        let key = ring.newest()?;
        for id in commits {
            let c = self.read_commit(id)?;
            let Some(token) = c.private.filter(|t| is_token(t)) else {
                continue;
            };
            let dir = pack_dir(&token);
            if under(&tree, &dir).next().is_some() {
                continue;
            }
            let files = self.hashes_of(v, &token)?;
            let mut need: BTreeSet<String> = files.values().cloned().collect();
            for p in &c.parents {
                if let Some(t) = self.read_commit(p)?.private
                    && under(&tree, &pack_dir(&t)).next().is_some()
                {
                    for h in self.hashes_of(v, &t)?.values() {
                        need.remove(h);
                    }
                }
            }
            let mut files = Some(files);
            let mut need = need.into_iter().peekable();
            let mut part = 0;
            while files.is_some() || need.peek().is_some() {
                let mut head = Head {
                    files: files.take(),
                    blobs: Vec::new(),
                };
                let mut size = 0;
                while let Some(h) = need.next_if(|_| size < PART) {
                    let len = v.len_of(&blob_name(&self.id, &h))?;
                    size += len;
                    head.blobs.push((h, len));
                }
                let raw =
                    serde_json::to_vec(&head).map_err(|e| RepoError::Corrupt(e.to_string()))?;
                let n = u32::try_from(raw.len())
                    .ok()
                    .filter(|n| u64::from(*n) <= MAX_META)
                    .ok_or_else(|| RepoError::Usage("too many private files".into()))?;
                let id = self.put_stream(|out| {
                    let mut to = Sealer::new(out, &key, &self.id, &token)?;
                    to.write_all(&n.to_be_bytes())?;
                    to.write_all(&raw)?;
                    for (h, _) in &head.blobs {
                        let e = Entry {
                            class: Class::Private,
                            key: h.clone(),
                        };
                        self.write_entry(&e, Some(v), &mut to)?;
                    }
                    Ok(to.end()?)
                })?;
                tree.insert(format!("{dir}{part}"), id);
                part += 1;
            }
        }
        if tree.len() == before {
            return Ok(None);
        }
        let mut batch: Vec<(String, Vec<u8>)> = Vec::new();
        if tip.is_none() {
            let full = framed("blob", VISIBILITY.as_bytes());
            let id = crypto::hex(&crypto::public_id(&full));
            tree.insert(policy::POLICY_FILE.into(), id.clone());
            batch.push((id, full));
        }
        let commit = Commit {
            format: FORMAT,
            parents: tip.iter().cloned().collect(),
            tree: self.write_tree(&tree, &mut batch)?,
            private: None,
            message: "Private files, encrypted".into(),
            by: by.clone(),
            time: now(),
            exposed: Vec::new(),
            git: None,
        };
        let raw = serde_json::to_vec(&commit).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        let full = framed("commit", &raw);
        let id = crypto::hex(&crypto::public_id(&full));
        batch.push((id.clone(), full));
        self.write_in_order(&batch)?;
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        if refs.branches.get(SEALED) != tip.as_ref() {
            return Err(RepoError::Behind(
                "another sc changed the encrypted files here meanwhile: try again".into(),
            ));
        }
        self.move_branch(&mut refs, SEALED, Some(id.clone()), "seal", by)?;
        Ok(Some(id))
    }

    /// The rule of the shared side for [`SEALED`], in place of all others:
    /// one line of commits, each of which only adds encrypted files where they
    /// belong. Whoever may push can add rubbish there, but take nothing away
    /// and hide nothing readable. (`self` has the objects.)
    pub(super) fn check_sealed(&self, old: Option<&str>, tip: &str) -> Result<()> {
        let no = |what: &str| {
            RepoError::Usage(format!(
                "{SEALED} is where `sc` keeps encrypted private files, and it {what}: push private files with `sc push`"
            ))
        };
        let mut line = Vec::new();
        let mut at = Some(tip.to_string());
        while at.as_deref() != old {
            let id = at.ok_or_else(|| {
                RepoError::Behind(format!(
                    "the remote's {SEALED} has files yours does not: try again"
                ))
            })?;
            let c = self.read_commit(&id)?;
            if c.parents.len() > 1 || c.private.is_some() {
                return Err(no("is one line of commits without private files"));
            }
            at = c.parents.into_iter().next();
            line.push(c.tree);
        }
        let mut before = self.sealed_tree(old)?;
        for tree in line.into_iter().rev() {
            let now = self.read_tree(&tree)?;
            if before.iter().any(|(p, b)| now.get(p) != Some(b)) {
                return Err(no("only ever grows"));
            }
            let next = newest_ring(&before) + 1;
            for (p, blob) in now.iter().filter(|(p, _)| !before.contains_key(*p)) {
                let parts: Vec<&str> = p.split('/').collect();
                let begins: &[u8] = match parts[..] {
                    ["p", ab, t, n]
                        if is_token(t)
                            && t[..2] == *ab
                            && number(n).is_some_and(|n| n < 10_000) =>
                    {
                        PACK
                    }
                    ["r", n, who]
                        if number(n).is_some_and(|n| n > 0 && n <= next)
                            && who.len() == 16
                            && who.bytes().all(|b| b.is_ascii_hexdigit()) =>
                    {
                        RING
                    }
                    [policy::POLICY_FILE] => VISIBILITY.as_bytes(),
                    _ => return Err(no(&format!("has no place for {p:?}"))),
                };
                let want = [BLOB_HEAD, begins].concat();
                let (len, start) = self.object_piece(blob, 0, want.len())?;
                if start != want || (parts.len() == 1 && len != want.len() as u64) {
                    return Err(no("holds nothing that is not encrypted"));
                }
            }
            before = now;
        }
        Ok(())
    }

    /// The other half of that rule: a commit with private files comes only
    /// after they did, or nobody else could ever read them.
    pub(super) fn check_sealed_there(&self, id: &str, c: &Commit) -> Result<()> {
        match &c.private {
            Some(t) if !self.has_sealed(t)? => Err(RepoError::Usage(format!(
                "the private files of commit {} are not here: push with an `sc` that has the vault with them, and sends them first",
                &id[..12]
            ))),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Someone {
        _d: tempfile::TempDir,
        r: Repo,
        v: Vault,
        me: Me,
        by: By,
    }

    /// A person with a vault and a working copy of repository `id`.
    fn someone(name: &str, id: Option<&str>) -> Someone {
        let d = tempfile::tempdir().unwrap();
        let v = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
        let at = d.path().join("r");
        let r = match id {
            None => Repo::init(&at).unwrap(),
            Some(id) => Repo::new_clone(&at, id, "main", "nowhere").unwrap(),
        };
        let by = By {
            person: Some(name.into()),
            ..By::default()
        };
        let me = Me::in_vault(&v).unwrap();
        Someone {
            _d: d,
            r,
            v,
            me,
            by,
        }
    }

    impl Someone {
        fn commit(&self, files: &[(&str, &[u8])]) -> String {
            let at = |p: &str| self.r.root().join(p);
            fs::write(at(policy::POLICY_FILE), "public **\nprivate p/**\n").unwrap();
            fs::create_dir_all(at("p")).unwrap();
            for (p, b) in files {
                fs::write(at(p), b).unwrap();
            }
            let o = CommitOpts {
                message: "m".into(),
                by: self.by.clone(),
                allow_exposure: false,
                skip_private: false,
            };
            self.r.commit(&o, Some(&self.v)).unwrap().id
        }

        fn has(&self, hash: &str) -> bool {
            self.v.contains(&blob_name(self.r.id(), hash)).unwrap()
        }
    }

    /// Bytes that do not repeat.
    fn noise(seed: u8, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        blake3::Hasher::new()
            .update(&[seed])
            .finalize_xof()
            .fill(&mut out);
        out
    }

    /// ada with one private commit, sealed for bob as well, and bob.
    fn two(files: &[(&str, &[u8])]) -> (Someone, Someone, Ring, String) {
        let ada = someone("ada", None);
        let bob = someone("bob", Some(ada.r.id()));
        let ring = Ring::first(ada.r.id(), "ada", &ada.me).unwrap();
        let mut ring = ring.with("bob", bob.me.public).unwrap();
        ring.number = 1;
        let c = ada.commit(files);
        ada.r
            .seal(&ada.v, &ada.me, &ring, std::slice::from_ref(&c), &ada.by)
            .unwrap()
            .unwrap();
        ring::trust(&bob.v, "ada", ada.me.public).unwrap();
        (ada, bob, ring, c)
    }

    fn token(r: &Repo, c: &str) -> String {
        r.read_commit(c).unwrap().private.unwrap()
    }

    #[test]
    fn t255_large_and_many_private_files_arrive_whole() {
        // More than one part, more than one chunk, exactly one chunk, none.
        let sizes = [2 << 20, 2 << 20, 5 << 20, CHUNK_SIZE, CHUNK_SIZE - 1, 1, 0];
        let files: Vec<(String, Vec<u8>)> = sizes
            .iter()
            .enumerate()
            .map(|(i, n)| (format!("p/{i}"), noise(i as u8, *n)))
            .collect();
        let files: Vec<(&str, &[u8])> = files.iter().map(|(p, b)| (&p[..], &b[..])).collect();
        let (ada, bob, ring, c) = two(&files);
        let tree = ada
            .r
            .sealed_tree(ada.r.sealed_tip().unwrap().as_deref())
            .unwrap();
        let parts = under(&tree, "p/").count();
        assert!((2..=4).contains(&parts), "{parts}");
        bob.r.take_sealed(Some(&ada.r), &bob.by).unwrap();
        let found = bob.r.open_sealed(&bob.v, None).unwrap();
        assert_eq!((found.opened, found.locked, found.broken), (1, 0, 0));
        assert!(files.iter().all(|(_, b)| bob.has(&content_hash(b))));
        // Again there is nothing to do, on either side.
        assert_eq!(bob.r.open_sealed(&bob.v, None).unwrap().opened, 0);
        let again = ada
            .r
            .seal(&ada.v, &ada.me, &ring, std::slice::from_ref(&c), &ada.by);
        assert_eq!(again.unwrap(), None);
        // The next commit brings only what is new.
        let c2 = ada.commit(&[("p/new", b"new")]);
        ada.r
            .seal(&ada.v, &ada.me, &ring, std::slice::from_ref(&c2), &ada.by)
            .unwrap();
        let tree = ada
            .r
            .sealed_tree(ada.r.sealed_tip().unwrap().as_deref())
            .unwrap();
        let dir = pack_dir(&token(&ada.r, &c2));
        let new: Vec<u64> = under(&tree, &dir)
            .map(|(_, b)| ada.r.object_piece(b, 0, 1).unwrap().0)
            .collect();
        assert!(new.len() == 1 && new[0] < 4096, "{new:?}");
    }

    /// What anybody who may push can do to the packs: everything of them that
    /// is not as it was is noticed, and keeps nobody from the rest.
    #[test]
    fn t256_a_changed_pack_opens_for_nobody_and_stops_nothing_else() {
        let big = noise(1, 3 * CHUNK_SIZE);
        let (ada, bob, ring, c) = two(&[("p/a", &big), ("p/b", b"small")]);
        let good = ada.commit(&[("p/good", b"good")]);
        ada.r
            .seal(&ada.v, &ada.me, &ring, std::slice::from_ref(&good), &ada.by)
            .unwrap();
        bob.r.take_sealed(Some(&ada.r), &bob.by).unwrap();
        let tip = bob.r.sealed_tip().unwrap().unwrap();
        let tree = bob.r.sealed_tree(Some(&tip)).unwrap();
        let at = format!("{}0", pack_dir(&token(&ada.r, &c)));
        let mut raw = Vec::new();
        let (len, _) = bob.r.object_piece(&tree[&at], 0, 0).unwrap();
        raw.extend(bob.r.object_piece(&tree[&at], 0, len as usize).unwrap().1);
        let start = BLOB_HEAD.len();
        let chunk = |n: usize| start + PACK_HEAD + n * SEALED_CHUNK as usize;
        let mut swapped = raw.clone();
        let (one, two) = swapped[chunk(0)..].split_at_mut(SEALED_CHUNK as usize);
        one.swap_with_slice(&mut two[..SEALED_CHUNK as usize]);
        let flip = |i: usize| {
            let mut b = raw.clone();
            b[i] ^= 1;
            b
        };
        // As such, before what is in them is looked at.
        let id = |b: &[u8]| bob.r.put_stream(|o| Ok(o.write_all(&b[start..])?)).unwrap();
        let read = |b: &[u8], t: &str| {
            Pack::of(&bob.r, &id(b), t, &ring)
                .unwrap()
                .unwrap()
                .chunk(0)
        };
        let right = token(&ada.r, &c);
        assert!(read(&raw, &right).is_ok());
        assert!(read(&raw, &token(&ada.r, &good)).is_err() && read(&swapped, &right).is_err());
        let other = &tree[&format!("{}0", pack_dir(&token(&ada.r, &good)))];
        let (n, _) = bob.r.object_piece(other, 0, 0).unwrap();
        let other = bob.r.object_piece(other, 0, n as usize).unwrap().1;
        let bad: Vec<(&str, Vec<u8>)> = vec![
            ("salt", flip(start + PACK.len() + KEY_ID)),
            ("first chunk", flip(chunk(0) + 40)),
            ("last byte", flip(raw.len() - 1)),
            ("cut in a chunk", raw[..chunk(1) + 9].to_vec()),
            ("cut between chunks", raw[..chunk(2)].to_vec()),
            ("nothing after the head", raw[..chunk(0)].to_vec()),
            ("cut in the head", raw[..chunk(0) - 1].to_vec()),
            ("something behind", [&raw[..], b"x"].concat()),
            ("order", swapped),
            ("another commit's", other),
            ("rubbish", [BLOB_HEAD, PACK, &[7; 99]].concat()),
        ];
        for (what, b) in bad {
            let bob = Someone {
                r: Repo::new_clone(&bob._d.path().join(what), ada.r.id(), "main", "x").unwrap(),
                ..someone("bob", Some(ada.r.id()))
            };
            // This bob's key is new: as if ada had shared with it.
            let ring = ring.with("bob", bob.me.public).unwrap();
            ring.keep(&bob.v).unwrap();
            bob.r.take_sealed(Some(&ada.r), &bob.by).unwrap();
            let mut tree = tree.clone();
            let id = bob.r.put_stream(|o| Ok(o.write_all(&b[start..])?)).unwrap();
            tree.insert(at.clone(), id);
            let mut batch = Vec::new();
            let commit = Commit {
                tree: bob.r.write_tree(&tree, &mut batch).unwrap(),
                ..bob.r.read_commit(&tip).unwrap()
            };
            let full = framed("commit", &serde_json::to_vec(&commit).unwrap());
            let id = crypto::hex(&crypto::public_id(&full));
            batch.push((id.clone(), full));
            bob.r.write_in_order(&batch).unwrap();
            let mut refs = bob.r.read_refs().unwrap();
            bob.r
                .move_branch(&mut refs, SEALED, Some(id), "x", &bob.by)
                .unwrap();
            let found = bob.r.open_sealed(&bob.v, None).unwrap();
            // "good" has "b" and "a" from the commit before, so it needs that.
            assert_eq!(found.opened, 0, "{what}");
            assert_eq!(found.locked + found.broken, 2, "{what}: {found:?}");
            assert!(bob.has(&content_hash(b"good")), "{what}");
            let manifest = manifest_name(bob.r.id(), &token(&ada.r, &c));
            assert!(!bob.v.contains(&manifest).unwrap(), "{what}");
            // Put right, it is all there.
            bob.r.take_sealed(Some(&ada.r), &bob.by).unwrap();
            let found = bob.r.open_sealed(&bob.v, None).unwrap();
            assert_eq!((found.opened, found.broken), (2, 0), "{what}");
        }
    }

    /// The shared side takes additions to the branch and nothing else.
    #[test]
    fn t257_the_shared_side_keeps_what_is_there_and_takes_only_encrypted_files() {
        let (ada, _, ring, _) = two(&[("p/a", b"a")]);
        let r = &ada.r;
        let old = r.sealed_tip().unwrap().unwrap();
        r.check_sealed(None, &old).unwrap();
        r.check_sealed(Some(&old), &old).unwrap();
        let c2 = ada.commit(&[("p/b", b"b")]);
        let next = r
            .seal(&ada.v, &ada.me, &ring, &[c2], &ada.by)
            .unwrap()
            .unwrap();
        r.check_sealed(Some(&old), &next).unwrap();
        assert!(matches!(
            r.check_sealed(Some(&next), &old),
            Err(RepoError::Behind(_))
        ));
        let tree = r.sealed_tree(Some(&old)).unwrap();
        let blob = |b: &[u8]| r.put_stream(|o| Ok(o.write_all(b)?)).unwrap();
        let pack = blob(&[PACK, &[1; 60]].concat());
        let make = |change: &dyn Fn(&mut BTreeMap<String, String>), c: &dyn Fn(&mut Commit)| {
            let mut t = tree.clone();
            change(&mut t);
            let mut batch = Vec::new();
            let mut commit = r.read_commit(&old).unwrap();
            commit.parents = vec![old.clone()];
            commit.tree = r.write_tree(&t, &mut batch).unwrap();
            c(&mut commit);
            let full = framed("commit", &serde_json::to_vec(&commit).unwrap());
            let id = crypto::hex(&crypto::public_id(&full));
            batch.push((id.clone(), full));
            r.write_in_order(&batch).unwrap();
            r.check_sealed(Some(&old), &id)
        };
        let t = "0123456789abcdef0123456789abcdef";
        let p = format!("p/01/{t}/0");
        let who = "0123456789abcdef";
        let ring_blob = blob(&[RING, &[1; 60]].concat());
        let put = |path: &str, id: &str| {
            let (path, id) = (path.to_string(), id.to_string());
            make(
                &move |m| {
                    m.insert(path.clone(), id.clone());
                },
                &|_| {},
            )
        };
        put(&p, &pack).unwrap();
        put(&format!("r/2/{who}"), &ring_blob).unwrap();
        let no = |what: &str, r: Result<()>| {
            assert!(matches!(r, Err(RepoError::Usage(_))), "{what}: {r:?}");
        };
        no("readable", put(&p, &blob(b"a readable secret")));
        no("a ring as a pack", put(&p, &ring_blob));
        no("a pack as a ring", put(&format!("r/2/{who}"), &pack));
        no("a number far ahead", put(&format!("r/9/{who}"), &ring_blob));
        no("no number", put(&format!("r/02/{who}"), &ring_blob));
        for path in [
            "x",
            "p/x",
            &format!("p/02/{t}/0"),
            &format!("p/01/{t}/00"),
            &format!("p/01/{t}/99999"),
            &format!("p/01/{t}/0/x"),
            "r/2/short",
        ] {
            no(path, put(path, &pack));
        }
        let some = tree.keys().find(|p| p.starts_with("p/")).unwrap().clone();
        no("changed", put(&some, &pack));
        no(
            "its rules",
            put(policy::POLICY_FILE, &blob(b"private **\n")),
        );
        no(
            "taken away",
            make(
                &|m| {
                    m.remove(&some);
                },
                &|_| {},
            ),
        );
        let nothing = |_: &mut BTreeMap<String, String>| {};
        no("a merge", make(&nothing, &|c| c.parents.push(next.clone())));
        no("private", make(&nothing, &|c| c.private = Some(t.into())));
        // Taken away in one commit and put back in the next.
        let mut batch = Vec::new();
        let mut line = r.read_commit(&old).unwrap();
        let mut last = old.clone();
        for keep in [false, true] {
            let mut t = tree.clone();
            if !keep {
                t.remove(&some);
            }
            line.parents = vec![last];
            line.tree = r.write_tree(&t, &mut batch).unwrap();
            let full = framed("commit", &serde_json::to_vec(&line).unwrap());
            last = crypto::hex(&crypto::public_id(&full));
            batch.push((last.clone(), full));
        }
        r.write_in_order(&batch).unwrap();
        no("away and back", r.check_sealed(Some(&old), &last));
    }

    #[test]
    fn t255_rings_are_taken_only_from_people_one_knows_and_never_older_ones() {
        let (ada, bob, ring, _) = two(&[("p/a", b"a")]);
        let eve = someone("eve", Some(ada.r.id()));
        let take = |from: &Someone, to: &Someone| {
            to.r.take_sealed(Some(&from.r), &to.by).unwrap();
            to.r.open_sealed(&to.v, None).unwrap()
        };
        assert_eq!(take(&ada, &bob).opened, 1);
        // Eve may push, and makes a ring with a key of hers for the two.
        let fake = Ring::first(ada.r.id(), "eve", &eve.me).unwrap();
        let fake = fake.with("bob", bob.me.public).unwrap();
        let mut fake = fake.with("ada", ada.me.public).unwrap();
        fake.number = 2;
        take(&ada, &eve);
        eve.r
            .seal(&eve.v, &eve.me, &fake, &[], &eve.by)
            .unwrap()
            .unwrap();
        eve.r
            .check_sealed(None, &eve.r.sealed_tip().unwrap().unwrap())
            .unwrap();
        let found = take(&eve, &bob);
        assert_eq!(found.stranger, Some(eve.me.public));
        let has = |p: &Someone| Ring::find(&p.v, p.r.id()).unwrap().unwrap();
        assert_eq!(has(&bob).number, 1);
        // Ada's next one goes on top of it.
        let mut next = ring.with("cy", someone("cy", None).me.public).unwrap();
        next.number = 3;
        take(&eve, &ada);
        ada.r.seal(&ada.v, &ada.me, &next, &[], &ada.by).unwrap();
        let found = take(&ada, &bob);
        assert_eq!((found.stranger, has(&bob).number), (None, 3));
        // The host shows an older state: the newer ring stays.
        let old = someone("x", Some(ada.r.id()));
        let first = ada.r.read_commit(&ada.r.sealed_tip().unwrap().unwrap());
        let first = first.unwrap().parents.remove(0);
        ada.r.send_objects(&old.r, &first).unwrap();
        let mut refs = old.r.read_refs().unwrap();
        old.r
            .move_branch(&mut refs, SEALED, Some(first), "x", &old.by)
            .unwrap();
        take(&old, &bob);
        assert_eq!(has(&bob).number, 3);
    }
}
