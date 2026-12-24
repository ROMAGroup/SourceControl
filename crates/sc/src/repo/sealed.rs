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
use std::cell::{Cell, RefCell};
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
/// How far the number of a ring may be above the one before it. A team whose
/// host was put back from an older backup, or that goes to a new one, is ahead
/// of it. Nobody gets near the last number there is, after which nobody could
/// change anything: that would take four thousand million rings.
const RING_JUMP: u64 = 1 << 32;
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
/// One about the vault never is: see [`FromPack`].
fn is_bad_pack(e: &RepoError) -> bool {
    match e {
        RepoError::Corrupt(_) => true,
        RepoError::Io(e) => is_bad_read(e),
        _ => false,
    }
}

fn is_bad_read(io: &io::Error) -> bool {
    use io::ErrorKind::{InvalidData, UnexpectedEof};
    let about = |e: &(dyn std::error::Error + Send + Sync + 'static)| {
        matches!(e.downcast_ref(), Some(VaultError::Corrupt(_)))
            || e.downcast_ref().is_some_and(is_bad_pack)
    };
    matches!(io.kind(), InvalidData | UnexpectedEof) || io.get_ref().is_some_and(about)
}

/// A file read from a pack on its way into the vault. The vault says "damaged"
/// of such a file in the same words as of its own, so this notes whose fault
/// it was.
struct FromPack<'c, R> {
    from: R,
    bad: &'c Cell<bool>,
}

impl<R: Read> Read for FromPack<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.from
            .read(buf)
            .inspect_err(|e| self.bad.set(is_bad_read(e)))
    }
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

fn ring_number(path: &str) -> Option<u64> {
    number(path.strip_prefix("r/")?.split('/').next()?)
}

fn newest_ring(tree: &BTreeMap<String, String>) -> u64 {
    let all = under(tree, "r/").filter_map(|(p, _)| ring_number(p));
    all.max().unwrap_or(0)
}

/// Whether ring `n` has something for `who`, as it has for whoever makes one.
fn has_member(tree: &BTreeMap<String, String>, n: u64, who: Person) -> bool {
    tree.contains_key(&format!("r/{n}/{}", who.short()))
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

    /// The rings for this person from number `from` on, the oldest first.
    fn rings_for<'t>(
        tree: &'t BTreeMap<String, String>,
        me: &Me,
        from: u64,
    ) -> BTreeMap<u64, &'t String> {
        let file = me.public.short();
        under(tree, "r/")
            .filter(|(p, _)| p.split('/').nth(2) == Some(&file))
            .filter_map(|(p, blob)| Some((ring_number(p)?, blob)))
            .filter(|(n, _)| *n >= from)
            .collect()
    }

    fn ring_bytes(&self, blob: &str) -> Result<Vec<u8>> {
        Ok(self.object_piece(blob, BLOB_HEAD.len() as u64, 4 << 20)?.1)
    }

    /// Goes up from the ring this person has to the newest one, step by step.
    /// Each counts only if a member of the one right before it made it, so
    /// whoever was taken out in one can make none after it, also for someone
    /// who was away meanwhile. Without a ring, anybody they accepted in this
    /// repository can make the first. What does not read or is from someone
    /// else is passed over: whoever may push can put it there.
    ///
    /// `also` is someone this person accepts right now. They count too, unless
    /// a ring on the way takes them out.
    fn take_ring(
        &self,
        v: &Vault,
        me: &Me,
        tree: &BTreeMap<String, String>,
        also: Option<Person>,
        found: &mut Absorbed,
    ) -> Result<Option<Ring>> {
        let had = Ring::find(v, &self.id)?;
        let known = ring::known(v, &self.id)?;
        let mut mine = had.clone();
        let mut out: BTreeSet<Person> = BTreeSet::new();
        let have = had.as_ref().map_or(1, |r| r.number);
        for (n, blob) in Self::rings_for(tree, me, have) {
            let trusted = |p: Person| {
                // Only this person's own key makes one that is from them, and
                // `sc` may have been stopped before it was kept.
                p == me.public
                    || also == Some(p) && !out.contains(&p)
                    || match &mine {
                        Some(r) => r.has(p),
                        None => known.values().any(|k| *k == p),
                    }
            };
            match Ring::open(me, trusted, &self.id, n, &self.ring_bytes(blob)?) {
                Ok(Opened::Ring(mut r)) => {
                    found.stranger = None;
                    mine = Some(match mine {
                        // Another one than this person's with the same number:
                        // each made it from the one before. Theirs stays.
                        Some(mut m) if m.number == n => {
                            m.learn(&r);
                            m
                        }
                        Some(m) => {
                            out.extend(m.members.values().filter(|p| !r.has(**p)));
                            r.learn(&m);
                            *r
                        }
                        None => *r,
                    });
                }
                Ok(Opened::Stranger(p)) if has_member(tree, n, p) => found.stranger = Some(p),
                Ok(Opened::Stranger(_)) | Err(_) => {}
            }
        }
        if let Some(r) = &mine
            && !had.is_some_and(|h| h.number == r.number && h.same(r))
        {
            r.keep(v)?;
        }
        Ok(mine)
    }

    /// Whether the shared side has `ring` as this person has it, for them.
    pub fn has_ring(&self, me: &Me, ring: &Ring) -> Result<bool> {
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        let all = Self::rings_for(&tree, me, ring.number);
        let Some(blob) = all.get(&ring.number) else {
            return Ok(false);
        };
        let raw = self.ring_bytes(blob)?;
        // Whoever made it: it has the same keys, so it is that one.
        let there = Ring::open(me, |_| true, &self.id, ring.number, &raw);
        Ok(matches!(there, Ok(Opened::Ring(r)) if r.same(ring)))
    }

    /// Whether somebody seems to have private files here already: there is a
    /// ring that is not plainly rubbish. Whoever makes the first one is in it.
    pub fn someones_ring(&self) -> Result<bool> {
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        for (p, blob) in under(&tree, "r/") {
            if let Some(who) = Ring::maker(&self.ring_bytes(blob)?)
                && ring_number(p).is_some_and(|n| has_member(&tree, n, who))
            {
                return Ok(true);
            }
        }
        Ok(false)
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
            let (files, locked) = self.open_packs(v, &ring, token, &blobs)?;
            match files {
                Some(f) => waiting.push((token, f, locked)),
                None if locked => found.locked += 1,
                None => found.broken += 1,
            }
        }
        let mut whole = Vec::new();
        for (token, files, locked) in waiting {
            let names = files.values().map(|h| blob_name(&self.id, h)).collect();
            if v.missing(names)?.is_empty() {
                let raw = serde_json::to_vec(&PrivateManifest { files })
                    .map_err(|e| RepoError::Corrupt(e.to_string()))?;
                whole.push((manifest_name(&self.id, token), raw));
            } else if locked {
                found.locked += 1;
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
    /// commit's private files, if a pack lists them, and whether the ring lacks
    /// a key for one. A pack that is not what `sc` puts there is passed over:
    /// whoever may push can add one, and the others may have all there is.
    fn open_packs(
        &self,
        v: &Vault,
        ring: &Ring,
        token: &str,
        blobs: &[&String],
    ) -> Result<(Option<BTreeMap<String, String>>, bool)> {
        let mut files = None;
        let mut locked = false;
        for blob in blobs {
            match self.open_pack(v, ring, token, blob) {
                Ok(Some(f)) => files = files.or(f),
                Ok(None) => locked = true,
                // Or one bad push would keep everybody from pulling.
                Err(e) if is_bad_pack(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok((files, locked))
    }

    /// One of them: the list in it, if it has one. `None`: there is no key.
    #[allow(clippy::type_complexity)]
    fn open_pack(
        &self,
        v: &Vault,
        ring: &Ring,
        token: &str,
        blob: &str,
    ) -> Result<Option<Option<BTreeMap<String, String>>>> {
        let Some(pack) = Pack::of(self, blob, token, ring)? else {
            return Ok(None);
        };
        let (head, mut at) = pack.head()?;
        let mut there = Vec::new();
        for (h, len) in head.blobs {
            there.push((h, at, len));
            at += len;
        }
        let names = there.iter().map(|b| blob_name(&self.id, &b.0)).collect();
        let new: HashSet<String> = v.missing(names)?.into_iter().collect();
        let bad = Cell::new(false);
        let items: Vec<(String, vault::Source)> = there
            .iter()
            .map(|(h, at, len)| (blob_name(&self.id, h), h, *at, *len))
            .filter(|b| new.contains(&b.0))
            .map(|(name, h, at, len)| {
                let (pack, bad) = (&pack, &bad);
                let open = move || -> io::Result<Box<dyn Read + '_>> {
                    let from = stream::HashFrom {
                        from: pack.at(at).take(len),
                        hash: blake3::Hasher::new(),
                        want: h.clone(),
                    };
                    Ok(Box::new(FromPack { from, bad }))
                };
                (name, vault::Source::Open(Box::new(open)))
            })
            .collect();
        if !items.is_empty() {
            let put = v.put_all(&items);
            if let Err(e) = put {
                return Err(match bad.get() {
                    true => RepoError::Corrupt(e.to_string()),
                    false => e.into(),
                });
            }
        }
        Ok(Some(head.files))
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
        let mut at = newest_ring(&tree);
        if ring.number > at {
            let mut last = String::new();
            for who in ring.members.values() {
                let raw = ring.seal(me, *who)?;
                last = self.put_stream(|out| Ok(out.write_all(&raw)?))?;
                tree.insert(format!("r/{}/{}", ring.number, who.short()), last.clone());
            }
            // Further than one step may go: something at each step between. It
            // opens for nobody under that number.
            if (ring.number - at) / RING_JUMP > 10_000 {
                return Err(RepoError::Usage(
                    "the list of who can read the private files has a number far beyond any other: whoever made it did so on purpose".into(),
                ));
            }
            while ring.number - at > RING_JUMP {
                at += RING_JUMP;
                tree.insert(format!("r/{at}/{}", me.public.short()), last.clone());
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
    /// belong, a commit's packs and a ring all at once: nothing is ever put
    /// beside what is there. Whoever may push can add rubbish there, but take
    /// nothing away and hide nothing readable. An agent changes nothing about
    /// who can read. (`self` has the objects.)
    pub(super) fn check_sealed(&self, old: Option<&str>, tip: &str, by: &By) -> Result<()> {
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
            let new = || now.iter().filter(|(p, _)| !before.contains_key(*p));
            let rings: BTreeSet<u64> = new().filter_map(|(p, _)| ring_number(p)).collect();
            if by.agent.is_some() && !rings.is_empty() {
                return Err(RepoError::Governance(
                    "who can read the private files is a person's decision, not an agent's: a person sends the first private file, shares and removes".into(),
                ));
            }
            let mut last = newest_ring(&before);
            for n in rings {
                if n <= last {
                    return Err(no("takes a ring only as a whole, after the ones there"));
                }
                if n - last > RING_JUMP {
                    return Err(no("takes no ring with a number that far ahead"));
                }
                last = n;
            }
            for (p, blob) in new() {
                let parts: Vec<&str> = p.split('/').collect();
                let begins: &[u8] = match parts[..] {
                    ["p", ab, t, n]
                        if is_token(t)
                            && t[..2] == *ab
                            && number(n).is_some_and(|n| n < 10_000) =>
                    {
                        let dir = pack_dir(t);
                        if under(&before, &dir).next().is_some()
                            || !now.contains_key(&format!("{dir}0"))
                        {
                            return Err(no("takes the private files of a commit once and whole"));
                        }
                        PACK
                    }
                    ["r", n, who]
                        if number(n).is_some_and(|n| n > 0)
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
            Some(id) => Repo::new_clone(&at, id, "main", "sc://host.example/x").unwrap(),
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
        ring::trust(&bob.v, ada.r.id(), "ada", ada.me.public).unwrap();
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
        let (r, by) = (&ada.r, &ada.by);
        let old = r.sealed_tip().unwrap().unwrap();
        r.check_sealed(None, &old, by).unwrap();
        r.check_sealed(Some(&old), &old, by).unwrap();
        let c2 = ada.commit(&[("p/b", b"b")]);
        let next = r
            .seal(&ada.v, &ada.me, &ring, &[c2], &ada.by)
            .unwrap()
            .unwrap();
        r.check_sealed(Some(&old), &next, by).unwrap();
        assert!(matches!(
            r.check_sealed(Some(&next), &old, by),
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
            r.check_sealed(Some(&old), &id, by)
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
        put(&format!("r/{}/{who}", 1 + RING_JUMP), &ring_blob).unwrap();
        let far = format!("r/{}/{who}", 2 + RING_JUMP);
        no("a number far ahead", put(&far, &ring_blob));
        no(
            "the last number",
            put(&format!("r/{}/{who}", u64::MAX), &ring_blob),
        );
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
        no("away and back", r.check_sealed(Some(&old), &last, by));
    }

    impl Someone {
        fn tree(&self) -> BTreeMap<String, String> {
            self.r
                .sealed_tree(self.r.sealed_tip().unwrap().as_deref())
                .unwrap()
        }

        /// What anybody who may push can do: `more` beside what is there.
        fn put(&self, more: &[(String, Vec<u8>)]) -> String {
            let mut tree = self.tree();
            for (p, b) in more {
                let id = self.r.put_stream(|o| Ok(o.write_all(b)?)).unwrap();
                tree.insert(p.clone(), id);
            }
            let tip = self.r.sealed_tip().unwrap();
            let mut batch = Vec::new();
            let commit = Commit {
                format: FORMAT,
                parents: tip.into_iter().collect(),
                tree: self.r.write_tree(&tree, &mut batch).unwrap(),
                private: None,
                message: "x".into(),
                by: self.by.clone(),
                time: now(),
                exposed: Vec::new(),
                git: None,
            };
            let full = framed("commit", &serde_json::to_vec(&commit).unwrap());
            let id = crypto::hex(&crypto::public_id(&full));
            batch.push((id.clone(), full));
            self.r.write_in_order(&batch).unwrap();
            let mut refs = self.r.read_refs().unwrap();
            self.r
                .move_branch(&mut refs, SEALED, Some(id.clone()), "x", &self.by)
                .unwrap();
            id
        }

        /// Sends `ring` on top of what `host` has, as the shared side takes it.
        fn send(&self, host: &Someone, ring: &Ring, commits: &[String]) -> Result<()> {
            self.r.take_sealed(Some(&host.r), &self.by).unwrap();
            let old = host.r.sealed_tip().unwrap();
            let tip = self.r.seal(&self.v, &self.me, ring, commits, &self.by)?;
            let tip = tip.expect("something to send");
            self.r.check_sealed(old.as_deref(), &tip, &self.by)?;
            host.r.take_sealed(Some(&self.r), &self.by)
        }

        fn take(&self, host: &Someone, also: Option<Person>) -> Absorbed {
            self.r.take_sealed(Some(&host.r), &self.by).unwrap();
            self.r.open_sealed(&self.v, also).unwrap()
        }

        fn ring(&self) -> Option<Ring> {
            Ring::find(&self.v, self.r.id()).unwrap()
        }

        fn who(&self) -> String {
            let r = self.ring().expect("a ring");
            let names: Vec<&str> = r.members.keys().map(String::as_str).collect();
            format!("{} {}", r.number, names.join(" "))
        }
    }

    /// A pack whose list says `files`, with these contents behind it.
    fn pack(
        ring: &Ring,
        repo: &str,
        token: &str,
        files: &[(&str, &str)],
        blobs: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let own = |s: &&str| s.to_string();
        let head = Head {
            files: Some(files.iter().map(|(p, h)| (own(p), own(h))).collect()),
            blobs: blobs
                .iter()
                .map(|(h, b)| (own(h), b.len() as u64))
                .collect(),
        };
        let raw = serde_json::to_vec(&head).unwrap();
        let mut out = Vec::new();
        let mut to = Sealer::new(&mut out, &ring.newest().unwrap(), repo, token).unwrap();
        to.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        to.write_all(&raw).unwrap();
        for (_, b) in blobs {
            to.write_all(b).unwrap();
        }
        to.end().unwrap();
        out
    }

    /// ada, bob and eve share; `host` has their first ring.
    fn three() -> [Someone; 4] {
        let ada = someone("ada", None);
        let id = ada.r.id().to_string();
        let [bob, eve, host] = ["bob", "eve", "host"].map(|n| someone(n, Some(&id)));
        let mut ring = Ring::first(&id, "ada", &ada.me).unwrap();
        for p in [&bob, &eve] {
            let name = p.by.person.clone().unwrap();
            ring = ring.with(&name, p.me.public).unwrap();
            ring::trust(&p.v, &id, "ada", ada.me.public).unwrap();
        }
        ring.number = 1;
        ring.keep(&ada.v).unwrap();
        ada.send(&host, &ring, &[]).unwrap();
        for p in [&bob, &eve] {
            p.take(&host, None);
            assert_eq!(p.who(), "1 ada bob eve");
        }
        [ada, bob, eve, host]
    }

    /// Eve is taken out while bob is away. The ring she makes then is the
    /// newest, and bob still has the old one, with her in it.
    #[test]
    fn t270_who_was_taken_out_makes_no_ring_that_counts() {
        let [ada, bob, eve, host] = three();
        let without = ada.ring().unwrap().without("eve").unwrap();
        ada.send(&host, &without, &[]).unwrap();
        without.keep(&ada.v).unwrap();
        eve.take(&host, None);
        assert_eq!(eve.who(), "1 ada bob eve");
        let mallory = someone("mallory", None);
        let mut hers = eve.ring().unwrap();
        hers = hers.with("mallory", mallory.me.public).unwrap();
        hers.number = 3;
        eve.send(&host, &hers, &[]).unwrap();
        let mut again = hers.clone();
        again.number = 4;
        eve.send(&host, &again, &[]).unwrap();

        // Not even when bob accepts her once more, not knowing.
        for (p, also) in [(&ada, None), (&bob, Some(eve.me.public)), (&bob, None)] {
            p.take(&host, also);
            assert_eq!(p.who(), "2 ada bob");
        }
        // One made in time does count, for whoever comes after all of it.
        let mut next = bob.ring().unwrap();
        next.number = 5;
        bob.send(&host, &next, &[]).unwrap();
        ada.take(&host, None);
        assert_eq!(ada.who(), "5 ada bob");
        let (old, new) = (eve.ring().unwrap(), ada.ring().unwrap());
        assert!(old.key(&new.newest().unwrap().0).unwrap().is_none());
    }

    /// Bob is away while others come, let in others, and go.
    #[test]
    fn t270_someone_away_for_many_rings_goes_up_step_by_step() {
        let [ada, bob, eve, host] = three();
        let id = ada.r.id().to_string();
        let mut last = ada;
        let mut ring = last.ring().unwrap();
        for n in 0..6 {
            // Each new one is let in by the one before, who then goes.
            let name = format!("new{n}");
            let next = someone(&name, Some(&id));
            ring::trust(&next.v, &id, "x", last.me.public).unwrap();
            ring = ring.with(&name, next.me.public).unwrap();
            last.send(&host, &ring, &[]).unwrap();
            next.take(&host, None);
            assert_eq!(next.ring().unwrap().number, ring.number);
            let gone = last.by.person.clone().unwrap();
            ring = ring.without(&gone).unwrap();
            next.send(&host, &ring, &[]).unwrap();
            last = next;
        }
        let c = last.commit(&[("p/x", b"x")]);
        ring.keep(&last.v).unwrap();
        last.send(&host, &ring, &[c]).unwrap();
        for p in [&bob, &eve] {
            let found = p.take(&host, None);
            assert_eq!((found.opened, found.locked), (1, 0));
            assert_eq!(p.who(), "13 bob eve new5");
        }
    }

    /// The host was put back to its first ring, and bob had not seen what ada
    /// did after it: both go on, with the same number.
    #[test]
    fn t272_after_an_older_backup_two_rings_with_one_number_become_one() {
        let [ada, bob, eve, host] = three();
        let hers = ada.ring().unwrap().without("eve").unwrap();
        hers.keep(&ada.v).unwrap();
        let cy = someone("cy", Some(ada.r.id()));
        // With a key of its own, which nobody else has.
        let his = bob.ring().unwrap().with("cy", cy.me.public).unwrap();
        let mut his = his.without("eve").unwrap();
        his.number = 2;
        his.keep(&bob.v).unwrap();
        let c = bob.commit(&[("p/b", b"bob's")]);
        bob.send(&host, &his, &[c]).unwrap();
        // Ada keeps hers: who was taken out stays out.
        let found = ada.take(&host, None);
        assert_eq!((found.opened, ada.who()), (1, "2 ada bob".to_string()));
        let mut mine = ada.ring().unwrap();
        assert_eq!(mine.newest().unwrap().0, hers.newest().unwrap().0);
        // The host does not have it, and says so.
        assert!(!ada.r.has_ring(&ada.me, &mine).unwrap());
        mine.number = 3;
        let c = ada.commit(&[("p/a", b"ada's")]);
        ada.send(&host, &mine, &[c]).unwrap();
        assert!(ada.r.has_ring(&ada.me, &mine).unwrap());
        let found = bob.take(&host, None);
        assert_eq!((found.opened, bob.who()), (1, "3 ada bob".to_string()));
        assert!(bob.has(&content_hash(b"ada's")));
        let found = eve.take(&host, None);
        assert!(found.locked == 2 && !eve.has(&content_hash(b"ada's")));
    }

    /// A key only one side has is not lost when the other's newer ring comes.
    #[test]
    fn t272_a_newer_ring_takes_no_key_away() {
        let [ada, bob, _, host] = three();
        let hers = ada.ring().unwrap().without("eve").unwrap();
        hers.keep(&ada.v).unwrap();
        for n in 2..4 {
            let mut his = bob.ring().unwrap();
            his.number = n;
            bob.send(&host, &his, &[]).unwrap();
        }
        ada.take(&host, None);
        let now = ada.ring().unwrap();
        assert_eq!(now.number, 3);
        assert!(now.key(&hers.newest().unwrap().0).unwrap().is_some());
        assert!(!ada.r.has_ring(&ada.me, &now).unwrap());
    }

    /// A team that is ahead of its host by any number goes on, and nobody
    /// gets to the last number there is.
    #[test]
    fn t272_a_ring_far_ahead_goes_in_steps_and_none_is_the_last() {
        let [ada, bob, _, host] = three();
        for (n, steps) in [(9, 0), (9 + RING_JUMP, 0), (5 + 5 * RING_JUMP, 3)] {
            let mut ring = ada.ring().unwrap();
            ring.number = n;
            let before = ada.tree().len();
            ada.send(&host, &ring, &[]).unwrap();
            assert_eq!(ada.tree().len(), before + 3 + steps, "{n}");
            bob.take(&host, None);
            assert_eq!(bob.ring().unwrap().number, n);
        }
        let mut ring = ada.ring().unwrap();
        ring.number = u64::MAX;
        assert!(ring.without("eve").is_err() && ring.with("eve", ada.me.public).is_err());
        assert!(ring.with("cy", someone("cy", None).me.public).is_err());
        ada.r.take_sealed(Some(&host.r), &ada.by).unwrap();
        assert!(ada.r.seal(&ada.v, &ada.me, &ring, &[], &ada.by).is_err());
    }

    /// Being accepted in one repository gives nothing in another.
    #[test]
    fn t274_whoever_is_accepted_in_one_repository_begins_no_ring_in_another() {
        let (ada, eve) = (someone("ada", None), someone("eve", None));
        let host = someone("host", Some(ada.r.id()));
        ring::trust(&ada.v, eve.r.id(), "eve", eve.me.public).unwrap();
        let eve = Someone {
            r: Repo::new_clone(&eve._d.path().join("a"), ada.r.id(), "main", "x").unwrap(),
            ..eve
        };
        let ring = Ring::first(ada.r.id(), "eve", &eve.me).unwrap();
        let mut ring = ring.with("ada", ada.me.public).unwrap();
        ring.number = 1;
        eve.send(&host, &ring, &[]).unwrap();
        assert_eq!(ada.take(&host, None).stranger, Some(eve.me.public));
        assert!(ada.ring().is_none());
        // Accepted here, it counts.
        ada.take(&host, Some(eve.me.public));
        assert_eq!(ada.who(), "1 ada eve");
    }

    /// Who can read is a person's decision, whatever the client checks.
    #[test]
    fn t274_the_shared_side_takes_no_ring_from_an_agent() {
        let [ada, _, _, host] = three();
        let agent = By {
            agent: Some("bot".into()),
            ..ada.by.clone()
        };
        let old = host.r.sealed_tip().unwrap();
        let mut ring = ada.ring().unwrap();
        let c = ada.commit(&[("p/a", b"a")]);
        let seal = |ring: &Ring, commits: &[String]| {
            ada.r.take_sealed(Some(&host.r), &ada.by).unwrap();
            let tip = (ada.r)
                .seal(&ada.v, &ada.me, ring, commits, &agent)
                .unwrap()
                .unwrap();
            ada.r.check_sealed(old.as_deref(), &tip, &agent)
        };
        seal(&ring, std::slice::from_ref(&c)).unwrap();
        ring.number = 2;
        for commits in [&[][..], &[c]] {
            let r = seal(&ring, commits);
            assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
            // And so says a push, by whom it is told is pushing.
            let r = ada.r.push(host.r.root(), SEALED, &agent, None, None);
            assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
        }
        let r = ada.r.push(host.r.root(), SEALED, &ada.by, None, None);
        assert_eq!(r.unwrap().outcome, "pushed");
    }

    /// Good files stay readable for whoever comes later, whatever somebody
    /// puts beside them, and the shared side does not let them.
    #[test]
    fn t271_nothing_beside_good_private_files_makes_them_unreadable() {
        let (ada, bob, ring, c) = two(&[("p/a", b"a"), ("p/b", b"b")]);
        let dir = pack_dir(&token(&ada.r, &c));
        let old = ada.r.sealed_tip().unwrap();
        let other = Ring::first(ada.r.id(), "x", &ada.me).unwrap();
        let t = token(&ada.r, &c);
        let sealed_with = |r: &Ring, repo: &str| pack(r, repo, &t, &[], &[]);
        let rubbish = [
            [PACK, &[7; 99]].concat(),
            PACK.to_vec(),
            sealed_with(&other, ada.r.id()),
            // Of a member, but for another repository.
            sealed_with(&ring, "another"),
        ];
        for (n, raw) in rubbish.iter().enumerate() {
            let tip = ada.put(&[(format!("{dir}{}", n + 1), raw.clone())]);
            let r = ada.r.check_sealed(old.as_deref(), &tip, &ada.by);
            assert!(matches!(r, Err(RepoError::Usage(_))), "{n}: {r:?}");
        }
        // A host of before took them.
        let found = bob.take(&ada, None);
        assert_eq!((found.opened, found.locked, found.broken), (1, 0, 0));
        assert!(bob.has(&content_hash(b"a")) && bob.has(&content_hash(b"b")));
        // Nor a part without the first, which is not whole, nor beside a ring.
        let t = "0123456789abcdef0123456789abcdef";
        let old = ada.r.sealed_tip().unwrap();
        for path in [format!("p/01/{t}/1"), "r/1/0123456789abcdef".into()] {
            let raw = [if path.starts_with('p') { PACK } else { RING }, &[7; 99]].concat();
            let tip = ada.put(&[(path.clone(), raw)]);
            let r = ada.r.check_sealed(old.as_deref(), &tip, &ada.by);
            let mut refs = ada.r.read_refs().unwrap();
            ada.r
                .move_branch(&mut refs, SEALED, old.clone(), "x", &ada.by)
                .unwrap();
            assert!(matches!(r, Err(RepoError::Usage(_))), "{path}: {r:?}");
        }
    }

    /// Whoever has or had a key can make packs that open and lie. They cost
    /// nobody the rest, and no file gets into a vault under a hash not its own.
    #[test]
    fn t271_a_pack_that_lies_about_its_files_stops_nothing_and_leaves_nothing() {
        let (ada, bob, ring, _) = two(&[("p/a", b"a")]);
        let id = ada.r.id().to_string();
        let t = |n: u8| format!("{n:02x}").repeat(16);
        let at = |n: u8| format!("{}0", pack_dir(&t(n)));
        let want = content_hash(b"true words");
        let short = content_hash(b"none");
        let of = |n: u8, path: &str, h: &str, blobs: &[(&str, &[u8])]| {
            (at(n), pack(&ring, &id, &t(n), &[(path, h)], blobs))
        };
        let mut long = of(5, "p/x", &short, &[]).1;
        let head = Head {
            files: None,
            blobs: vec![(short.clone(), 1 << 30)],
        };
        let raw = serde_json::to_vec(&head).unwrap();
        long.clear();
        let mut to = Sealer::new(&mut long, &ring.newest().unwrap(), &id, &t(5)).unwrap();
        to.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
        to.write_all(&raw).unwrap();
        to.end().unwrap();
        ada.put(&[
            of(1, "p/t", &want, &[(&want, b"FALSE WORD")]),
            of(2, "../x", &want, &[]),
            of(3, "p/t", "no hash", &[]),
            of(4, "p/t", &short, &[]),
            (at(5), long),
            // A right one, of another repository with the same people.
            (
                at(6),
                pack(
                    &ring,
                    "another",
                    &t(6),
                    &[("p/t", &short)],
                    &[(&short, b"none")],
                ),
            ),
        ]);
        let good = ada.commit(&[("p/good", b"good")]);
        ada.r
            .seal(&ada.v, &ada.me, &ring, &[good], &ada.by)
            .unwrap();
        let found = bob.take(&ada, None);
        assert_eq!((found.opened, found.locked, found.broken), (2, 0, 6));
        assert!(!bob.has(&want) && !bob.has(&short) && bob.has(&content_hash(b"good")));
        // And again, with nothing half done.
        let found = bob.take(&ada, None);
        assert_eq!((found.opened, found.broken), (0, 6));
    }

    /// The same words about one's own vault are no reason to go on.
    #[test]
    fn t271_damage_to_the_own_vault_is_not_taken_for_a_bad_pack() {
        fn each(dir: &Path, f: &mut dyn FnMut(&Path)) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                match p.is_dir() {
                    true => each(&p, f),
                    false => f(&p),
                }
            }
        }
        let (ada, bob, ring, _) = two(&[("p/a", b"a")]);
        // Bob's vault has "b" already, and its object is damaged: it says so
        // when the same file comes again.
        ring.keep(&bob.v).unwrap();
        let name = blob_name(ada.r.id(), &content_hash(b"b"));
        let objects = bob._d.path().join("v").join("objects");
        let mut before = HashSet::new();
        each(&objects, &mut |p| {
            before.insert(p.to_path_buf());
        });
        bob.v.put(&name, &b"b"[..]).unwrap();
        each(&objects, &mut |p| {
            if !before.contains(p) {
                fs::write(p, b"damaged").unwrap();
            }
        });
        let e = RepoError::from(bob.v.get(&name, io::sink()).unwrap_err());
        assert!(!is_bad_pack(&e), "{e:?}");
        assert!(!is_bad_pack(&RepoError::Vault(VaultError::Corrupt(
            "x".into()
        ))));
        // What a pack is to blame for is told apart where it is read.
        let c = ada.commit(&[("p/b", b"b")]);
        ada.r.seal(&ada.v, &ada.me, &ring, &[c], &ada.by).unwrap();
        bob.r.take_sealed(Some(&ada.r), &bob.by).unwrap();
        let index = bob._d.path().join("v").join("index");
        let index = if index.exists() {
            index
        } else {
            panic!("the vault's index has another name")
        };
        fs::write(&index, b"damaged").unwrap();
        let r = bob.r.open_sealed(&bob.v, None);
        assert!(matches!(r, Err(RepoError::Vault(_))), "{r:?}");
    }

    /// Rubbish where the first ring belongs is nobody's.
    #[test]
    fn t271_rubbish_is_not_taken_for_somebodys_ring() {
        let ada = someone("ada", None);
        assert!(!ada.r.someones_ring().unwrap());
        let me = ada.me.public.short();
        ada.put(&[
            (format!("r/1/{me}"), [RING, &[0; 999]].concat()),
            ("r/1/0123456789abcdef".into(), RING.to_vec()),
        ]);
        assert!(!ada.r.someones_ring().unwrap());
        let found = ada.r.open_sealed(&ada.v, None).unwrap();
        assert!(found.stranger.is_none() && ada.ring().is_none());
        let mut ring = Ring::first(ada.r.id(), "ada", &ada.me).unwrap();
        ring.number = 2;
        ada.r
            .seal(&ada.v, &ada.me, &ring, &[], &ada.by)
            .unwrap()
            .unwrap();
        assert!(ada.r.someones_ring().unwrap());
        // `sc` was stopped before it kept the ring it had sent: it is hers.
        ada.r.open_sealed(&ada.v, None).unwrap();
        assert_eq!(ada.who(), "2 ada");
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
            .check_sealed(None, &eve.r.sealed_tip().unwrap().unwrap(), &eve.by)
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
