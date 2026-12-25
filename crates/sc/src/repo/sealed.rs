//! Private files on a shared repository that cannot read them
//! (docs/private-files.md).
//!
//! They travel as ordinary public files on a branch of their own, [`SEALED`],
//! already encrypted when they get there. So everything a push does (going on
//! after a break, room, limits, the record, backups) holds for them without
//! a second way in, and the shared side needs no key and no new trust.
//!
//! ```text
//! p/<ab>/<token>/<n>/<part>   the private files a commit with that token brought
//! r/<place>/all               a ring of keys: who can read (crate::ring)
//! r/<place>/<person>          what opens it for one member
//! ```
//! Files are only ever added there, and the shared side sees to that
//! ([`Repo::check_sealed`]). Whoever may push can add rubbish, so a place says
//! nothing but what came first. A ring's number is inside it. Of a commit's
//! packs there can be several versions; which is right says the commit: its
//! token is a promise of the list of its private files ([`promise`]).

use super::*;
use crate::crypto::{Key, SEAL_OVERHEAD};
use crate::ring::{self, Kept, Me, Person, Ring, RingError};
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
/// Where [`Checked`] is.
const CHECKED: &str = "local/private-checked";
/// Most commits on the branch in one push.
const MOST_AT_ONCE: usize = 64;
/// So nothing in the branch is taken for private by its own rules.
const VISIBILITY: &str = "public **\n";

impl From<RingError> for RepoError {
    fn from(e: RingError) -> RepoError {
        match e {
            RingError::Vault(e) => e.into(),
            RingError::Crypto(e) => RepoError::Corrupt(e.to_string()),
            RingError::Bad(_) | RingError::Others(_) => RepoError::Usage(e.to_string()),
        }
    }
}

/// The beginning of what is inside a pack. One that has neither list nor files
/// says that whoever sent the commit could not open them.
#[derive(Default, Serialize, Deserialize)]
struct Head {
    /// All private files of the commit, path to hash; in the first part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    files: Option<BTreeMap<String, String>>,
    /// With what the commit's token is a promise of them ([`promise`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt: Option<String>,
    /// Hash and size of what follows, one after the other.
    blobs: Vec<(String, u64)>,
}

/// How a person's list of who can read differs from the one on a host that did
/// not see it. Names.
#[derive(Debug)]
pub struct Elsewhere {
    /// In theirs alone.
    pub new: Vec<String>,
    /// In the host's alone.
    pub gone: Vec<String>,
    /// Of the new ones, whom nobody let in whose word counts there.
    pub strange: Vec<String>,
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
    /// A ring waits that says it is from this person, whom nobody here knows,
    /// or who gave a key another name.
    pub stranger: Option<Person>,
    /// A member made another list of who can read than the one this person
    /// goes by, and not on top of it.
    pub other: Option<Person>,
    /// The person just accepted was taken out before, by the one with this
    /// name, and their word was not taken again.
    pub taken_out_by: Option<String>,
    /// Who came in and who went out, by whom.
    pub news: Vec<String>,
}

/// Someone this person accepts right now.
#[derive(Debug, Clone, Copy)]
pub struct Accept {
    /// Their key.
    pub who: Person,
    /// Also if someone took them out since.
    pub again: bool,
}

/// What [`Repo::seal`] made.
pub struct Sent {
    /// The branch's new commit, if there is something to send.
    pub tip: Option<String>,
    /// The ring in it, if it is a new one: the id of its stored bytes, and its
    /// place.
    pub ring: Option<(String, u64)>,
    /// How many commits' private files were there, but not whole or not as
    /// this person has them.
    pub again: usize,
    /// How many commits' private files this person cannot open, and which were
    /// not there at all. Something that says so stands in their place, or the
    /// commits could never be sent.
    pub lost: usize,
    checked: Checked,
}

/// What was looked at in the encrypted files already, so that a small push
/// stays one. Only on this computer.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Checked {
    /// The commit of [`SEALED`] that `right` is about, and all after it.
    tip: Option<String>,
    /// Tokens whose private files, and those they rely on, are there for
    /// whoever comes later.
    right: BTreeSet<String>,
    /// Packs whose contents have the hashes they say, by the id of the bytes.
    good: BTreeSet<String>,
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

type Keyring = HashMap<String, Key>;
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
    fn of(repo: &'a Repo, blob: &str, token: &str, keys: &Keyring) -> Result<Option<Pack<'a>>> {
        let bad = || RepoError::Corrupt(format!("encrypted private files {blob} do not read"));
        let start = BLOB_HEAD.len();
        let (total, head) = repo.object_piece(blob, 0, start + PACK_HEAD)?;
        let head = head
            .strip_prefix(BLOB_HEAD)
            .and_then(|h| h.strip_prefix(PACK))
            .filter(|h| h.len() == KEY_ID + SALT)
            .ok_or_else(bad)?;
        let Some(key) = keys.get(&crypto::hex(&head[..KEY_ID])) else {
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
            key: pack_key(key),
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

/// The token of a commit whose private files are `files`: whoever can read the
/// list, with its `salt`, can see that it is the one the commit was made with,
/// and nobody else learns anything. In capitals, and with a letter among them:
/// those of before were random, in small letters.
fn promise(salt: &str, files: &BTreeMap<String, String>) -> String {
    let mut h = blake3::Hasher::new_derive_key("sourcecontrol 2026-12 private files promise v1");
    for s in std::iter::once(salt).chain(files.iter().flat_map(|(p, k)| [&p[..], k])) {
        h.update(&(s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    }
    crypto::hex(&h.finalize().as_bytes()[..16]).to_ascii_uppercase()
}

fn is_promise(token: &str) -> bool {
    token.bytes().any(|b| b.is_ascii_uppercase())
}

impl PrivateManifest {
    /// A token for a new commit with these files ([`promise`]).
    pub(super) fn new_token(&mut self) -> Result<String> {
        loop {
            let salt = random_hex(32)?;
            let token = promise(&salt, &self.files);
            self.salt = Some(salt);
            if is_promise(&token) {
                return Ok(token);
            }
        }
    }

    /// Whether these can be the private files of a commit with this token. One
    /// made before tokens were promises says nothing about it.
    pub(super) fn fits(&self, token: &str) -> bool {
        !is_promise(token) || (self.salt.as_ref()).is_some_and(|s| promise(s, &self.files) == token)
    }
}

fn is_token(t: &str) -> bool {
    let all = |ok: fn(&u8) -> bool| t.bytes().all(|b| b.is_ascii_digit() || ok(&b));
    t.len() == 32 && (all(|b| matches!(b, b'a'..=b'f')) || all(|b| matches!(b, b'A'..=b'F')))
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

/// Which version and part of which token's packs a path is.
fn pack_at(path: &str) -> Option<(&str, u64, u64)> {
    let mut p = path.strip_prefix("p/")?.split('/');
    let (ab, token) = (p.next()?, p.next()?);
    let (n, part) = (number(p.next()?)?, number(p.next()?)?);
    let right = is_token(token) && token[..2] == *ab && part < 10_000 && p.next().is_none();
    right.then_some((token, n, part))
}

/// The packs of a token: version, part, and the id of the stored bytes.
type Versions<'t> = BTreeMap<u64, BTreeMap<u64, &'t String>>;

fn versions<'t>(tree: &'t BTreeMap<String, String>, token: &str) -> Versions<'t> {
    let mut all = Versions::new();
    let dir = pack_dir(token);
    let there = tree.range(dir.clone()..);
    for (p, blob) in there.take_while(|(p, _)| p.starts_with(&dir)) {
        if let Some((_, n, part)) = pack_at(p) {
            all.entry(n).or_default().insert(part, blob);
        }
    }
    all
}

/// Where a ring stands, and whose part of it a path is.
fn ring_at(path: &str) -> Option<(u64, &str)> {
    let (n, who) = path.strip_prefix("r/")?.split_once('/')?;
    Some((number(n).filter(|n| *n > 0)?, who))
}

/// Where rings stand.
fn places(tree: &BTreeMap<String, String>) -> BTreeSet<u64> {
    let all = under(tree, "r/").filter_map(|(p, _)| ring_at(p));
    all.map(|r| r.0).collect()
}

fn part_of(place: u64, who: Person) -> String {
    format!("r/{place}/{}", who.short())
}

fn body_of(tree: &BTreeMap<String, String>, place: u64) -> Option<&String> {
    tree.get(&format!("r/{place}/all"))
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
            let to = Cleared::sealed(&refs, tip.as_deref(), Way::Pull);
            self.move_branch(&mut refs, to, by)?;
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

    /// The commits here that are on branches at `tips` and have private files.
    pub fn private_before<'t>(
        &self,
        tips: impl Iterator<Item = &'t String>,
    ) -> Result<Vec<String>> {
        let mut all = HashSet::new();
        for t in tips {
            if self.has_object(t) && !all.contains(t) {
                all.extend(self.ancestors(t)?);
            }
        }
        self.with_private(&all.into_iter().collect::<Vec<_>>())
    }

    /// Whether this person can read the private files of `branch` as it is now,
    /// or it has none.
    pub fn reads_private(&self, branch: &str, v: &Vault) -> Result<bool> {
        let Some(tip) = self.branches()?.remove(branch) else {
            return Ok(true);
        };
        let token = self.read_commit(&tip)?.private;
        let there = |t| v.contains(&manifest_name(&self.id, t));
        Ok(token.as_deref().map_or(Ok(true), there)?)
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
        for d in ["p", &token[..2], token, "0"] {
            match at.dirs.get(d) {
                Some(id) => at = self.read_tree_node(id)?,
                None => return Ok(false),
            }
        }
        Ok(at.files.contains_key("0"))
    }

    /// The bytes of a stored file, if there are no more than `most`.
    fn sealed_bytes(&self, blob: &str, most: usize) -> Result<Option<Vec<u8>>> {
        let from = BLOB_HEAD.len() as u64;
        let (len, raw) = self.object_piece(blob, from, most)?;
        Ok((len <= from + most as u64).then_some(raw))
    }

    /// Who says to have made the ring at `place`, and its number, from the part
    /// of it for `who`. A hint, until it opens.
    fn ring_hint(
        &self,
        tree: &BTreeMap<String, String>,
        place: u64,
        who: Person,
    ) -> Result<Option<(Person, u64)>> {
        let Some(blob) = tree.get(&part_of(place, who)) else {
            return Ok(None);
        };
        let raw = self.sealed_bytes(blob, ring::HEADER)?;
        Ok(raw.and_then(|h| Ring::peek(&h)))
    }

    /// The ring at `place`, whoever made it, if it is whole and `me` is in it.
    fn ring_there(
        &self,
        tree: &BTreeMap<String, String>,
        place: u64,
        me: &Me,
    ) -> Result<Option<(Person, Ring)>> {
        let mine = tree.get(&part_of(place, me.public));
        let (Some(mine), Some(id)) = (mine, body_of(tree, place)) else {
            return Ok(None);
        };
        let Some(head) = self.sealed_bytes(mine, ring::HEADER)? else {
            return Ok(None);
        };
        // Damage on this computer is no reason to pass a ring over.
        let mut failed = None;
        let all = || match self.sealed_bytes(id, ring::MAX_BODY) {
            Ok(b) => b,
            Err(e) => {
                failed = Some(e);
                None
            }
        };
        let there = Ring::open(me, &self.id, &head, id, all);
        match failed {
            Some(e) => Err(e),
            None => Ok(there.ok()),
        }
    }

    /// Goes up from the ring this person has to the newest one, step by step,
    /// in the order in which they came there. Each counts only if a member of
    /// the one right before it made it, so whoever was taken out in one can
    /// make none after it, also for someone who was away meanwhile. Without a
    /// ring, anybody they accepted in this repository can make the first. What
    /// does not read, breaks a rule ([`Ring::check`]) or is from someone else
    /// is passed over: whoever may push can put it there.
    ///
    /// `also` is someone this person accepts right now: their newest ring
    /// counts, whatever this person had before, but for someone who was taken
    /// out only if they say so.
    fn take_ring(
        &self,
        v: &Vault,
        me: &Me,
        tree: &BTreeMap<String, String>,
        also: Option<Accept>,
        found: &mut Absorbed,
    ) -> Result<Option<Kept>> {
        let had = Kept::find(v, &self.id)?;
        let mut mine = had.clone();
        if let Some(k) = &mut mine
            && body_of(tree, k.at).map(String::as_str) != k.newest_id()
        {
            // The host was put back, or this is another one: what stands
            // where says nothing about what this person saw.
            k.at = 0;
        }
        let from = mine.as_ref().map_or(0, |k| k.at);
        self.go_up(v, me, tree, &mut mine, from, found)?;
        if let Some(a) = also {
            let mut theirs = None;
            for p in places(tree).into_iter().rev() {
                if (self.ring_hint(tree, p, me.public)?).is_some_and(|h| h.0 == a.who)
                    && let Some((_, r)) = self.ring_there(tree, p, me)?
                {
                    theirs = Some((p, r));
                    break;
                }
            }
            if let Some((p, r)) = theirs
                && let Some(id) = body_of(tree, p)
                && !mine.as_ref().is_some_and(|k| k.went_along(id))
            {
                let gone = mine.as_ref().and_then(|k| k.taken_out_by(a.who));
                if let Some(by) = gone.filter(|_| !a.again) {
                    found.taken_out_by = Some(by.into());
                } else {
                    let (k, news) = Kept::step(mine, r, a.who, id, p);
                    found.news.extend(news);
                    found.stranger = None;
                    mine = Some(k);
                    self.go_up(v, me, tree, &mut mine, p, found)?;
                }
            }
        }
        if let Some(k) = &mine
            && had.as_ref() != Some(k)
        {
            k.keep(v)?;
        }
        Ok(mine)
    }

    /// [`Repo::take_ring`] from after the place `from`.
    fn go_up(
        &self,
        v: &Vault,
        me: &Me,
        tree: &BTreeMap<String, String>,
        mine: &mut Option<Kept>,
        from: u64,
        found: &mut Absorbed,
    ) -> Result<()> {
        let known = ring::known(v, &self.id)?;
        found.other = None;
        // Before this person's first ring there is nothing they could know of,
        // but for what they are told with it.
        let (mut begun, mut before) = (from > 0, Vec::new());
        for p in places(tree) {
            if p <= from {
                continue;
            }
            let there = self.ring_there(tree, p, me)?;
            match mine {
                _ if there.is_some() => begun = true,
                Some(k) if begun => {
                    let all: Vec<Person> = k.ring.members.values().map(|m| m.key).collect();
                    for (who, by) in self.not_for(tree, p, me, all.into_iter())? {
                        if k.name_of(by).is_some() {
                            k.doubt(who, by);
                        }
                    }
                }
                None => before.push(p),
                Some(_) => {}
            }
            let Some((maker, number)) = self.ring_hint(tree, p, me.public)? else {
                continue;
            };
            let have = mine.as_ref().map_or(0, |k| k.ring.number);
            if mine.is_some() && number > have.saturating_add(ring::WINDOW) {
                continue;
            }
            // Only this person's own key makes one that is from them, and `sc`
            // may have been stopped before it was kept.
            let trusted = maker == me.public
                || match &*mine {
                    Some(k) => k.ring.has(maker),
                    None => known.values().any(|k| *k == maker),
                };
            if !trusted {
                if number >= have && tree.contains_key(&part_of(p, maker)) {
                    found.stranger = Some(maker);
                }
                continue;
            }
            let (Some(id), Some((_, r))) = (body_of(tree, p), there) else {
                continue;
            };
            match mine {
                Some(k) if k.went_along(id) => {}
                Some(k) if number < have => {
                    // Not on top of the one this person goes by. Said only of
                    // what came after that one on the same host.
                    if from > 0 && !k.ring.same(&r) {
                        found.other = Some(maker);
                    }
                }
                // Another one than this person's with the same number: each
                // made it from the one before. Theirs stays.
                Some(k) if number == have => k.beside(&r, maker),
                Some(k) if k.renamed_in(&r) => found.stranger = Some(maker),
                _ => {
                    let first = mine.is_none();
                    let (mut k, news) = Kept::step(mine.take(), r, maker, id, p);
                    if first {
                        let all: Vec<Person> = k.ring.members.values().map(|m| m.key).collect();
                        for p in before.drain(..) {
                            let there = self.not_for(tree, p, me, all.iter().copied())?;
                            k.doubt_before(maker, &there);
                        }
                    }
                    if maker != me.public {
                        found.news.extend(news);
                    }
                    (found.stranger, found.other) = (None, None);
                    *mine = Some(k);
                }
            }
        }
        Ok(())
    }

    /// Whether the shared side has the ring that `kept` ends with, for this
    /// person as for the others, and it has every key they have.
    pub fn has_ring(&self, me: &Me, kept: &Kept) -> Result<bool> {
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        if body_of(&tree, kept.at).map(String::as_str) != kept.newest_id() {
            return Ok(false);
        }
        let there = self.ring_there(&tree, kept.at, me)?;
        Ok(there.is_some_and(|(_, r)| r.same(&kept.ring)))
    }

    /// How the list of `kept` differs from the newest one there, if it did not
    /// come from there: the host was put back to an earlier day, or `kept` is
    /// from another copy of this repository, which has the same id.
    pub fn elsewhere(&self, me: &Me, kept: &Kept) -> Result<Option<Elsewhere>> {
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        if body_of(&tree, kept.at).map(String::as_str) == kept.newest_id() {
            return Ok(None);
        }
        for p in places(&tree).into_iter().rev() {
            if let Some((_, there)) = self.ring_there(&tree, p, me)? {
                let gone = there.not_in(&kept.ring);
                let new = kept.ring.not_in(&there);
                let strange = kept.ring.on_no_word_of(&there);
                let differs = !gone.is_empty() || !new.is_empty();
                return Ok(differs.then_some(Elsewhere { new, gone, strange }));
            }
        }
        Ok(None)
    }

    /// Whether somebody there can open what is sealed with the newest key of
    /// `kept`: a ring for this person has it.
    pub fn has_newest(&self, me: &Me, kept: &Kept) -> Result<bool> {
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        let newest = kept.ring.newest()?.0;
        for p in places(&tree).into_iter().rev() {
            if let Some((_, r)) = self.ring_there(&tree, p, me)?
                && r.keyring()?.contains_key(&newest)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Looks at all places for rings for those that `kept` has and `had` had not
    /// ([`Kept::doubt`]): what was made for them before they were let in.
    pub fn look_back(&self, me: &Me, had: Option<&Kept>, kept: &mut Kept) -> Result<()> {
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        let members = kept.ring.members.values().map(|m| m.key);
        let new: Vec<Person> = members
            .filter(|p| had.is_some_and(|h| !h.ring.has(*p)))
            .collect();
        let mut begun = false;
        for p in places(&tree) {
            if new.is_empty() {
                break;
            } else if self.ring_there(&tree, p, me)?.is_some() {
                begun = true;
            } else if begun {
                for (who, by) in self.not_for(&tree, p, me, new.iter().copied())? {
                    if kept.name_of(by).is_some() {
                        kept.doubt(who, by);
                    }
                }
            }
        }
        Ok(())
    }

    /// For whom among `people` the ring at `place` is, which does not open for
    /// `me`, each with who says to have made it.
    fn not_for(
        &self,
        tree: &BTreeMap<String, String>,
        place: u64,
        me: &Me,
        people: impl Iterator<Item = Person>,
    ) -> Result<Vec<(Person, Person)>> {
        let mut out = Vec::new();
        for who in people.filter(|p| *p != me.public) {
            if let Some((by, _)) = self.ring_hint(tree, place, who)?
                && by != me.public
                && by != who
            {
                out.push((who, by));
            }
        }
        Ok(out)
    }

    /// Who seems to have taken this person out: a member made a newer ring than
    /// theirs, and there is nothing in it for them. A hint: anybody can make
    /// such bytes.
    pub fn left_out_by(&self, v: &Vault) -> Result<Option<String>> {
        let Some(kept) = Kept::find(v, &self.id)? else {
            return Ok(None);
        };
        let me = Me::in_vault(v)?.public;
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        for (p, blob) in under(&tree, "r/") {
            if let Some((place, who)) = ring_at(p)
                && place > kept.at
                && who != "all"
                && !tree.contains_key(&part_of(place, me))
                && let Some(raw) = self.sealed_bytes(blob, ring::HEADER)?
                && let Some((maker, number)) = Ring::peek(&raw)
                && number > kept.ring.number
                && let Some(name) = kept.ring.name_of(maker)
            {
                return Ok(Some(name.into()));
            }
        }
        Ok(None)
    }

    /// Whether somebody seems to have private files here already: there is a
    /// ring that is not plainly rubbish. Whoever makes one is in it.
    pub fn someones_ring(&self) -> Result<bool> {
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        for (p, blob) in under(&tree, "r/") {
            if let Some((n, who)) = ring_at(p)
                && who != "all"
                && let Some(raw) = self.sealed_bytes(blob, ring::HEADER)?
                && let Some((maker, _)) = Ring::peek(&raw)
                && tree.contains_key(&part_of(n, maker))
                && body_of(&tree, n).is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The keys that something there is sealed with, by their id.
    pub fn used_keys(&self) -> Result<HashSet<String>> {
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        let mut out = HashSet::new();
        for (_, blob) in under(&tree, "p/") {
            let from = (BLOB_HEAD.len() + PACK.len()) as u64;
            let (_, id) = self.object_piece(blob, from, KEY_ID)?;
            out.insert(crypto::hex(&id));
        }
        Ok(out)
    }

    /// Opens the encrypted private files here that this vault does not have
    /// yet, as far as this person has the keys, and puts them into the vault.
    pub fn open_sealed(&self, v: &Vault, also: Option<Accept>) -> Result<Absorbed> {
        let mut found = Absorbed::default();
        let tree = self.sealed_tree(self.sealed_tip()?.as_deref())?;
        if tree.is_empty() {
            return Ok(found);
        }
        let me = Me::in_vault(v)?;
        let ring = self.take_ring(v, &me, &tree, also, &mut found)?;
        let mut packs: BTreeMap<&str, Versions> = BTreeMap::new();
        for (p, blob) in under(&tree, "p/") {
            if let Some((token, n, part)) = pack_at(p) {
                let all = packs.entry(token).or_default();
                all.entry(n).or_default().insert(part, blob);
            }
        }
        let names: Vec<String> = packs.keys().map(|t| manifest_name(&self.id, t)).collect();
        let lacking: HashSet<String> = v.missing(names)?.into_iter().collect();
        packs.retain(|t, _| lacking.contains(&manifest_name(&self.id, t)));
        let Some(ring) = ring else {
            found.locked = packs.len();
            return Ok(found);
        };
        let keys = ring.keyring()?;
        let mut checked = self.checked();
        let before = checked.good.len();
        // A commit's files can be in the packs of those before it.
        let mut waiting = Vec::new();
        for (token, versions) in packs {
            let mut lists = Vec::new();
            let mut locked = false;
            // The first that is right counts. Others may have put something
            // else there before it.
            for parts in versions.values() {
                let (list, no_key) = self.open_packs(v, &keys, token, parts, &mut checked.good)?;
                locked |= no_key;
                if let Some(m) = list.filter(|m| m.fits(token)) {
                    let whole = self.all_there(v, &m)?;
                    lists.push(m);
                    if whole {
                        break;
                    }
                }
            }
            waiting.push((token, lists, locked));
        }
        let mut whole = Vec::new();
        'next: for (token, lists, locked) in waiting {
            for m in lists {
                if self.all_there(v, &m)? {
                    let raw =
                        serde_json::to_vec(&m).map_err(|e| RepoError::Corrupt(e.to_string()))?;
                    whole.push((manifest_name(&self.id, token), raw));
                    continue 'next;
                }
            }
            match locked {
                true => found.locked += 1,
                false => found.broken += 1,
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
        if checked.good.len() != before {
            self.keep_checked(&checked)?;
        }
        Ok(found)
    }

    /// Whether the vault has the contents of all these files.
    fn all_there(&self, v: &Vault, m: &PrivateManifest) -> Result<bool> {
        let names = m.files.values().map(|h| blob_name(&self.id, h)).collect();
        Ok(v.missing(names)?.is_empty())
    }

    /// Puts what one version of the packs of a commit holds into the vault.
    /// Returns the commit's private files, if a pack lists them, and whether a
    /// key is lacking for one. A pack that is not what `sc` puts there is
    /// passed over: whoever may push can add one, and the others may have all
    /// there is.
    fn open_packs(
        &self,
        v: &Vault,
        keys: &Keyring,
        token: &str,
        parts: &BTreeMap<u64, &String>,
        good: &mut BTreeSet<String>,
    ) -> Result<(Option<PrivateManifest>, bool)> {
        let mut list = None;
        let mut locked = false;
        for blob in parts.values() {
            match self.open_pack(v, keys, token, blob, good) {
                Ok(Some(m)) => list = list.or(m),
                Ok(None) => locked = true,
                // Or one bad push would keep everybody from pulling.
                Err(e) if is_bad_pack(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok((list, locked))
    }

    /// One of them: the list in it, if it has one. `None`: there is no key.
    #[allow(clippy::type_complexity)]
    fn open_pack(
        &self,
        v: &Vault,
        keys: &Keyring,
        token: &str,
        blob: &str,
        good: &mut BTreeSet<String>,
    ) -> Result<Option<Option<PrivateManifest>>> {
        let Some(pack) = Pack::of(self, blob, token, keys)? else {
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
        let all_new = there
            .iter()
            .all(|b| new.contains(&blob_name(&self.id, &b.0)));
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
        if all_new {
            good.insert(blob.into());
        }
        let salt = head.salt;
        Ok(Some(
            head.files.map(|files| PrivateManifest { files, salt }),
        ))
    }

    /// Puts the private files of the current commit into the folder, if they
    /// could not be read here before. Until then `sc status` says nothing of
    /// them. Returns how many.
    pub fn fill_private(&self, v: &Vault) -> Result<usize> {
        let _lock = self.lock()?;
        self.fill(v)
    }

    pub(super) fn fill(&self, v: &Vault) -> Result<usize> {
        if self.bare || !self.lacks_private()? {
            return Ok(0);
        }
        let Some(id) = self.head()? else {
            return Ok(0);
        };
        let next = match self.snapshot(&id, Some(v)) {
            Err(RepoError::NotShared(..)) => return Ok(0),
            s => s?,
        };
        // Known by name, and still not to be read with this vault.
        let private = next.values().filter(|e| e.class == Class::Private);
        if !self.beyond(private.map(|e| &e.key), Some(v))?.is_empty() {
            return Ok(0);
        }
        let (cur, work) = self.head_and_working()?;
        self.checkout(&cur, &next, &BTreeMap::new(), &work, Some(v))?;
        self.they_came(&id, Some(v))?;
        self.landed(&next)?;
        Ok(next.len() - cur.len())
    }

    /// Stores a public file from what `fill` writes; returns its id.
    fn put_stream(&self, fill: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<String> {
        let dir = self.inner()?.make("objects")?;
        let tmp = temp_name()?;
        let done = (|| {
            let mut to = stream::HashTo {
                out: io::BufWriter::new(dir.create_new(&tmp, false)?),
                hash: blake3::Hasher::new(),
            };
            to.write_all(BLOB_HEAD)?;
            fill(&mut to)?;
            let id = to.hash.finalize().to_hex().to_string();
            let f = to.out.into_inner().map_err(|e| e.into_error())?;
            f.sync_all()?;
            drop(f);
            let shard = dir.make(&id[..2])?;
            dir.rename(&tmp, &shard, &id[2..])?;
            shard.sync()?;
            Ok(id)
        })();
        if done.is_err() {
            let _ = dir.remove_file(&tmp);
        }
        done
    }

    /// The private files of a commit with this token, if this vault has them.
    fn manifest_of(&self, v: &Vault, token: &str) -> Result<Option<PrivateManifest>> {
        let mut raw = Vec::new();
        match v.get(&manifest_name(&self.id, token), &mut raw) {
            Ok(_) => {}
            Err(VaultError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| RepoError::Corrupt(format!("private manifest: {e}")))
    }

    fn checked(&self) -> Checked {
        let raw = read_capped(&self.dir.join(CHECKED), MAX_META);
        let read = raw.ok().and_then(|r| serde_json::from_slice(&r).ok());
        read.unwrap_or_default()
    }

    /// Only once the shared side has what it is about.
    fn keep_checked(&self, c: &Checked) -> Result<()> {
        if self.bare || self.checked() == *c {
            return Ok(());
        }
        let raw = serde_json::to_vec(c).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        self.cache(CHECKED, &raw);
        Ok(())
    }

    /// Notes what the shared side has, now that it took `sent`.
    pub fn note_sent(&self, sent: &Sent) -> Result<()> {
        self.keep_checked(&sent.checked)
    }

    /// Whether `tip` of [`SEALED`] is `old` or goes on from it.
    fn goes_on_from(&self, tip: Option<&str>, old: Option<&str>) -> Result<bool> {
        let Some(old) = old else { return Ok(false) };
        let mut at = tip.map(String::from);
        while let Some(id) = at {
            if id == old {
                return Ok(true);
            }
            at = self.read_commit(&id)?.parents.into_iter().next();
        }
        Ok(false)
    }

    /// `commits` and those before them whose private files must be there for
    /// theirs to open, the oldest first: a pack has only what its commit's
    /// parents did not have. Not those that are known to be `right`, nor what
    /// is before them.
    fn relied_on(&self, commits: &[&String], right: &BTreeSet<String>) -> Result<Vec<String>> {
        let mut seen = HashSet::new();
        let mut q: Vec<String> = commits.iter().map(|c| c.to_string()).collect();
        let mut all = Vec::new();
        while let Some(id) = q.pop() {
            if !seen.insert(id.clone()) {
                continue;
            }
            let c = self.read_commit(&id)?;
            if c.private.as_ref().is_none_or(|t| right.contains(t)) {
                continue;
            }
            q.extend(c.parents);
            all.push((self.generation(&id)?, id));
        }
        all.sort_unstable();
        Ok(all.into_iter().map(|a| a.1).collect())
    }

    /// Whether the version `parts` of the packs of `token` gives whoever has
    /// the `keys` the private files `want`, given those that come with others,
    /// `had`: the list is the same, and all contents are in it and right.
    fn is_right(
        &self,
        keys: &Keyring,
        token: &str,
        want: &PrivateManifest,
        had: &HashSet<String>,
        parts: &BTreeMap<u64, &String>,
        good: &mut BTreeSet<String>,
    ) -> Result<bool> {
        let mut lacking: HashSet<&String> = want.files.values().collect();
        lacking.retain(|h| !had.contains(*h));
        let mut listed = false;
        for (n, blob) in parts {
            let Some(pack) = Pack::of(self, blob, token, keys)? else {
                return Ok(false);
            };
            let (head, mut at) = pack.head()?;
            if *n == 0 {
                let there = PrivateManifest {
                    files: head.files.unwrap_or_default(),
                    salt: head.salt,
                };
                listed = there.files == want.files && there.fits(token);
            }
            for (h, len) in head.blobs {
                if !good.contains(*blob) {
                    let mut hash = blake3::Hasher::new();
                    let n = io::copy(&mut pack.at(at).take(len), &mut hash)?;
                    if n != len || hash.finalize().to_hex().as_str() != h {
                        return Ok(false);
                    }
                }
                at += len;
                lacking.remove(&h);
            }
            good.insert((*blob).clone());
        }
        Ok(listed && lacking.is_empty())
    }

    /// Stores one pack: `head`, and the contents it names.
    fn put_pack(&self, v: &Vault, key: &(String, Key), token: &str, head: &Head) -> Result<String> {
        let raw = serde_json::to_vec(head).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        let n = u32::try_from(raw.len())
            .ok()
            .filter(|n| u64::from(*n) <= MAX_META)
            .ok_or_else(|| RepoError::Usage("too many private files".into()))?;
        self.put_stream(|out| {
            let mut to = Sealer::new(out, key, &self.id, token)?;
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
        })
    }

    /// Encrypts the private files of `commits` and, if it is `new`, the `ring`,
    /// and adds them to what the shared side has. What stands there for one of
    /// them already is looked at first, also for those before them and for
    /// `look`: whoever may push can be first with something else, and then a
    /// right version goes beside it.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        &self,
        v: &Vault,
        me: &Me,
        (ring, new): (&Ring, bool),
        commits: &[String],
        look: &[String],
        by: &By,
    ) -> Result<Sent> {
        let tip = self.sealed_tip()?;
        let mut tree = self.sealed_tree(tip.as_deref())?;
        let before = tree.len();
        let mut sent = Sent {
            tip: None,
            ring: None,
            again: 0,
            lost: 0,
            checked: self.checked(),
        };
        if !self.goes_on_from(tip.as_deref(), sent.checked.tip.as_deref())? {
            sent.checked.right.clear();
        }
        sent.checked.tip = tip.clone();
        if new {
            let last = places(&tree).pop_last().unwrap_or(0);
            let place = last.checked_add(1).ok_or_else(|| {
                RepoError::Usage(
                    "the host has a list of who can read the private files at the last place there is: nothing was changed".into(),
                )
            })?;
            let sealed = ring.seal(me)?;
            let id = self.put_stream(|out| Ok(out.write_all(&sealed.all)?))?;
            tree.insert(format!("r/{place}/all"), id.clone());
            for (who, head) in sealed.each {
                let id = self.put_stream(|out| Ok(out.write_all(&head)?))?;
                tree.insert(part_of(place, who), id);
            }
            // As everybody will read it.
            if !(self.ring_there(&tree, place, me)?).is_some_and(|(_, r)| r == *ring) {
                return Err(RepoError::Usage(
                    "the new list of who can read the private files does not read: nothing was changed".into(),
                ));
            }
            sent.ring = Some((id, place));
        }
        let key = ring.newest()?;
        let keys = ring.keyring()?;
        let all: Vec<&String> = commits.iter().chain(look).collect();
        for id in self.relied_on(&all, &sent.checked.right)? {
            let c = self.read_commit(&id)?;
            let Some(token) = c.private.filter(|t| is_token(t)) else {
                continue;
            };
            let Checked { right, good, .. } = &mut sent.checked;
            if right.contains(&token) {
                continue;
            }
            let there = versions(&tree, &token);
            let Some(m) = self.manifest_of(v, &token)? else {
                if there.is_empty() {
                    let part = self.put_pack(v, &key, &token, &Head::default())?;
                    tree.insert(format!("{}0/0", pack_dir(&token)), part);
                    sent.lost += 1;
                }
                continue;
            };
            let mut had = HashSet::new();
            for p in &c.parents {
                if let Some(t) = self.read_commit(p)?.private
                    && right.contains(&t)
                    && let Some(m) = self.manifest_of(v, &t)?
                {
                    had.extend(m.files.into_values());
                }
            }
            let mut is_there = false;
            for parts in there.values() {
                is_there = match self.is_right(&keys, &token, &m, &had, parts, good) {
                    Err(e) if is_bad_pack(&e) => false,
                    r => r?,
                };
                if is_there {
                    break;
                }
            }
            if is_there {
                right.insert(token);
                continue;
            }
            sent.again += usize::from(!there.is_empty());
            let n = there
                .last_key_value()
                .map_or(0, |(n, _)| n.saturating_add(1));
            let need: BTreeSet<String> = m.files.values().cloned().collect();
            let mut need = need.into_iter().filter(|h| !had.contains(h)).peekable();
            let mut list = Some(m);
            let mut part = 0;
            while list.is_some() || need.peek().is_some() {
                let list = list.take().map(|m| (m.files, m.salt));
                let (files, salt) = list.unzip();
                let mut head = Head {
                    files,
                    salt: salt.flatten(),
                    blobs: Vec::new(),
                };
                let mut size = 0;
                while let Some(h) = need.next_if(|_| size < PART) {
                    let len = v.len_of(&blob_name(&self.id, &h))?;
                    size += len;
                    head.blobs.push((h, len));
                }
                let id = self.put_pack(v, &key, &token, &head)?;
                good.insert(id.clone());
                tree.insert(format!("{}{n}/{part}", pack_dir(&token)), id);
                part += 1;
            }
            right.insert(token);
        }
        if tree.len() == before {
            self.keep_checked(&sent.checked)?;
            return Ok(sent);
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
            replaces_private: false,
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
        let to = Cleared::sealed(&refs, Some(&id), Way::Seal);
        self.move_branch(&mut refs, to, by)?;
        sent.checked.tip = Some(id.clone());
        sent.tip = Some(id);
        Ok(sent)
    }

    /// The rule of the shared side for [`SEALED`], in place of all others:
    /// one line of commits, each of which only adds encrypted files where they
    /// belong. A version of a commit's packs and a ring each come all at once
    /// and right after the ones there, and a ring has an end. Whoever may push
    /// can add rubbish there, but take nothing away and hide nothing readable.
    /// An agent changes nothing about who can read. (`self` has the objects.)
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
            // `sc` sends one. Each is held against all that is there.
            if line.len() > MOST_AT_ONCE {
                return Err(no("takes a few commits at a time"));
            }
        }
        let mut before = self.sealed_tree(old)?;
        let mut blobs: HashSet<String> = before.values().cloned().collect();
        for tree in line.into_iter().rev() {
            let now = self.read_tree(&tree)?;
            if before.iter().any(|(p, b)| now.get(p) != Some(b)) {
                return Err(no("only ever grows"));
            }
            let new = || now.iter().filter(|(p, _)| !before.contains_key(*p));
            let rings: BTreeSet<u64> = new().filter_map(|(p, _)| Some(ring_at(p)?.0)).collect();
            if by.agent.is_some() && !rings.is_empty() {
                return Err(RepoError::Governance(
                    "who can read the private files is a person's decision, not an agent's: a person sends the first private file, shares and removes".into(),
                ));
            }
            let last = places(&before).pop_last().unwrap_or(0);
            let next = (1..=rings.len() as u64).map(|n| last.checked_add(n));
            if !rings.iter().map(|n| Some(*n)).eq(next) {
                return Err(no(
                    "takes a ring only as a whole, right after the ones there",
                ));
            }
            for n in rings {
                let parts = under(&now, &format!("r/{n}/")).count();
                if body_of(&now, n).is_none() || !(2..=ring::MAX_MEMBERS + 1).contains(&parts) {
                    return Err(no("takes a ring only with its list, for its members"));
                }
            }
            let mut packs: BTreeMap<&str, BTreeSet<(u64, u64)>> = BTreeMap::new();
            for (p, blob) in new() {
                // What is encrypted is never twice the same. A directory that
                // stands in many places would be a million files, the most a
                // commit may have, in a push of nothing.
                if !blobs.insert(blob.clone()) {
                    return Err(no("holds no file twice"));
                }
                let (begins, sizes): (&[u8], _) = if let Some((token, n, part)) = pack_at(p) {
                    packs.entry(token).or_default().insert((n, part));
                    (PACK, PACK.len()..=usize::MAX)
                } else if let Some((_, "all")) = ring_at(p) {
                    (RING, ring::MIN_BODY..=ring::MAX_BODY)
                } else if let Some((_, who)) = ring_at(p)
                    && who.len() == 16
                    && who.bytes().all(|b| b"0123456789abcdef".contains(&b))
                {
                    (RING, ring::HEADER..=ring::HEADER)
                } else if p == policy::POLICY_FILE {
                    (VISIBILITY.as_bytes(), VISIBILITY.len()..=VISIBILITY.len())
                } else {
                    return Err(no(&format!("has no place for {p:?}")));
                };
                let want = [BLOB_HEAD, begins].concat();
                let (len, start) = self.object_piece(blob, 0, want.len())?;
                let len = usize::try_from(len).unwrap_or(usize::MAX);
                if start != want || !sizes.contains(&len.saturating_sub(BLOB_HEAD.len())) {
                    return Err(no("holds nothing that is not encrypted"));
                }
            }
            for (token, new) in packs {
                let there = versions(&before, token);
                let mut next = there.last_key_value().map_or(0, |(n, _)| n + 1);
                let mut part = 0;
                for at in new {
                    if at == (next + 1, 0) && part > 0 {
                        (next, part) = at;
                    }
                    if at != (next, part) {
                        return Err(no(
                            "takes the private files of a commit whole, after the ones there",
                        ));
                    }
                    part += 1;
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
    use crate::ring::Choice;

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

    type Changed = std::result::Result<Ring, RingError>;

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

        fn tree(&self) -> BTreeMap<String, String> {
            self.r
                .sealed_tree(self.r.sealed_tip().unwrap().as_deref())
                .unwrap()
        }

        /// A commit on the encrypted branch with these files.
        fn put_tree(&self, tree: &BTreeMap<String, String>) -> String {
            let tip = self.r.sealed_tip().unwrap();
            let mut batch = Vec::new();
            let commit = Commit {
                format: FORMAT,
                parents: tip.into_iter().collect(),
                tree: self.r.write_tree(tree, &mut batch).unwrap(),
                private: None,
                replaces_private: false,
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
            self.at(Some(&id));
            id
        }

        fn at(&self, id: Option<&str>) {
            let mut refs = self.r.read_refs().unwrap();
            let to = Cleared::sealed(&refs, id, Way::Seal);
            self.r.move_branch(&mut refs, to, &self.by).unwrap();
        }

        /// What anybody who may push can do: `more` beside what is there.
        fn put(&self, more: &[(String, Vec<u8>)]) -> String {
            let mut tree = self.tree();
            for (p, b) in more {
                let id = self.r.put_stream(|o| Ok(o.write_all(b)?)).unwrap();
                tree.insert(p.clone(), id);
            }
            self.put_tree(&tree)
        }

        /// Sends `ring`, or none, and `commits` on top of what `host` has, as
        /// the shared side takes it.
        fn send(&self, host: &Someone, ring: Option<&Ring>, commits: &[String]) -> Result<Sent> {
            self.r.take_sealed(Some(&host.r), &self.by).unwrap();
            let old = host.r.sealed_tip().unwrap();
            let own = self.kept().map(|k| k.ring);
            let with = (ring.or(own.as_ref()).unwrap(), ring.is_some());
            let sent = (self.r).seal(&self.v, &self.me, with, commits, &[], &self.by)?;
            if let Some(tip) = &sent.tip {
                self.r.check_sealed(old.as_deref(), tip, &self.by)?;
                host.r.take_sealed(Some(&self.r), &self.by)?;
                self.r.note_sent(&sent)?;
            }
            Ok(sent)
        }

        /// Changes who can read, all the way.
        fn change(&self, host: &Someone, f: impl Fn(&Kept, &Me) -> Changed) -> u64 {
            let ring = f(&self.kept().unwrap(), &self.me).unwrap();
            let (id, place) = self.send(host, Some(&ring), &[]).unwrap().ring.unwrap();
            let had = self.kept();
            let mut k = Kept::step(had.clone(), ring, self.me.public, &id, place).0;
            self.r.look_back(&self.me, had.as_ref(), &mut k).unwrap();
            k.keep(&self.v).unwrap();
            place
        }

        fn lets_in(&self, host: &Someone, who: &Someone) {
            self.change(host, |k, me| {
                k.with(me, &who.name(), who.me.public, &Choice::default())
            });
        }

        fn takes_out(&self, host: &Someone, who: &Someone) {
            let choice = Choice {
                keep: Vec::new(),
                with_theirs: true,
                instead_of: None,
            };
            self.change(host, |k, me| k.without(me, &who.name(), &choice));
        }

        fn take(&self, host: &Someone, also: Option<Accept>) -> Absorbed {
            self.r.take_sealed(Some(&host.r), &self.by).unwrap();
            self.r.open_sealed(&self.v, also).unwrap()
        }

        fn kept(&self) -> Option<Kept> {
            Kept::find(&self.v, self.r.id()).unwrap()
        }

        /// Who may go by another list, and who made it.
        fn doubts(&self) -> Vec<String> {
            let all = self.kept().unwrap().doubts(self.me.public);
            all.into_iter()
                .map(|(n, by)| format!("{n} by {by}"))
                .collect()
        }

        fn name(&self) -> String {
            self.by.person.clone().unwrap()
        }

        fn who(&self) -> String {
            let r = self.kept().expect("a ring").ring;
            let names: Vec<&str> = r.members.keys().map(String::as_str).collect();
            format!("{} {}", r.number, names.join(" "))
        }

        fn trusts(&self, who: &Someone) {
            ring::trust(&self.v, self.r.id(), &who.name(), who.me.public).unwrap();
        }

        fn token(&self, c: &str) -> String {
            self.r.read_commit(c).unwrap().private.unwrap()
        }

        /// The stored bytes of a file of the encrypted branch.
        fn raw(&self, path: &str) -> Vec<u8> {
            let blob = &self.tree()[path];
            let (len, _) = self.r.object_piece(blob, 0, 0).unwrap();
            let from = BLOB_HEAD.len();
            let len = len as usize - from;
            self.r.object_piece(blob, from as u64, len).unwrap().1
        }
    }

    fn accept(who: &Someone) -> Option<Accept> {
        Some(Accept {
            who: who.me.public,
            again: false,
        })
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

    /// `host` has the ring of ada, bob and eve, who all have it.
    fn three() -> [Someone; 4] {
        let ada = someone("ada", None);
        let id = ada.r.id().to_string();
        let [bob, eve, host] = ["bob", "eve", "host"].map(|n| someone(n, Some(&id)));
        begin(&ada, &host);
        for p in [&bob, &eve] {
            p.trusts(&ada);
            ada.lets_in(&host, p);
        }
        for p in [&bob, &eve] {
            p.take(&host, None);
            assert_eq!(p.who(), "3 ada bob eve");
        }
        [ada, bob, eve, host]
    }

    fn begin(who: &Someone, host: &Someone) {
        let ring = Ring::first(who.r.id(), &who.name(), &who.me).unwrap();
        let (id, place) = who.send(host, Some(&ring), &[]).unwrap().ring.unwrap();
        let k = Kept::step(None, ring, who.me.public, &id, place).0;
        k.keep(&who.v).unwrap();
    }

    /// ada with one private commit on `host`, for bob as well, who knows her
    /// and took nothing yet.
    fn two(files: &[(&str, &[u8])]) -> ([Someone; 3], String) {
        let ada = someone("ada", None);
        let id = ada.r.id().to_string();
        let [bob, host] = ["bob", "host"].map(|n| someone(n, Some(&id)));
        begin(&ada, &host);
        ada.lets_in(&host, &bob);
        bob.trusts(&ada);
        let c = ada.commit(files);
        ada.send(&host, None, std::slice::from_ref(&c)).unwrap();
        ([ada, bob, host], c)
    }

    #[test]
    fn t355_large_and_many_private_files_arrive_whole() {
        // More than one part, more than one chunk, exactly one chunk, none.
        let sizes = [2 << 20, 2 << 20, 5 << 20, CHUNK_SIZE, CHUNK_SIZE - 1, 1, 0];
        let files: Vec<(String, Vec<u8>)> = sizes
            .iter()
            .enumerate()
            .map(|(i, n)| (format!("p/{i}"), noise(i as u8, *n)))
            .collect();
        let files: Vec<(&str, &[u8])> = files.iter().map(|(p, b)| (&p[..], &b[..])).collect();
        let ([ada, bob, host], c) = two(&files);
        let parts = under(&host.tree(), "p/").count();
        assert!((2..=4).contains(&parts), "{parts}");
        let found = bob.take(&host, None);
        assert_eq!((found.opened, found.locked, found.broken), (1, 0, 0));
        assert!(files.iter().all(|(_, b)| bob.has(&content_hash(b))));
        // Again there is nothing to do, on either side.
        assert_eq!(bob.take(&host, None).opened, 0);
        let again = ada.send(&host, None, std::slice::from_ref(&c)).unwrap();
        assert!(again.tip.is_none() && again.again == 0);
        // Nor for one who has to look at all of it, because this copy never
        // sent anything.
        fs::remove_file(ada.r.dir.join(CHECKED)).unwrap();
        let again = ada.send(&host, None, &[c]).unwrap();
        assert!(again.tip.is_none() && again.again == 0);
        // The next commit brings only what is new.
        let c2 = ada.commit(&[("p/new", b"new")]);
        ada.send(&host, None, std::slice::from_ref(&c2)).unwrap();
        let tree = host.tree();
        let dir = pack_dir(&ada.token(&c2));
        let new: Vec<u64> = under(&tree, &dir)
            .map(|(_, b)| host.r.object_piece(b, 0, 1).unwrap().0)
            .collect();
        assert!(new.len() == 1 && new[0] < 4096, "{new:?}");
    }

    /// What anybody who may push can do to the packs: everything of them that
    /// is not as it was is noticed, and keeps nobody from the rest.
    #[test]
    fn t356_a_changed_pack_opens_for_nobody_and_stops_nothing_else() {
        let big = noise(1, 3 * CHUNK_SIZE);
        let ([ada, bob, host], c) = two(&[("p/a", &big), ("p/b", b"small")]);
        let good = ada.commit(&[("p/good", b"good")]);
        ada.send(&host, None, std::slice::from_ref(&good)).unwrap();
        bob.take(&host, None);
        let ring = bob.kept().unwrap();
        let keys = ring.keyring().unwrap();
        let at = format!("{}0/0", pack_dir(&ada.token(&c)));
        let raw = host.raw(&at);
        let chunk = |n: usize| PACK_HEAD + n * SEALED_CHUNK as usize;
        let mut swapped = raw.clone();
        let (one, two) = swapped[chunk(0)..].split_at_mut(SEALED_CHUNK as usize);
        one.swap_with_slice(&mut two[..SEALED_CHUNK as usize]);
        let flip = |i: usize| {
            let mut b = raw.clone();
            b[i] ^= 1;
            b
        };
        // As such, before what is in them is looked at.
        let read = |b: &[u8], t: &str| {
            let id = bob.r.put_stream(|o| Ok(o.write_all(b)?)).unwrap();
            Pack::of(&bob.r, &id, t, &keys).unwrap().unwrap().chunk(0)
        };
        let right = ada.token(&c);
        assert!(read(&raw, &right).is_ok());
        assert!(read(&raw, &ada.token(&good)).is_err() && read(&swapped, &right).is_err());
        let other = host.raw(&format!("{}0/0", pack_dir(&ada.token(&good))));
        let bad: Vec<(&str, Vec<u8>)> = vec![
            ("salt", flip(PACK.len() + KEY_ID)),
            ("first chunk", flip(chunk(0) + 40)),
            ("last byte", flip(raw.len() - 1)),
            ("cut in a chunk", raw[..chunk(1) + 9].to_vec()),
            ("cut between chunks", raw[..chunk(2)].to_vec()),
            ("nothing after the head", raw[..chunk(0)].to_vec()),
            ("cut in the head", raw[..chunk(0) - 1].to_vec()),
            ("something behind", [&raw[..], b"x"].concat()),
            ("order", swapped),
            ("another commit's", other),
            ("rubbish", [PACK, &[7; 99]].concat()),
        ];
        for (what, b) in bad {
            // Another computer with bob's key and ring, and nothing else.
            let new = Someone {
                r: Repo::new_clone(&bob._d.path().join(what), ada.r.id(), "main", "x").unwrap(),
                ..someone("bob", Some(ada.r.id()))
            };
            ring.keep(&new.v).unwrap();
            new.r.take_sealed(Some(&host.r), &new.by).unwrap();
            new.put(&[(at.clone(), b)]);
            let found = new.r.open_sealed(&new.v, None).unwrap();
            // "good" has "b" and "a" from the commit before, so it needs that.
            assert_eq!(found.opened, 0, "{what}");
            assert_eq!(found.locked + found.broken, 2, "{what}: {found:?}");
            assert!(new.has(&content_hash(b"good")), "{what}");
            let manifest = manifest_name(new.r.id(), &right);
            assert!(!new.v.contains(&manifest).unwrap(), "{what}");
            // Put right, it is all there.
            let found = new.take(&host, None);
            assert_eq!((found.opened, found.broken), (2, 0), "{what}");
        }
    }

    /// The shared side takes additions to the branch and nothing else.
    #[test]
    fn t357_the_shared_side_keeps_what_is_there_and_takes_only_encrypted_files() {
        let ([ada, _, host], _) = two(&[("p/a", b"a")]);
        let (r, by) = (&ada.r, &ada.by);
        let old = host.r.sealed_tip().unwrap().unwrap();
        r.check_sealed(None, &old, by).unwrap();
        r.check_sealed(Some(&old), &old, by).unwrap();
        let c2 = ada.commit(&[("p/b", b"b")]);
        let next = ada.send(&host, None, &[c2]).unwrap().tip.unwrap();
        assert!(matches!(
            r.check_sealed(Some(&next), &old, by),
            Err(RepoError::Behind(_))
        ));
        let tree = r.sealed_tree(Some(&old)).unwrap();
        let blob = |b: &[u8]| r.put_stream(|o| Ok(o.write_all(b)?)).unwrap();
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
        let who = "0123456789abcdef";
        let pack = blob(&[PACK, &[1; 60]].concat());
        let sized = |n: usize| blob(&[RING, &vec![1; n - RING.len()]].concat());
        let (all, part) = (sized(ring::MIN_BODY), sized(ring::HEADER));
        // Nothing encrypted is twice the same, so each has an end of its own.
        let own = |id: &str, n: usize| {
            let (len, _) = r.object_piece(id, 0, 0).unwrap();
            let from = BLOB_HEAD.len();
            let mut raw = r.object_piece(id, from as u64, len as usize).unwrap().1;
            let at = raw.len() - 8;
            raw[at..].copy_from_slice(&n.to_be_bytes());
            blob(&raw)
        };
        let twice = |files: &[(&str, &str)]| {
            make(
                &|m| m.extend(files.iter().map(|(p, b)| (p.to_string(), b.to_string()))),
                &|_| {},
            )
        };
        let put = |files: &[(&str, &str)]| {
            let each: Vec<String> = (0..).zip(files).map(|(n, (_, b))| own(b, n)).collect();
            let files: Vec<(&str, &str)> = files
                .iter()
                .zip(&each)
                .map(|((p, _), b)| (*p, &b[..]))
                .collect();
            twice(&files)
        };
        // The two rings of ada and bob are there.
        let ring = |n: &str| [format!("r/{n}/all"), format!("r/{n}/{who}")];
        let whole = |n: &str, all: &str, part: &str| {
            let [a, w] = ring(n);
            put(&[(&a, all), (&w, part)])
        };
        put(&[(&format!("p/01/{t}/0/0"), &pack)]).unwrap();
        whole("3", &all, &part).unwrap();
        let [a3, w3] = ring("3");
        let [a4, w4] = ring("4");
        put(&[(&a3, &all), (&w3, &part), (&a4, &all), (&w4, &part)]).unwrap();
        let no = |what: &str, r: Result<()>| {
            assert!(matches!(r, Err(RepoError::Usage(_))), "{what}: {r:?}");
        };
        let p = |rest: &str| format!("p/01/{t}/{rest}");
        no("readable", put(&[(&p("0/0"), &blob(b"a readable secret"))]));
        no("a ring as a pack", put(&[(&p("0/0"), &all)]));
        no("a pack as a ring", whole("3", &pack, &part));
        no("a pack for a member", whole("3", &all, &pack));
        for n in [
            "1",
            "2",
            "4",
            "5",
            "4294967299",
            "18446744073709551615",
            "0",
            "03",
        ] {
            no(n, whole(n, &all, &part));
        }
        no("a ring without its list", put(&[(&w3, &part)]));
        // One directory in many places would be a million files for nothing.
        let one = (own(&all, 1), own(&all, 2), own(&part, 1));
        let two = |last: &str| twice(&[(&a3, &one.0), (&w3, &one.2), (&a4, &one.1), (&w4, last)]);
        two(&own(&part, 2)).unwrap();
        no("the same for two", two(&one.2));
        let there = &tree[&format!("r/1/{}", ada.me.public.short())];
        no("one that is there", twice(&[(&a3, &one.0), (&w3, there)]));
        no("a ring for nobody", put(&[(&a3, &all)]));
        for (what, all, part) in [
            ("too short", sized(ring::MIN_BODY - 1), part.clone()),
            ("too long", sized(ring::MAX_BODY + 1), part.clone()),
            ("a part too short", all.clone(), sized(ring::HEADER - 1)),
            ("a part too long", all.clone(), sized(ring::HEADER + 1)),
        ] {
            no(what, whole("3", &all, &part));
        }
        whole("3", &sized(ring::MAX_BODY), &part).unwrap();
        let mut many: Vec<(String, String)> = vec![(a3.clone(), all.clone())];
        many.extend((0..=ring::MAX_MEMBERS).map(|n| (format!("r/3/{n:016x}"), part.clone())));
        let many: Vec<(&str, &str)> = many.iter().map(|(p, b)| (&p[..], &b[..])).collect();
        no("too many", put(&many));
        put(&many[1..]).unwrap_err();
        put(&many[..many.len() - 1]).unwrap();
        for path in [
            "x",
            "p/x",
            &format!("p/02/{t}/0/0"),
            &p("0"),
            &p("0/00"),
            &p("0/99999"),
            &p("0/0/x"),
            &p("1/0"),
            &p("0/1"),
            "p/Ab/AbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAb/0/0",
            "p/zz/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz/0/0",
            "r/3/short",
            "r/3/0123456789ABCDEF",
        ] {
            no(path, put(&[(path, &pack)]));
        }
        no(
            "a part left out",
            put(&[(&p("0/0"), &pack), (&p("0/2"), &pack)]),
        );
        no(
            "a version left out",
            put(&[(&p("0/0"), &pack), (&p("2/0"), &pack)]),
        );
        put(&[(&p("0/0"), &pack), (&p("0/1"), &pack), (&p("1/0"), &pack)]).unwrap();
        // Beside a version that is there, and after it.
        let some = tree.keys().find(|p| p.starts_with("p/")).unwrap().clone();
        let dir = some.strip_suffix("0/0").unwrap();
        no("beside", put(&[(&format!("{dir}0/1"), &pack)]));
        no("far after", put(&[(&format!("{dir}2/0"), &pack)]));
        put(&[(&format!("{dir}1/0"), &pack)]).unwrap();
        no("changed", put(&[(&some, &pack)]));
        no(
            "its rules",
            put(&[(policy::POLICY_FILE, &blob(b"private **\n"))]),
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
        // Many commits at once, each of which is held against all there is.
        let mut batch = Vec::new();
        let (mut line, mut last) = (r.read_commit(&old).unwrap(), old.clone());
        for n in 1..=MOST_AT_ONCE + 1 {
            (line.parents, line.time) = (vec![last], line.time + 1);
            let full = framed("commit", &serde_json::to_vec(&line).unwrap());
            last = crypto::hex(&crypto::public_id(&full));
            batch.push((last.clone(), full));
            r.write_in_order(&batch).unwrap();
            let got = r.check_sealed(Some(&old), &last, by);
            assert_eq!(got.is_ok(), n <= MOST_AT_ONCE, "{n}: {got:?}");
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
            salt: None,
            blobs: blobs
                .iter()
                .map(|(h, b)| (own(h), b.len() as u64))
                .collect(),
        };
        pack_of(ring, repo, token, &head, blobs)
    }

    fn pack_of(
        ring: &Ring,
        repo: &str,
        token: &str,
        head: &Head,
        blobs: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let raw = serde_json::to_vec(head).unwrap();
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

    /// Eve is taken out while bob is away. The ring she makes then is the
    /// newest, and bob still has the old one, with her in it.
    #[test]
    fn t370_who_was_taken_out_makes_no_ring_that_counts() {
        let [ada, bob, eve, host] = three();
        ada.takes_out(&host, &eve);
        eve.take(&host, None);
        assert_eq!(eve.who(), "3 ada bob eve");
        let mallory = someone("mallory", None);
        eve.lets_in(&host, &mallory);
        eve.change(&host, |k, _| k.again());
        eve.change(&host, |k, _| k.again());

        // Not even when bob accepts her once more, not knowing, however often.
        for (p, also) in [
            (&ada, None),
            (&bob, accept(&eve)),
            (&bob, accept(&eve)),
            (&bob, None),
        ] {
            let found = p.take(&host, also);
            assert_eq!(p.who(), "4 ada bob");
            assert_eq!(found.taken_out_by, also.map(|_| "ada".into()));
        }
        // Whoever comes after all of it goes on from the one that counts.
        bob.change(&host, |k, _| k.again());
        ada.take(&host, None);
        assert_eq!(ada.who(), "5 ada bob");
        let (old, new) = (eve.kept().unwrap(), ada.kept().unwrap());
        let newest = new.ring.newest().unwrap().0;
        assert!(!old.keyring().unwrap().contains_key(&newest));
        // He can say that she was right after all.
        let again = Accept {
            who: eve.me.public,
            again: true,
        };
        let found = bob.take(&host, Some(again));
        assert_eq!(bob.who(), "6 ada bob eve mallory");
        assert_eq!(found.news, ["eve let eve, mallory in"]);
    }

    /// Accepted once, for the first ring, is not a member for ever (M6).
    #[test]
    fn t370_who_was_accepted_once_makes_no_ring_after_one_without_them() {
        let [ada, bob, eve, host] = three();
        // Bob had accepted eve too, before any ring.
        bob.trusts(&eve);
        ada.takes_out(&host, &eve);
        bob.take(&host, None);
        assert_eq!(bob.who(), "4 ada bob");
        eve.change(&host, |k, _| k.again());
        eve.change(&host, |k, _| k.again());
        let found = bob.take(&host, None);
        assert_eq!(
            (bob.who(), found.stranger),
            ("4 ada bob".into(), Some(eve.me.public))
        );
        // For one who has no ring, she is one of those who can make the first.
        let new = someone("bob", Some(ada.r.id()));
        assert!(new.kept().is_none());
    }

    /// Bob is away while others come, let in others, and go.
    #[test]
    fn t370_someone_away_for_many_rings_goes_up_step_by_step() {
        let [ada, bob, eve, host] = three();
        let id = ada.r.id().to_string();
        let mut last = ada;
        for n in 0..6 {
            // Each new one is let in by the one before, who then goes.
            let next = someone(&format!("new{n}"), Some(&id));
            next.trusts(&last);
            last.lets_in(&host, &next);
            next.take(&host, None);
            let gone = last.name();
            next.change(&host, |k, me| {
                let keep = k.ring.members.keys().filter(|n| **n != gone).cloned();
                let choice = Choice {
                    keep: keep.collect(),
                    with_theirs: false,
                    instead_of: None,
                };
                k.without(me, &gone, &choice)
            });
            last = next;
        }
        let c = last.commit(&[("p/x", b"x")]);
        last.send(&host, None, &[c]).unwrap();
        for p in [&bob, &eve] {
            let found = p.take(&host, None);
            assert_eq!((found.opened, found.locked), (1, 0));
            assert_eq!(p.who(), "15 bob eve new5");
            assert_eq!(found.news.len(), 3 * 6, "{:?}", found.news);
        }
    }

    /// The host was put back to an older state, and bob had not seen what ada
    /// did after it: both go on, with the same number.
    #[test]
    fn t372_after_an_older_backup_two_rings_with_one_number_become_one() {
        let [ada, bob, eve, host] = three();
        let backup = host.r.sealed_tip().unwrap();
        ada.takes_out(&host, &eve);
        let hers = ada.kept().unwrap();
        host.at(backup.as_deref());
        let cy = someone("cy", Some(ada.r.id()));
        // With a key of its own, which nobody else has.
        bob.change(&host, |k, me| {
            let mut r = k.without(me, "eve", &Choice::default())?;
            r.members.insert(
                "cy".into(),
                ring::Member {
                    key: cy.me.public,
                    by: BTreeSet::from([me.public]),
                },
            );
            Ok(r)
        });
        assert_eq!(bob.who(), "4 ada bob cy");
        let c = bob.commit(&[("p/b", b"bob's")]);
        bob.send(&host, None, &[c]).unwrap();
        // Ada keeps hers: who was taken out stays out.
        let found = ada.take(&host, None);
        assert_eq!((found.opened, ada.who()), (1, "4 ada bob".to_string()));
        let mine = ada.kept().unwrap();
        assert_eq!(mine.ring.newest().unwrap().0, hers.ring.newest().unwrap().0);
        // The host does not have it, and says so.
        assert!(!ada.r.has_ring(&ada.me, &mine).unwrap());
        ada.change(&host, |k, _| k.again());
        let c = ada.commit(&[("p/a", b"ada's")]);
        ada.send(&host, None, &[c]).unwrap();
        assert!(ada.r.has_ring(&ada.me, &ada.kept().unwrap()).unwrap());
        let found = bob.take(&host, None);
        assert_eq!((found.opened, bob.who()), (1, "5 ada bob".to_string()));
        assert!(bob.has(&content_hash(b"ada's")));
        let found = eve.take(&host, None);
        assert!(found.locked == 2 && !eve.has(&content_hash(b"ada's")));
    }

    /// A key only one side has is not lost when the other's newer ring comes.
    #[test]
    fn t372_a_newer_ring_takes_no_key_away() {
        let [ada, bob, eve, host] = three();
        let backup = host.r.sealed_tip().unwrap();
        ada.takes_out(&host, &eve);
        let hers = ada.kept().unwrap().ring.newest().unwrap().0;
        host.at(backup.as_deref());
        for _ in 0..2 {
            bob.change(&host, |k, _| k.again());
        }
        ada.take(&host, None);
        let now = ada.kept().unwrap();
        assert_eq!(now.ring.number, 5);
        assert!(now.ring.keyring().unwrap().contains_key(&hers));
        assert!(!ada.r.has_ring(&ada.me, &now).unwrap());
    }

    /// Whatever stands on the host, a person counts from the ring they have:
    /// places can be used up, numbers cannot (M1).
    #[test]
    fn t383_rubbish_takes_places_and_no_numbers() {
        let [ada, bob, eve, host] = three();
        let old = host.r.sealed_tip().unwrap();
        // Someone without a key puts rings there that say any number, from
        // anybody, for everybody.
        let mut place = 3;
        let far = u64::MAX;
        for number in [4, 1 << 32, 1 << 40, far - 1, far] {
            place += 1;
            let mut files = vec![(
                format!("r/{place}/all"),
                [RING, &[place as u8; 999]].concat(),
            )];
            for (n, p) in (1..).zip([&ada, &bob, &eve]) {
                let maker = &host.raw(&part_of(3, ada.me.public))[RING.len()..RING.len() + 32];
                let head = [RING, maker, &u64::to_be_bytes(number), &[9 * n; 80]].concat();
                assert_eq!(Ring::peek(&head).unwrap().1, number);
                files.push((part_of(place, p.me.public), head));
            }
            host.put(&files);
        }
        let tip = host.r.sealed_tip().unwrap().unwrap();
        host.r.check_sealed(old.as_deref(), &tip, &host.by).unwrap();
        ada.takes_out(&host, &eve);
        for p in [&ada, &bob] {
            p.take(&host, None);
            assert_eq!(p.who(), "4 ada bob");
        }
        // A member who makes one with a number far ahead is not followed, by
        // nobody, and the next honest one counts.
        for number in [4 + ring::WINDOW + 1, far - ring::WINDOW] {
            bob.take(&host, None);
            let mut r = bob.kept().unwrap().again().unwrap();
            r.number = number;
            bob.send(&host, Some(&r), &[]).unwrap();
            ada.take(&host, None);
            assert_eq!(ada.who(), "4 ada bob");
        }
        let mut r = bob.kept().unwrap().again().unwrap();
        r.number = far;
        assert!(bob.send(&host, Some(&r), &[]).is_err());
        r.number = 4 + ring::WINDOW;
        bob.send(&host, Some(&r), &[]).unwrap();
        ada.take(&host, None);
        assert_eq!(ada.kept().unwrap().ring.number, 4 + ring::WINDOW);
        ada.change(&host, |k, _| k.again());
        bob.take(&host, None);
        assert_eq!(bob.kept().unwrap().ring.number, 5 + ring::WINDOW);
        // Someone new takes the number as it is, but not one near the end.
        let cy = someone("cy", Some(ada.r.id()));
        cy.trusts(&ada);
        ada.lets_in(&host, &cy);
        cy.take(&host, None);
        assert_eq!(cy.who(), format!("{} ada bob cy", 6 + ring::WINDOW));
    }

    /// A host that is not honest shows the last place there is.
    #[test]
    fn t383_after_the_last_place_nothing_is_changed() {
        let [ada, _, _, host] = three();
        host.put(&[(format!("r/{}/all", u64::MAX), RING.to_vec())]);
        let ring = ada.kept().unwrap().again().unwrap();
        let e = ada.send(&host, Some(&ring), &[]).err().unwrap();
        assert!(e.to_string().contains("nothing was changed"), "{e}");
    }

    /// Mal is a member, and shows bob a list in which ada is gone, and ada
    /// another one. Bob takes nothing of ada's any more, and she cannot know.
    #[test]
    fn t382_a_list_that_others_cannot_read_is_said_and_leads_out() {
        for way in 0..4 {
            let [ada, bob, mal, host] = three();
            // For bob alone.
            let k = mal.kept().unwrap();
            let mut hidden = match way {
                0 => k.without(&mal.me, "ada", &keep(&["bob"])).unwrap(),
                _ => k.again().unwrap(),
            };
            if way >= 2 {
                // Ada is in it, and what she makes has a lower number.
                hidden.number += 999;
            }
            // And then one for all others, with a higher number.
            let mut open = k.again().unwrap();
            open.number += 1;
            for (ring, not_for) in [(&hidden, &[&ada][..]), (&open, &[&bob])] {
                let sent = mal.send(&host, Some(ring), &[]).unwrap();
                let mut tree = host.tree();
                for p in not_for {
                    tree.remove(&part_of(sent.ring.as_ref().unwrap().1, p.me.public));
                }
                // As if he had sent it so.
                host.at(host.r.sealed_parent().unwrap().as_deref());
                host.put_tree(&tree);
            }
            for p in [&ada, &bob] {
                p.take(&host, None);
            }
            assert_eq!(ada.who(), "5 ada bob eve");
            if way == 0 {
                assert_eq!(bob.who(), "4 bob eve");
            }
            assert_eq!(ada.doubts(), ["bob by eve"], "{way}");
            if way == 2 {
                // Told by ada while mal is still in, bob goes on from hers, and
                // the one before it does not take him back.
                ada.change(&host, |k, _| k.again());
                bob.take(&host, None);
                assert_eq!(bob.who(), "1003 ada bob eve");
                for also in [accept(&ada), None] {
                    bob.take(&host, also);
                    assert_eq!(bob.who(), "6 ada bob eve");
                }
                continue;
            }
            ada.takes_out(&host, &mal);
            // Said until bob has settled it, whatever ada does meanwhile.
            ada.change(&host, |k, _| k.again());
            assert_eq!(ada.doubts(), ["bob by eve"], "{way}");

            let found = bob.take(&host, None);
            match way {
                0 => assert_eq!(found.stranger, Some(ada.me.public)),
                1 => assert_eq!((bob.who().as_str(), found.other), ("7 ada bob", None)),
                _ => {
                    assert_eq!(bob.who(), "1003 ada bob eve");
                    assert_eq!(found.other, Some(ada.me.public));
                }
            }
            // What ada tells him to do.
            let found = bob.take(&host, accept(&ada));
            if way == 0 {
                assert_eq!(found.taken_out_by.as_deref(), Some("eve"));
                let again = Accept {
                    who: ada.me.public,
                    again: true,
                };
                bob.take(&host, Some(again));
            }
            assert_eq!(bob.who(), "7 ada bob", "{way}");
            // It lasts, and mal's next one counts for nobody.
            mal.change(&host, |k, _| k.again());
            for p in [&ada, &bob] {
                p.take(&host, None);
                assert_eq!(p.who(), "7 ada bob");
            }
            // Bob's next ring settles it, also for who comes now.
            bob.change(&host, |k, _| k.again());
            ada.take(&host, None);
            assert_eq!(ada.who(), "8 ada bob");
            assert!(ada.doubts().is_empty() && bob.doubts().is_empty(), "{way}");
            let cy = someone("cy", Some(ada.r.id()));
            cy.trusts(&ada);
            ada.lets_in(&host, &cy);
            cy.take(&host, None);
            assert!(cy.doubts().is_empty(), "{way}");
        }
    }

    /// Nothing that anybody but bob does ends the doubt about him, and whoever
    /// comes later is told of it.
    #[test]
    fn t382_a_doubt_stays_until_the_one_it_is_about_settles_it() {
        let [ada, bob, mal, host] = three();
        for_bob_alone(&mal, &bob, &host);
        let zoe = someone("zoe", Some(ada.r.id()));
        zoe.trusts(&ada);
        ada.take(&host, None);
        ada.lets_in(&host, &zoe);
        ada.change(&host, |k, _| k.again());
        // Also when it is made anew from what the host has.
        for p in [&ada, &zoe] {
            p.take(&host, None);
            p.take(&host, None);
            assert_eq!(p.doubts(), ["bob by eve"], "{}", p.name());
        }
        // Zoe's own rings carry it on, and mal's do not take it away.
        let yan = someone("yan", Some(ada.r.id()));
        yan.trusts(&zoe);
        zoe.lets_in(&host, &yan);
        mal.take(&host, None);
        let mut r = mal.kept().unwrap().again().unwrap();
        r.clear_doubts();
        mal.send(&host, Some(&r), &[]).unwrap();
        for p in [&ada, &zoe, &yan] {
            p.take(&host, None);
            assert_eq!(p.doubts(), ["bob by eve"], "{}", p.name());
        }
        zoe.takes_out(&host, &mal);
        yan.take(&host, None);
        for p in [&zoe, &yan] {
            assert_eq!(p.doubts(), ["bob by eve"], "{}", p.name());
        }
        // Bob is gone, and with him the doubt.
        zoe.takes_out(&host, &bob);
        yan.take(&host, None);
        assert!(zoe.doubts().is_empty() && yan.doubts().is_empty());
    }

    /// Mal let zoe in, so what she knows of before is his word. Once he is out,
    /// what he made for others before is a doubt.
    #[test]
    fn t382_who_came_on_the_word_of_somebody_gone_doubts_what_they_made() {
        let [ada, bob, mal, host] = three();
        for_bob_alone(&mal, &bob, &host);
        let zoe = someone("zoe", Some(ada.r.id()));
        zoe.trusts(&mal);
        mal.lets_in(&host, &zoe);
        zoe.take(&host, None);
        assert!(zoe.doubts().is_empty(), "what ada made is no doubt");
        zoe.change(&host, |k, me| k.without(me, "eve", &keep(&["ada", "bob"])));
        assert_eq!(zoe.doubts(), ["bob by eve"]);
        ada.take(&host, None);
        assert_eq!(ada.doubts(), ["bob by eve"]);
    }

    /// The same without anything hidden: not once bob made a ring himself, and
    /// not of what others made when she began on ada's word.
    #[test]
    fn t382_who_came_later_doubts_nobody_without_a_reason() {
        for bob_settles in [true, false] {
            let [ada, bob, eve, host] = three();
            eve.change(&host, |k, _| k.again());
            for p in [&ada, &bob] {
                p.take(&host, None);
            }
            let zoe = someone("zoe", Some(ada.r.id()));
            let first = if bob_settles { &eve } else { &ada };
            zoe.trusts(first);
            first.lets_in(&host, &zoe);
            if bob_settles {
                for p in [&bob, &ada] {
                    p.take(&host, None);
                    p.change(&host, |k, _| k.again());
                }
            }
            zoe.take(&host, None);
            zoe.change(&host, |k, me| k.without(me, "eve", &keep(&["ada", "bob"])));
            assert_eq!(zoe.doubts(), Vec::<String>::new(), "{bob_settles}");
        }
    }

    /// Mal has a list with bob before the others let bob in.
    #[test]
    fn t382_a_list_for_somebody_who_is_let_in_only_later_is_found() {
        let [ada, _, mal, host] = three();
        let dan = someone("dan", Some(ada.r.id()));
        dan.trusts(&mal);
        let k = mal.kept().unwrap();
        let r = k.with(&mal.me, "dan", dan.me.public, &Choice::default());
        let mut r = r.unwrap();
        r.number = 60;
        hidden(&mal, &host, &r, &[&ada]);
        dan.take(&host, None);
        ada.take(&host, None);
        assert!(!ada.who().contains("dan"));
        ada.lets_in(&host, &dan);
        assert!(
            ada.doubts().contains(&"dan by eve".into()),
            "{:?}",
            ada.doubts()
        );
    }

    /// `ring` by `mal`, without the parts for `not`.
    fn hidden(mal: &Someone, host: &Someone, ring: &Ring, not: &[&Someone]) {
        let sent = mal.send(host, Some(ring), &[]).unwrap();
        let mut tree = host.tree();
        for p in not {
            tree.remove(&part_of(sent.ring.as_ref().unwrap().1, p.me.public));
        }
        host.at(host.r.sealed_parent().unwrap().as_deref());
        host.put_tree(&tree);
    }

    /// Mal shows bob a list that the others cannot read, far ahead of theirs.
    fn for_bob_alone(mal: &Someone, bob: &Someone, host: &Someone) {
        let k = mal.kept().unwrap();
        let mut r = k.without(&mal.me, "ada", &keep(&["bob"])).unwrap();
        r.number += 50;
        hidden(mal, host, &r, &[]);
        bob.take(host, None);
        assert_eq!(bob.who(), "54 bob eve");
    }

    fn keep(names: &[&str]) -> Choice {
        Choice {
            keep: names.iter().map(|n| n.to_string()).collect(),
            with_theirs: false,
            instead_of: None,
        }
    }

    /// Nobody has a doubt about what honest people did, whenever they came.
    #[test]
    fn t382_no_doubt_where_everybody_goes_by_one_list() {
        let [ada, bob, eve, host] = three();
        ada.takes_out(&host, &eve);
        bob.take(&host, None);
        let cy = someone("cy", Some(ada.r.id()));
        cy.trusts(&bob);
        bob.lets_in(&host, &cy);
        // Eve, who is out, goes on by herself. Everybody can read what she did.
        eve.lets_in(&host, &someone("x", None));
        for p in [&ada, &bob, &cy] {
            p.take(&host, None);
            assert_eq!(p.who(), "5 ada bob cy");
            let mut k = p.kept().unwrap();
            assert!(k.doubts(p.me.public).is_empty(), "{}", p.name());
            // Nor of what was there before they came, on another host too.
            k.at = 0;
            k.keep(&p.v).unwrap();
            p.take(&host, None);
            assert!(p.doubts().is_empty(), "{}", p.name());
        }
    }

    /// Mal gives two keys each other's name: whoever took him out by name
    /// would take out the other one.
    #[test]
    fn t381_a_ring_that_gives_a_key_another_name_is_not_followed() {
        let [ada, bob, mal, host] = three();
        let mut r = mal.kept().unwrap().again().unwrap();
        let m = r.members.remove("eve").unwrap();
        let b = r.members.insert("bob".into(), m).unwrap();
        r.members.insert("eve".into(), b);
        mal.send(&host, Some(&r), &[]).unwrap();
        let found = ada.take(&host, None);
        assert_eq!(ada.who(), "3 ada bob eve");
        assert_eq!(ada.kept().unwrap().name_of(mal.me.public), Some("eve"));
        assert_eq!(found.stranger, Some(mal.me.public));
        // On purpose it can be taken.
        bob.take(&host, accept(&mal));
        assert_eq!(bob.kept().unwrap().name_of(mal.me.public), Some("bob"));
    }

    /// Being accepted in one repository gives nothing in another.
    #[test]
    fn t374_whoever_is_accepted_in_one_repository_begins_no_ring_in_another() {
        let (ada, eve) = (someone("ada", None), someone("eve", None));
        let host = someone("host", Some(ada.r.id()));
        ring::trust(&ada.v, eve.r.id(), "eve", eve.me.public).unwrap();
        let eve = Someone {
            r: Repo::new_clone(&eve._d.path().join("a"), ada.r.id(), "main", "x").unwrap(),
            ..eve
        };
        begin(&eve, &host);
        eve.lets_in(&host, &ada);
        assert_eq!(ada.take(&host, None).stranger, Some(eve.me.public));
        assert!(ada.kept().is_none());
        // Accepted here, it counts.
        ada.take(&host, accept(&eve));
        assert_eq!(ada.who(), "2 ada eve");
    }

    /// Who can read is a person's decision, whatever the client checks.
    #[test]
    fn t374_the_shared_side_takes_no_ring_from_an_agent() {
        let [ada, _, _, host] = three();
        let agent = By {
            agent: Some("bot".into()),
            ..ada.by.clone()
        };
        let old = host.r.sealed_tip().unwrap();
        let ring = ada.kept().unwrap().ring;
        let c = ada.commit(&[("p/a", b"a")]);
        let seal = |ring: (&Ring, bool), commits: &[String]| {
            ada.r.take_sealed(Some(&host.r), &ada.by).unwrap();
            let sent = (ada.r)
                .seal(&ada.v, &ada.me, ring, commits, &[], &agent)
                .unwrap();
            ada.r
                .check_sealed(old.as_deref(), &sent.tip.unwrap(), &agent)
        };
        seal((&ring, false), std::slice::from_ref(&c)).unwrap();
        for commits in [&[][..], &[c]] {
            let r = seal((&ring, true), commits);
            assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
            // And so says a push, by whom it is told is pushing.
            let r = ada.r.push(host.r.root(), SEALED, &agent, None, None);
            assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
        }
        let r = ada.r.push(host.r.root(), SEALED, &ada.by, None, None);
        assert_eq!(r.unwrap().outcome, "pushed");
    }

    /// Good files stay readable for whoever comes later, whatever somebody
    /// puts before, beside or after them.
    #[test]
    fn t371_nothing_beside_good_private_files_makes_them_unreadable() {
        let ([ada, bob, host], c) = two(&[("p/a", b"a"), ("p/b", b"b")]);
        let t = ada.token(&c);
        let dir = pack_dir(&t);
        let ring = ada.kept().unwrap().ring;
        let other = Ring::first(ada.r.id(), "x", &ada.me).unwrap();
        let rubbish = [
            [PACK, &[7; 99]].concat(),
            PACK.to_vec(),
            pack(&other, ada.r.id(), &t, &[], &[]),
            // Of a member, but for another repository.
            pack(&ring, "another", &t, &[], &[]),
        ];
        for (n, raw) in rubbish.iter().enumerate() {
            let old = host.r.sealed_tip().unwrap();
            // Beside, which the shared side does not take.
            let tip = host.put(&[(format!("{dir}{n}/{}", 1), raw.clone())]);
            let r = host.r.check_sealed(old.as_deref(), &tip, &ada.by);
            assert!(matches!(r, Err(RepoError::Usage(_))), "{n}: {r:?}");
            // After, which it does.
            host.at(old.as_deref());
            let tip = host.put(&[(format!("{dir}{}/0", n + 1), raw.clone())]);
            host.r.check_sealed(old.as_deref(), &tip, &ada.by).unwrap();
        }
        let found = bob.take(&host, None);
        assert_eq!((found.opened, found.locked, found.broken), (1, 0, 0));
        assert!(bob.has(&content_hash(b"a")) && bob.has(&content_hash(b"b")));
    }

    /// Whoever has or had a key can make packs that open and lie. They cost
    /// nobody the rest, and no file gets into a vault under a hash not its own.
    #[test]
    fn t371_a_pack_that_lies_about_its_files_stops_nothing_and_leaves_nothing() {
        let ([ada, bob, host], _) = two(&[("p/a", b"a")]);
        let ring = ada.kept().unwrap().ring;
        let id = ada.r.id().to_string();
        let t = |n: u8| format!("{n:02x}").repeat(16);
        let at = |n: u8| format!("{}0/0", pack_dir(&t(n)));
        let want = content_hash(b"true words");
        let short = content_hash(b"none");
        let of = |n: u8, path: &str, h: &str, blobs: &[(&str, &[u8])]| {
            (at(n), pack(&ring, &id, &t(n), &[(path, h)], blobs))
        };
        let head = Head {
            files: None,
            salt: None,
            blobs: vec![(short.clone(), 1 << 30)],
        };
        let long = pack_of(&ring, &id, &t(5), &head, &[]);
        host.put(&[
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
        ada.send(&host, None, &[good]).unwrap();
        let found = bob.take(&host, None);
        assert_eq!((found.opened, found.locked, found.broken), (2, 0, 6));
        assert!(!bob.has(&want) && !bob.has(&short) && bob.has(&content_hash(b"good")));
        // And again, with nothing half done.
        let found = bob.take(&host, None);
        assert_eq!((found.opened, found.broken), (0, 6));
    }

    /// The team goes to a new host, and someone who may push was there first
    /// with something else in the place of their files (M2).
    #[test]
    fn t384_rubbish_that_was_there_first_costs_nobody_a_file() {
        let ([ada, bob, host], one) = two(&[("p/a", b"a")]);
        let c2 = ada.commit(&[("p/b", b"b")]);
        ada.send(&host, None, std::slice::from_ref(&c2)).unwrap();
        bob.take(&host, None);
        let (t1, t2) = (ada.token(&one), ada.token(&c2));
        let first = |t: &str| format!("{}0/0", pack_dir(t));
        let junk = [PACK, &[7; 99]].concat();
        let ring = ada.kept().unwrap().ring;
        let (a, b) = (content_hash(b"a"), content_hash(b"b"));
        let m = ada.r.manifest_of(&ada.v, &t2).unwrap().unwrap();
        let said = |blobs: &[(&str, &[u8])], files: Option<BTreeMap<_, _>>, salt| {
            let blobs_ = blobs.iter().map(|(h, b)| (h.to_string(), b.len() as u64));
            let head = Head {
                files,
                salt,
                blobs: blobs_.collect(),
            };
            pack_of(&ring, ada.r.id(), &t2, &head, blobs)
        };
        // What stands at the first commit, and at the second.
        let good1 = host.raw(&first(&t1));
        let good2 = host.raw(&first(&t2));
        let files = Some(m.files.clone());
        let wrong = BTreeMap::from([("p/b".to_string(), b.clone())]);
        let cases: Vec<(&str, Vec<u8>, Vec<u8>, usize)> = vec![
            ("rubbish", junk.clone(), junk.clone(), 2),
            // The old packs again, but not all of them.
            ("the first one is lacking", junk.clone(), good2.clone(), 1),
            ("the second one is lacking", good1.clone(), junk.clone(), 1),
            ("all right", good1.clone(), good2.clone(), 0),
            // By a member, who will be taken out.
            (
                "no contents",
                good1.clone(),
                said(&[], files.clone(), m.salt.clone()),
                1,
            ),
            (
                "false contents",
                good1.clone(),
                said(&[(&b, b"B")], files.clone(), m.salt.clone()),
                1,
            ),
            (
                "another list",
                good1.clone(),
                said(&[(&b, b"b")], Some(wrong.clone()), m.salt.clone()),
                1,
            ),
            (
                "no salt",
                good1.clone(),
                said(&[(&b, b"b")], files.clone(), None),
                1,
            ),
            ("no list", good1.clone(), said(&[(&b, b"b")], None, None), 1),
        ];
        for (n, (what, x, y, again)) in cases.into_iter().enumerate() {
            let there = someone("host", Some(ada.r.id()));
            there.put(&[(first(&t1), x), (first(&t2), y)]);
            // Ada sends only the third commit: the public ones are there too.
            let c3 = ada.commit(&[("p/c", what.as_bytes())]);
            let sent = ada.change(&there, |k, _| k.again());
            assert_eq!(sent, 1, "{what}");
            let sent = ada.send(&there, None, std::slice::from_ref(&c3)).unwrap();
            assert_eq!(sent.again, again, "{what}");
            // Somebody who joins now has all of it, those of the other rounds
            // included.
            let cy = someone("cy", Some(ada.r.id()));
            cy.trusts(&ada);
            ada.lets_in(&there, &cy);
            let found = cy.take(&there, None);
            assert_eq!(
                (found.opened, found.locked, found.broken),
                (3 + n, 0, 0),
                "{what}"
            );
            assert!(cy.has(&a) && cy.has(&b), "{what}");
            // Bob, who had it all, is not disturbed, and nothing is sent twice.
            let sent = ada.send(&there, None, &[c3]).unwrap();
            assert!(sent.tip.is_none(), "{what}");
        }
    }

    /// The token of a commit fits one list, for whoever can read it.
    #[test]
    fn t386_a_commits_private_files_are_the_same_for_everybody() {
        let ([ada, bob, host], c) = two(&[("p/a", b"a")]);
        let t = ada.token(&c);
        assert!(is_promise(&t) && is_token(&t));
        let m = ada.r.manifest_of(&ada.v, &t).unwrap().unwrap();
        assert!(m.fits(&t) && m.salt.as_ref().is_some_and(|s| s.len() == 64));
        // Another list, name, salt or none.
        for (files, salt) in [
            (
                BTreeMap::from([("p/a".into(), content_hash(b"b"))]),
                m.salt.clone(),
            ),
            (
                BTreeMap::from([("p/b".into(), content_hash(b"a"))]),
                m.salt.clone(),
            ),
            (BTreeMap::new(), m.salt.clone()),
            (m.files.clone(), Some("0".repeat(64))),
            (m.files.clone(), None),
        ] {
            assert!(!PrivateManifest { files, salt }.fits(&t));
        }
        // Where a name ends is part of it.
        let at = |a: &str, b: &str| promise("s", &BTreeMap::from([(a.into(), b.into())]));
        assert_ne!(at("ab", "c"), at("a", "bc"));
        // A member puts another list before the right one, on a host that
        // does not have it yet.
        let ring = ada.kept().unwrap().ring;
        let lie = content_hash(b"a lie");
        let raw = pack(&ring, ada.r.id(), &t, &[("p/a", &lie)], &[(&lie, b"a lie")]);
        let there = someone("host", Some(ada.r.id()));
        there.put(&[(format!("{}0/0", pack_dir(&t)), raw)]);
        ada.change(&there, |k, _| k.again());
        let found = bob.take(&there, None);
        assert_eq!((found.opened, found.broken), (0, 1));
        assert_eq!(
            ada.send(&there, None, std::slice::from_ref(&c))
                .unwrap()
                .again,
            1
        );
        assert_eq!(bob.take(&there, None).opened, 1);
        assert_eq!(
            bob.r.manifest_of(&bob.v, &t).unwrap().unwrap().files,
            m.files
        );
        // A vault that has another list says so.
        let raw = serde_json::to_vec(&PrivateManifest::default()).unwrap();
        bob.v.put(&manifest_name(bob.r.id(), &t), &raw[..]).unwrap();
        ada.r.send_objects(&bob.r, &c).unwrap();
        let r = bob.r.snapshot(&c, Some(&bob.v));
        assert!(matches!(r, Err(RepoError::Corrupt(_))), "{r:?}");
        let _ = host;
    }

    /// Commits of before have a token that promises nothing. They stay
    /// readable, on the way over a host too.
    #[test]
    fn t386_commits_of_before_are_read_as_before() {
        let ([ada, bob, host], _) = two(&[("p/x", b"x")]);
        let t = "0123456789abcdef0123456789abcdef";
        let files = BTreeMap::from([("p/a".to_string(), content_hash(b"old"))]);
        let raw = format!("{{\"files\":{{\"p/a\":\"{}\"}}}}", files["p/a"]);
        ada.v
            .put_many(&[
                (manifest_name(ada.r.id(), t), raw.as_bytes()),
                (blob_name(ada.r.id(), &files["p/a"]), b"old"),
            ])
            .unwrap();
        let commit = Commit {
            private: Some(t.into()),
            parents: vec![],
            ..ada.r.read_commit(&ada.r.head().unwrap().unwrap()).unwrap()
        };
        let full = framed("commit", &serde_json::to_vec(&commit).unwrap());
        let c = crypto::hex(&crypto::public_id(&full));
        ada.r.write_in_order(&[(c.clone(), full)]).unwrap();
        assert!(
            ada.r
                .snapshot(&c, Some(&ada.v))
                .unwrap()
                .contains_key("p/a")
        );
        ada.send(&host, None, std::slice::from_ref(&c)).unwrap();
        assert_eq!(bob.take(&host, None).opened, 2);
        ada.r.send_objects(&bob.r, &c).unwrap();
        let there = bob.r.snapshot(&c, Some(&bob.v)).unwrap();
        assert_eq!(there["p/a"].key, files["p/a"]);
        // Whoever sends it knows the list, and does not take another for it.
        let ring = ada.kept().unwrap().ring;
        let old = files["p/a"].as_str();
        let raw = pack(&ring, ada.r.id(), t, &[("p/b", old)], &[(old, b"old")]);
        let there = someone("host", Some(ada.r.id()));
        there.put(&[(format!("{}0/0", pack_dir(t)), raw)]);
        assert_eq!(ada.send(&there, None, &[c]).unwrap().again, 1);
    }

    /// Commits whose private files nobody here can open still get to a new
    /// host, with a word that says so, and whoever can sends them later.
    #[test]
    fn t385_a_commit_nobody_can_read_does_not_keep_a_team_from_a_new_host() {
        let ([ada, bob, host], one) = two(&[("p/a", b"a")]);
        bob.take(&host, None);
        ada.r.send_objects(&bob.r, &one).unwrap();
        // Bob never had these.
        let c2 = ada.commit(&[("p/b", b"b")]);
        ada.r.send_objects(&bob.r, &c2).unwrap();
        let there = someone("host", Some(ada.r.id()));
        let ring = bob.kept().unwrap().again().unwrap();
        let sent = bob
            .send(&there, Some(&ring), &[one.clone(), c2.clone()])
            .unwrap();
        assert_eq!((sent.lost, sent.again), (1, 0));
        assert!(there.r.has_sealed(&ada.token(&c2)).unwrap());
        let new = someone("cy", Some(ada.r.id()));
        new.trusts(&ada);
        ada.take(&there, None);
        ada.lets_in(&there, &new);
        let found = new.take(&there, None);
        assert_eq!((found.opened, found.broken), (1, 1));
        let c3 = ada.commit(&[("p/c", b"c")]);
        assert_eq!(ada.send(&there, None, &[c3]).unwrap().again, 1);
        let found = new.take(&there, None);
        assert_eq!((found.opened, found.broken), (2, 0));
    }

    /// The same words about one's own vault are no reason to go on.
    #[test]
    fn t371_damage_to_the_own_vault_is_not_taken_for_a_bad_pack() {
        fn each(dir: &Path, f: &mut dyn FnMut(&Path)) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                match p.is_dir() {
                    true => each(&p, f),
                    false => f(&p),
                }
            }
        }
        let ([ada, bob, host], _) = two(&[("p/a", b"a")]);
        // Bob's vault has "b" already, and its object is damaged: it says so
        // when the same file comes again.
        bob.take(&host, None);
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
        ada.send(&host, None, &[c]).unwrap();
        bob.r.take_sealed(Some(&host.r), &bob.by).unwrap();
        let index = bob._d.path().join("v").join("index");
        assert!(index.exists(), "the vault's index has another name");
        fs::write(&index, b"damaged").unwrap();
        let r = bob.r.open_sealed(&bob.v, None);
        assert!(matches!(r, Err(RepoError::Vault(_))), "{r:?}");
    }

    /// Rubbish where the first ring belongs is nobody's.
    #[test]
    fn t371_rubbish_is_not_taken_for_somebodys_ring() {
        let ada = someone("ada", None);
        let host = someone("host", Some(ada.r.id()));
        assert!(!host.r.someones_ring().unwrap());
        host.put(&[
            (part_of(1, ada.me.public), [RING, &[0; 120]].concat()),
            ("r/1/0123456789abcdef".into(), RING.to_vec()),
            ("r/1/all".into(), [RING, &[0; 999]].concat()),
        ]);
        assert!(!host.r.someones_ring().unwrap());
        let found = ada.take(&host, None);
        assert!(found.stranger.is_none() && ada.kept().is_none());
        let ring = Ring::first(ada.r.id(), "ada", &ada.me).unwrap();
        ada.send(&host, Some(&ring), &[]).unwrap();
        assert!(host.r.someones_ring().unwrap());
        // `sc` was stopped before it kept the ring it had sent: it is hers.
        ada.take(&host, None);
        assert_eq!(ada.who(), "1 ada");
        assert_eq!(ada.kept().unwrap().at, 2);
    }

    #[test]
    fn t355_rings_are_taken_only_from_people_one_knows_and_never_older_ones() {
        let ([ada, bob, host], _) = two(&[("p/a", b"a")]);
        let eve = someone("eve", Some(ada.r.id()));
        let first = host.r.sealed_tip().unwrap();
        assert_eq!(bob.take(&host, None).opened, 1);
        // Eve may push, and makes a ring with a key of hers for the two.
        let k = Kept::begin(Ring::first(ada.r.id(), "eve", &eve.me).unwrap(), &eve.me);
        let mut fake = k
            .with(&eve.me, "bob", bob.me.public, &Choice::default())
            .unwrap();
        fake.number = 3;
        eve.send(&host, Some(&fake), &[]).unwrap();
        let found = bob.take(&host, None);
        assert_eq!(found.stranger, Some(eve.me.public));
        assert_eq!(bob.who(), "2 ada bob");
        // Ada's next one goes on top of it.
        ada.lets_in(&host, &someone("cy", None));
        let found = bob.take(&host, None);
        assert_eq!(
            (found.stranger, bob.who()),
            (None, "3 ada bob cy".to_string())
        );
        assert_eq!(found.news, ["ada let cy in"]);
        // The host shows an older state: the newer ring stays.
        host.at(first.as_deref());
        bob.take(&host, None);
        assert_eq!(bob.who(), "3 ada bob cy");
        // Nor does it help to put the old one there again, at the end.
        let old = ["all".into(), ada.me.public.short(), bob.me.public.short()];
        let copy = |w: String| (format!("r/3/{w}"), host.raw(&format!("r/2/{w}")));
        host.put(&old.map(copy));
        let found = bob.take(&host, accept(&ada));
        assert_eq!((bob.who().as_str(), found.other), ("3 ada bob cy", None));
    }

    impl Someone {
        /// A branch "bad" from the present commit on, whose newest commit
        /// names private files that nobody has, and changes these public ones.
        /// The folder goes there.
        fn junk(&self, files: &[(&str, &[u8])]) -> String {
            let tip = self.r.head().unwrap().unwrap();
            let old = self.r.read_commit(&tip).unwrap();
            let mut tree = self.r.read_tree(&old.tree).unwrap();
            for (p, b) in files {
                let id = self.r.put_stream(|o| Ok(o.write_all(b)?)).unwrap();
                tree.insert(p.to_string(), id);
            }
            let mut batch = Vec::new();
            let commit = Commit {
                tree: self.r.write_tree(&tree, &mut batch).unwrap(),
                parents: vec![tip],
                private: Some("AB".repeat(16)),
                ..old
            };
            let full = framed("commit", &serde_json::to_vec(&commit).unwrap());
            let id = crypto::hex(&crypto::public_id(&full));
            batch.push((id.clone(), full));
            self.r.write_in_order(&batch).unwrap();
            let refs = self.r.read_refs().unwrap();
            let mut all = self.r.branches().unwrap();
            all.insert("bad".into(), id.clone());
            all.extend(self.r.sealed_tip().unwrap().map(|t| (SEALED.into(), t)));
            self.r.write_refs(&Refs::carried(&refs.head, &all)).unwrap();
            self.goes_to("bad", false);
            id
        }

        fn goes_to(&self, branch: &str, new: bool) {
            let v = Some(&self.v);
            self.r.switch(branch, v, new, &self.by).unwrap();
        }

        fn merges(&self, branch: &str) -> Result<MergeResult> {
            self.r.merge(branch, &self.by, Some(&self.v))
        }

        fn restores(&self) -> Result<Restored> {
            self.r.restore_private(None, &self.by, &self.v)
        }

        fn skips(&self) -> String {
            let o = CommitOpts {
                message: "m".into(),
                by: self.by.clone(),
                allow_exposure: false,
                skip_private: true,
            };
            self.r.commit(&o, Some(&self.v)).unwrap().id
        }

        fn at_path(&self, p: &str) -> PathBuf {
            self.r.root().join(p)
        }

        /// The private files of the present commit, and those in the folder.
        fn private_now(&self) -> (Vec<String>, Vec<String>) {
            let tip = self.r.head().unwrap().unwrap();
            let all = self.r.snapshot(&tip, Some(&self.v)).unwrap();
            let all = all.into_iter().filter(|(_, e)| e.class == Class::Private);
            let there = fs::read_dir(self.at_path("p")).into_iter().flatten();
            let there = there.map(|e| format!("p/{}", e.unwrap().file_name().to_string_lossy()));
            let mut there: Vec<String> = there.collect();
            there.sort();
            (all.map(|(p, _)| p).collect(), there)
        }
    }

    /// Taken for deleted, the private files of the side that cannot be read
    /// would go from the other one too (M3).
    #[test]
    fn t385_a_merge_with_private_files_nobody_can_open_deletes_none() {
        let ([ada, _, host], _) = two(&[("p/a", b"a")]);
        let junk = ada.junk(&[("new.txt", b"new")]);
        assert!(!ada.at_path("p/a").exists());
        ada.goes_to("main", false);
        // Another branch like that is in nobody's way.
        // An import asks what is private on any branch.
        let rules = Policy::load(ada.r.root()).unwrap();
        ada.r.known_private(&rules, Some(&ada.v)).unwrap();
        let c = ada.commit(&[("p/b", b"b")]);
        ada.send(&host, None, &[c]).unwrap();
        let said = |r: Result<MergeResult>| {
            let Err(e) = r else { panic!("not refused") };
            assert!(e.to_string().contains("sc private restore"), "{e}");
            match e {
                RepoError::MergesLocked(id, branch, true) => (id, branch),
                e => panic!("{e}"),
            }
        };
        assert_eq!(said(ada.merges("bad")), (junk.clone(), Some("bad".into())));
        let all = ["p/a", "p/b"].map(String::from).to_vec();
        assert_eq!(ada.private_now(), (all.clone(), all.clone()));
        ada.goes_to("bad", false);
        assert_eq!(said(ada.merges("main")), (junk, None));
        let done = ada.restores().unwrap();
        assert_eq!((done.files, done.left_out.len()), (1, 1));
        assert_eq!(ada.merges("main").unwrap().outcome, "merged");
        assert_eq!(ada.private_now(), (all.clone(), all));
        assert!(ada.at_path("new.txt").exists());
    }

    /// A branch may simply go forward to such a commit: that deletes nothing,
    /// and the vault has the files that leave the folder.
    #[test]
    fn t385_a_branch_moves_to_a_commit_nobody_can_open() {
        let ([ada, _, _], _) = two(&[("p/a", b"a")]);
        let junk = ada.junk(&[("new.txt", b"new")]);
        ada.goes_to("main", false);
        assert!(ada.at_path("p/a").exists());
        let said = ada.r.overlap_of(Some("bad"), Some(&ada.v)).unwrap();
        assert_eq!(said[0].outcome, "would-fast-forward");
        assert_eq!(ada.merges("bad").unwrap().outcome, "fast-forward");
        assert_eq!(ada.r.head().unwrap(), Some(junk));
        assert!(!ada.at_path("p/a").exists());
        // Back again the folder still has none of them. So the next commit
        // brings them, and does not take them for deleted.
        ada.r.undo(&ada.by, Some(&ada.v)).unwrap();
        ada.commit(&[("b.txt", b"b")]);
        let one = vec!["p/a".to_string()];
        assert_eq!(ada.private_now(), (one.clone(), one));
        ada.goes_to("bad", false);
        assert!(!ada.at_path("p/a").exists());
        assert_eq!(ada.restores().unwrap().files, 1);
        assert!(ada.at_path("p/a").exists());
    }

    /// A protected branch gets a merge commit also where it only goes forward.
    #[test]
    fn t385_a_protected_branch_is_mended_by_a_merge() {
        let ada = someone("ada", None);
        let host = someone("host", Some(ada.r.id()));
        begin(&ada, &host);
        fs::write(ada.at_path(gov::GOV_FILE), "branch main\nbranch bad\n").unwrap();
        let c = ada.commit(&[("p/a", b"a")]);
        ada.send(&host, None, &[c]).unwrap();
        ada.junk(&[]);
        ada.goes_to("mend", true);
        ada.goes_to("main", false);
        let r = ada.merges("bad");
        assert!(matches!(r, Err(RepoError::MergesLocked(..))), "{r:?}");
        ada.goes_to("mend", false);
        ada.restores().unwrap();
        ada.goes_to("bad", false);
        assert!(!ada.at_path("p/a").exists());
        let said = ada.r.overlap_of(Some("mend"), Some(&ada.v)).unwrap();
        assert_eq!(said[0].outcome, "would-fast-forward");
        assert_eq!(ada.merges("mend").unwrap().outcome, "merged");
        // The files that came are not taken for new ones.
        assert!(ada.r.status().unwrap().is_empty());
        let one = vec!["p/a".to_string()];
        assert_eq!(ada.private_now(), (one.clone(), one));
        // Where only what was checked may go in, nothing is restored directly.
        let strict = someone("ada", None);
        begin(&strict, &someone("host", Some(strict.r.id())));
        fs::write(strict.at_path(gov::GOV_FILE), "branch bad\ncheck t true\n").unwrap();
        let c = strict.commit(&[("p/a", b"a")]);
        let ring = strict.kept().unwrap().ring;
        strict
            .r
            .seal(&strict.v, &strict.me, (&ring, false), &[c], &[], &strict.by)
            .unwrap();
        strict.junk(&[]);
        let r = strict.restores();
        assert!(matches!(r, Err(RepoError::Checks(_))), "{r:?}");
    }

    /// Whoever made that commit can have changed more: what is to be private
    /// again does not become public, and each case leads out.
    #[test]
    fn t385_what_a_commit_opened_is_closed_before_its_private_files_come_back() {
        let ([ada, _, _], _) = two(&[("p/a", b"a")]);
        let one = vec!["p/a".to_string()];
        ada.junk(&[("p/a", b"in the open")]);
        let e = ada.restores().unwrap_err().to_string();
        assert!(e.contains("p/a is a public file"), "{e}");
        fs::remove_file(ada.at_path("p/a")).unwrap();
        ada.skips();
        ada.restores().unwrap();
        assert_eq!(ada.private_now(), (one.clone(), one.clone()));
        assert_eq!(fs::read(ada.at_path("p/a")).unwrap(), b"a");

        let ([ada, _, _], _) = two(&[("p/a", b"a")]);
        ada.junk(&[(policy::POLICY_FILE, b"public **\n")]);
        let e = ada.restores().unwrap_err().to_string();
        assert!(
            e.contains("do not say that these files are private: p/a"),
            "{e}"
        );
        assert!(!ada.at_path("p/a").exists());
        fs::write(
            ada.at_path(policy::POLICY_FILE),
            "public **\nprivate p/**\n",
        )
        .unwrap();
        ada.skips();
        ada.restores().unwrap();
        assert_eq!(ada.private_now(), (one.clone(), one));
    }
}
