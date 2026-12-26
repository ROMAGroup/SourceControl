//! Who can read a repository's private files, on a host that cannot
//! (docs/private-files.md, docs/security/research/sharing-keys.md).
//!
//! A repository's private files are sealed under keys of its own, the *ring*.
//! Each person has a key pair that never leaves their vault. A ring is there
//! once, encrypted, the same for everybody; each member gets the key to it
//! sealed with HPKE (RFC 9180) in its authenticated mode, so it opens only if
//! it comes from someone they already know. A host that made up a ring of its
//! own, to read what is written from then on, would be noticed. Who someone's
//! key belongs to is settled between the two people, not by the host.
//!
//! Who may read is one list with an end, in which each key belongs to one
//! named person and says on whose word it is there. [`Ring::check`] says what
//! such a list is, for whoever makes, sends, opens or keeps one.

use crate::crypto::{self, CryptoError, Key, SEAL_OVERHEAD, TAG_LEN};
use crate::repo::blob_id;
use crate::vault::{Vault, VaultError};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, single_shot_open, single_shot_seal,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use zeroize::Zeroizing;

type Dh = X25519HkdfSha256;
type Secret = <Dh as Kem>::PrivateKey;
type Public = <Dh as Kem>::PublicKey;

/// How a person's public key begins when it is written down.
pub const PERSON: &str = "sc-person-v1:";
const MAGIC: &[u8] = b"sc-ring-1\n";
const INFO: &[u8] = b"sourcecontrol ring v1";
/// Vault entries.
const MY_KEY: &str = "sc-person/key";
const KNOWN: &str = "sc-person/known-in/";
/// How the names of `sc`'s own vault entries begin. Nobody writes them by hand:
/// one of them says who can read a repository's private files.
pub const OWN: &str = "sc-";
/// Most members of one ring.
pub const MAX_MEMBERS: usize = 500;
/// Most keys of one ring, the newest included.
pub const MAX_KEYS: usize = 4_000;
/// Most people whose word one entry rests on. As many count as everybody.
pub const MAX_WORD: usize = 16;
/// Most bytes of a ring as text. The largest that [`Ring::check`] takes fits.
pub const MAX_TEXT: usize = 2 << 20;
/// What says which key opens a ring, in front of it.
const TAG: usize = 32;
/// The most bytes a ring has as it is stored, and the fewest.
pub const MAX_BODY: usize = MAGIC.len() + TAG + SEAL_OVERHEAD + MAX_TEXT;
/// See [`MAX_BODY`].
pub const MIN_BODY: usize = MAGIC.len() + TAG + SEAL_OVERHEAD + 200;
/// Exactly the bytes of the part for one member.
pub const HEADER: usize = MAGIC.len() + 32 + 8 + 32 + 32 + TAG_LEN;
/// How far the number of a ring may be above the one before it. It goes up by
/// one; but a member could otherwise make the last number there is, and nobody
/// could change anything after it.
pub const WINDOW: u64 = 1 << 32;
/// The highest number a ring can have.
const LAST: u64 = u64::MAX - WINDOW;
/// How many rings back a person remembers which ones they had.
const LINE: usize = 1_000;
/// How many changes of who can read a person can look up.
const LOG: usize = 200;

/// Why a ring or key cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum RingError {
    /// The vault it is kept in.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// Cryptography.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Anything a person can put right.
    #[error("{0}")]
    Bad(String),
    /// Taking someone out would take others along.
    #[error("nothing was changed yet: {}. Each of them could read on. Take them out as well with `--with-theirs`, or keep those whose key you know is theirs, from themselves, with `--keep NAME` for each", others(.0))]
    Others(Vec<(String, Vec<String>)>),
}

fn others(all: &[(String, Vec<String>)]) -> String {
    let say = |(n, by): &(String, Vec<String>)| format!("{n} is there on the word of {}", list(by));
    all.iter().map(say).collect::<Vec<_>>().join(", ")
}

/// Names in a sentence, the first ones if there are many.
pub(crate) fn list(names: &[String]) -> String {
    const MOST: usize = 12;
    let shown = names.iter().take(MOST).cloned().collect::<Vec<_>>();
    match names.len().checked_sub(MOST) {
        None | Some(0) => shown.join(", "),
        Some(n) => format!("{} and {n} more (`sc private members`)", shown.join(", ")),
    }
}

type Result<T> = std::result::Result<T, RingError>;

fn bad(m: impl Into<String>) -> RingError {
    RingError::Bad(m.into())
}

/// A person's public key: 32 bytes, checked to be one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Person([u8; 32]);

impl Person {
    fn new(bytes: &[u8]) -> Result<Person> {
        let b: [u8; 32] = bytes
            .try_into()
            .map_err(|_| bad("this is no person's key"))?;
        Public::from_bytes(&b).map_err(|_| bad("this is no person's key"))?;
        Ok(Person(b))
    }

    fn key(self) -> Result<Public> {
        Public::from_bytes(&self.0).map_err(|_| bad("this is no person's key"))
    }

    /// An error for the few points with which every secret two people share
    /// would be the same one. Nobody could seal a ring for a member with such a
    /// key, so nobody could change who the members are.
    fn usable(self) -> Result<()> {
        single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Dh>(
            &OpModeS::Base,
            &self.key()?,
            INFO,
            b"",
            b"",
        )
        .map(drop)
        .map_err(|_| bad("this is no person's key"))
    }

    /// A short name for the key, for file names.
    pub fn short(&self) -> String {
        crypto::hex(&blake3::hash(&self.0).as_bytes()[..8])
    }

    /// Reads what [`Person`] prints.
    pub fn read(text: &str) -> Result<Person> {
        let no = || {
            bad(format!(
                "this is no person's key: it begins with {PERSON}, and all of it is needed"
            ))
        };
        let hex = text.trim().strip_prefix(PERSON).ok_or_else(no)?;
        let raw = crypto::unhex(hex).ok_or_else(no)?;
        let (key, sum) = raw.split_at_checked(32).ok_or_else(no)?;
        if blake3::hash(key).as_bytes()[..4] != *sum {
            return Err(no());
        }
        Person::new(key)
    }
}

impl std::fmt::Display for Person {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sum = blake3::hash(&self.0);
        write!(
            f,
            "{PERSON}{}{}",
            crypto::hex(&self.0),
            crypto::hex(&sum.as_bytes()[..4])
        )
    }
}

impl TryFrom<String> for Person {
    type Error = RingError;
    fn try_from(s: String) -> Result<Person> {
        Person::read(&s)
    }
}

impl From<Person> for String {
    fn from(p: Person) -> String {
        p.to_string()
    }
}

/// This person's own key pair.
pub struct Me {
    secret: Secret,
    /// What others may know.
    pub public: Person,
}

fn get(v: &Vault, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut out = Zeroizing::new(Vec::new());
    match v.get(name, &mut *out) {
        Ok(_) => Ok(Some(out)),
        Err(VaultError::NotFound(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

impl Me {
    fn of(secret: &[u8]) -> Result<Me> {
        let secret =
            Secret::from_bytes(secret).map_err(|_| bad("your key in the vault does not read"))?;
        let public = Person::new(&Dh::sk_to_pk(&secret).to_bytes())?;
        Ok(Me { secret, public })
    }

    /// The key pair in `v`, if there is one.
    pub fn find(v: &Vault) -> Result<Option<Me>> {
        get(v, MY_KEY)?.map(|s| Me::of(&s)).transpose()
    }

    /// The key pair in `v`, made if there is none. Once made it stays: what
    /// others sealed to it opens with nothing else.
    pub fn in_vault(v: &Vault) -> Result<Me> {
        if let Some(me) = Me::find(v)? {
            return Ok(me);
        }
        // Two programs at once must not each make one.
        v.put_new(MY_KEY, &{
            let (secret, _) = Dh::gen_keypair();
            Zeroizing::new(secret.to_bytes().to_vec())
        })?;
        Me::find(v)?.ok_or_else(|| bad("your key was not kept"))
    }
}

/// People whose word this person takes in `repository`, by name. Accepting
/// someone in one says nothing about another. (Vaults of before have one list
/// for all, `sc-person/known`: it is not used, and `sc` asks again.)
pub fn known(v: &Vault, repository: &str) -> Result<BTreeMap<String, Person>> {
    match get(v, &format!("{KNOWN}{repository}"))? {
        None => Ok(BTreeMap::new()),
        Some(raw) => serde_json::from_slice(&raw)
            .map_err(|_| bad("the list of people you know does not read")),
    }
}

/// Adds one of them.
pub fn trust(v: &Vault, repository: &str, name: &str, who: Person) -> Result<()> {
    let mut all = known(v, repository)?;
    if all.insert(name.into(), who) != Some(who) {
        let raw = serde_json::to_vec(&all).map_err(|e| bad(e.to_string()))?;
        v.put(&format!("{KNOWN}{repository}"), raw.as_slice())?;
    }
    Ok(())
}

/// One key of a ring.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RingKey {
    key: String,
    /// Who brought it.
    by: Person,
}

/// Someone who can read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    /// Their key.
    pub key: Person,
    /// The members on whose word they are there. The first one's is their own.
    pub by: BTreeSet<Person>,
}

impl Member {
    fn of(key: Person, by: impl IntoIterator<Item = Person>) -> Member {
        Member {
            key,
            by: by.into_iter().take(MAX_WORD).collect(),
        }
    }

    /// Whether they are there on the word of one of `gone`. Whoever is there
    /// on that of as many as can be written down may be on anybody's.
    fn rests_on(&self, gone: &BTreeSet<Person>) -> bool {
        self.by.len() >= MAX_WORD || !self.by.is_disjoint(gone)
    }
}

/// A repository's keys and who has them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ring {
    repository: String,
    /// One more than that of the ring its maker had.
    pub number: u64,
    /// The oldest first. New files are sealed with the last one.
    keys: Vec<RingKey>,
    /// By name.
    pub members: BTreeMap<String, Member>,
    /// Members who may go by another list, each with who made that one. It goes
    /// from ring to ring, also to whoever comes later and cannot see it, until
    /// that member makes a ring that the others go along ([`Kept::step`]).
    doubts: BTreeMap<Person, Person>,
}

/// Whether `name` is one that people can tell apart from others on any screen
/// and type: also what a host takes as the name of an account.
pub fn is_name(name: &str) -> bool {
    let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    let edge = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    name.len() <= 64
        && name.chars().all(ok)
        && edge(name.chars().next())
        && edge(name.chars().last())
}

/// What `name` looks like at a glance: equal for two that can be taken for
/// each other.
fn looks(name: &str) -> String {
    let like = |c| match c {
        '0' | 'O' => 'o',
        '1' | 'I' => 'l',
        c => c.to_ascii_lowercase(),
    };
    let s: String = name.chars().map(like).collect();
    let s = s.replace("rn", "m").replace("vv", "w");
    s.replace(['-', '_', '.'], "")
}

/// `name` as one that [`is_name`] takes, for a person's own.
fn tidy(name: &str) -> String {
    let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    let s: String = name.chars().map(|c| if ok(c) { c } else { '-' }).collect();
    let s: String = s.trim_matches(['-', '_', '.']).chars().take(64).collect();
    let s = s.trim_end_matches(['-', '_', '.']);
    if s.is_empty() { "me" } else { s }.into()
}

impl Ring {
    /// The first ring of a repository, for one person.
    pub fn first(repository: &str, name: &str, me: &Me) -> Result<Ring> {
        let own = Member::of(me.public, [me.public]);
        let mut r = Ring {
            repository: repository.into(),
            number: 1,
            keys: Vec::new(),
            members: BTreeMap::from([(tidy(name), own)]),
            doubts: BTreeMap::new(),
        };
        r.new_key(me.public)?;
        Ok(r)
    }

    fn new_key(&mut self, by: Person) -> Result<()> {
        let k = Key::generate()?;
        self.keys.push(RingKey {
            key: crypto::hex(k.expose()),
            by,
        });
        Ok(())
    }

    /// Says what is wrong with this as a ring of `repository`. All that makes,
    /// sends, opens or keeps one asks here, so what one person can send is what
    /// everybody takes, and nobody else has to guess.
    pub fn check(&self, repository: &str) -> Result<()> {
        if self.repository != repository {
            return Err(bad("this is the list of another repository"));
        }
        if self.number == 0 || self.number > LAST {
            return Err(bad(
                "the list of who can read the private files has a number after which there is none: nothing was changed",
            ));
        }
        self.check_people()?;
        let mut have = HashSet::new();
        let whole = |k: &RingKey| {
            k.key.len() == 64 && k.key.bytes().all(|b| b"0123456789abcdef".contains(&b))
        };
        if self.keys.is_empty()
            || self.too_many()
            || !self.keys.iter().all(|k| whole(k) && have.insert(&k.key))
            || self.raw()?.len() > MAX_TEXT
        {
            return Err(bad("the keys of the private files do not read"));
        }
        Ok(())
    }

    fn check_people(&self) -> Result<()> {
        if self.members.is_empty() || self.members.len() > MAX_MEMBERS {
            return Err(bad(format!(
                "{MAX_MEMBERS} people at most can read a repository's private files"
            )));
        }
        let mut seen: HashMap<String, &str> = HashMap::new();
        let mut keys = BTreeSet::new();
        // By what a key's file is called: two of those are one as well.
        let mut files = HashSet::new();
        for (name, m) in &self.members {
            if !is_name(name) {
                return Err(bad(
                    "a name among those who can read is 1 to 64 letters, digits, `-`, `_` or `.`, and starts and ends with a letter or digit: take the one the host has for them",
                ));
            }
            if let Some(other) = seen.insert(looks(name), name) {
                return Err(bad(format!(
                    "{name} looks too much like {other}, who can read the private files already: take another name"
                )));
            }
            keys.insert(m.key);
            if !files.insert(m.key.short()) {
                return Err(bad(format!(
                    "the key of {name} is there already, under another name"
                )));
            }
            m.key.usable()?;
        }
        for (name, m) in &self.members {
            if m.by.is_empty() || m.by.len() > MAX_WORD || !m.by.is_subset(&keys) {
                return Err(bad(format!("nobody here answers for {name}")));
            }
        }
        if !self.doubts.keys().all(|p| keys.contains(p)) {
            return Err(bad(
                "the list of who can read the private files does not read",
            ));
        }
        Ok(())
    }

    /// Whether `who` is a member.
    pub fn has(&self, who: Person) -> bool {
        self.name_of(who).is_some()
    }

    /// The name of the member with this key.
    pub fn name_of(&self, who: Person) -> Option<&str> {
        let mut all = self.members.iter();
        all.find(|(_, m)| m.key == who).map(|(n, _)| n.as_str())
    }

    /// The names of those here whose key `other` does not have.
    pub fn not_in(&self, other: &Ring) -> Vec<String> {
        let all = self.members.iter().filter(|(_, m)| !other.has(m.key));
        all.map(|(n, _)| n.clone()).collect()
    }

    /// Of those, whom neither a member of `other` let in, nor somebody let in
    /// by one, and so on.
    pub fn on_no_word_of(&self, other: &Ring) -> Vec<String> {
        let mut known: BTreeSet<Person> = other.members.values().map(|m| m.key).collect();
        loop {
            let all = self.members.values();
            let more = all.filter(|m| !known.contains(&m.key) && m.by.is_subset(&known));
            let more: Vec<Person> = more.map(|m| m.key).collect();
            if more.is_empty() {
                break;
            }
            known.extend(more);
        }
        let all = self.members.iter().filter(|(_, m)| !known.contains(&m.key));
        all.map(|(n, _)| n.clone()).collect()
    }

    /// On whose word `m` is there, by name.
    pub fn word(&self, m: &Member) -> Vec<String> {
        let name = |p: &Person| self.name_of(*p).map(String::from);
        m.by.iter().filter_map(name).collect()
    }

    /// The same members and the same keys.
    pub fn same(&self, other: &Ring) -> bool {
        let keys =
            |r: &Ring| -> BTreeSet<String> { r.keys.iter().map(|k| k.key.clone()).collect() };
        let people = |r: &Ring| -> BTreeMap<String, Person> {
            r.members.iter().map(|(n, m)| (n.clone(), m.key)).collect()
        };
        people(self) == people(other) && keys(self) == keys(other)
    }

    /// As someone may send it who hides them.
    #[cfg(test)]
    pub fn clear_doubts(&mut self) {
        self.doubts.clear();
    }

    /// Whether there are more keys than a ring may have.
    pub fn too_many(&self) -> bool {
        self.keys.len() > MAX_KEYS
    }

    /// Drops keys until there are no more than that, never the newest. Taking
    /// someone out must not fail because they filled it. First those that seal
    /// nothing there (`used`: by [`key_id`]), then what people brought who are
    /// no members, the latest first, then the latest of whoever brought most.
    pub fn thin(&mut self, used: &HashSet<String>) -> Result<()> {
        let Some(over) = self.keys.len().checked_sub(MAX_KEYS) else {
            return Ok(());
        };
        let people: BTreeSet<Person> = self.members.values().map(|m| m.key).collect();
        let (mut first, mut rest) = (Vec::new(), BTreeMap::<Person, Vec<usize>>::new());
        let old = self.keys.len() - 1;
        for (n, k) in self.keys().take(old).enumerate() {
            let (used, by) = (used.contains(&k?.0), self.keys[n].by);
            match (used, people.contains(&by)) {
                (true, true) => rest.entry(by).or_default().push(n),
                (used, member) => first.push((used, member, std::cmp::Reverse(n))),
            }
        }
        first.sort_unstable();
        let mut out: HashSet<usize> = first.iter().take(over).map(|f| f.2.0).collect();
        while out.len() < over {
            let most = rest
                .values_mut()
                .max_by_key(|v| (v.len(), v.last().copied()));
            match most.and_then(Vec::pop) {
                Some(n) => out.insert(n),
                None => return Err(bad("a ring without room for a key")),
            };
        }
        let mut n = 0;
        self.keys.retain(|_| (!out.contains(&n), n += 1).0);
        Ok(())
    }

    fn keys(&self) -> impl DoubleEndedIterator<Item = Result<(String, Key)>> {
        self.keys.iter().map(RingKey::read)
    }

    /// The key for new files and its id.
    pub fn newest(&self) -> Result<(String, Key)> {
        self.keys()
            .next_back()
            .ok_or_else(|| bad("a ring without keys"))?
    }

    /// All its keys by their id.
    pub fn keyring(&self) -> Result<HashMap<String, Key>> {
        self.keys().collect()
    }

    fn raw(&self) -> Result<Zeroizing<Vec<u8>>> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|e| bad(e.to_string()))
    }

    fn about(repository: &str, number: u64) -> Vec<u8> {
        format!("{repository}\n{number}\n").into_bytes()
    }

    /// For all its members' eyes, from `me`.
    pub fn seal(&self, me: &Me) -> Result<Sealed> {
        self.check(&self.repository)?;
        let key = Key::generate()?;
        let about = Ring::about(&self.repository, self.number);
        let text = crypto::seal(&body_key(&key), &about, &self.raw()?)?;
        let all = [MAGIC, &tag_of(&key), &text].concat();
        let id = blob_id(&all);
        let to = |m: &Member| {
            let head = header(me, m.key, &self.repository, self.number, &key, &id)?;
            Ok((m.key, head))
        };
        let each = self.members.values().map(to).collect::<Result<_>>()?;
        Ok(Sealed { all, each })
    }

    /// Who says to have made the ring that this is one member's part of, and
    /// its number, if it can be such a part. Only a hint until it opens:
    /// anybody can make such bytes.
    pub fn peek(header: &[u8]) -> Option<(Person, u64)> {
        let rest = header.strip_prefix(MAGIC)?;
        let (from, rest) = rest.split_at_checked(32)?;
        let (number, rest) = rest.split_first_chunk()?;
        let (enc, _) = rest.split_at_checked(32)?;
        <Dh as Kem>::EncappedKey::from_bytes(enc).ok()?;
        let from = Person::new(from).ok()?;
        (header.len() == HEADER).then_some((from, u64::from_be_bytes(*number)))
    }

    /// Opens what [`Ring::seal`] made, with the `header` for `me`. `id` is that
    /// of the stored bytes of the rest, which `all` reads: only once the header
    /// is by whom it says, or anybody could make people read much for nothing.
    /// Whether its maker's word counts is for the caller to say.
    pub fn open(
        me: &Me,
        repository: &str,
        header: &[u8],
        id: &str,
        all: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Result<(Person, Ring)> {
        let no = || bad("a ring that does not read");
        let (from, number) = Ring::peek(header).ok_or_else(no)?;
        let key = key_in(me, repository, header, id)?;
        let all = all().filter(|a| a.len() <= MAX_BODY).ok_or_else(no)?;
        let rest = all.strip_prefix(MAGIC).ok_or_else(no)?;
        let (tag, text) = rest.split_at_checked(TAG).ok_or_else(no)?;
        // Or one text could be made that two keys open to two lists.
        if !crypto::ct_eq(tag, &tag_of(&key)) {
            return Err(no());
        }
        let about = Ring::about(repository, number);
        let raw = crypto::open(&body_key(&key), &about, text).map(Zeroizing::new)?;
        let r: Ring = serde_json::from_slice(&raw).map_err(|_| no())?;
        r.check(repository)?;
        if r.number != number || !r.has(me.public) || !r.has(from) {
            return Err(no());
        }
        Ok((from, r))
    }
}

/// A ring as it is stored.
pub struct Sealed {
    /// The list and the keys, once.
    pub all: Vec<u8>,
    /// What opens it, for each member.
    pub each: Vec<(Person, Vec<u8>)>,
}

fn body_key(key: &Key) -> Key {
    key.derive("sourcecontrol ring body v1")
}

/// Says which key opens a ring without giving it away. The cipher alone
/// doesn't: two keys can be found that open the same bytes.
fn tag_of(key: &Key) -> [u8; TAG] {
    blake3::derive_key("sourcecontrol 2026-12 ring key tag v1", key.expose())
}

/// `id`: the hash of the ring's bytes, as the stored file is called. Whoever
/// stores a file checks that it has the bytes its name says.
fn about_header(repository: &str, number: u64, id: &str) -> Vec<u8> {
    let mut a = Ring::about(repository, number);
    a.extend_from_slice(id.as_bytes());
    a
}

/// The part of a ring for `to`: `key`, which opens exactly the bytes with the
/// hash `id`.
fn header(
    me: &Me,
    to: Person,
    repository: &str,
    number: u64,
    key: &Key,
    id: &str,
) -> Result<Vec<u8>> {
    let from = OpModeS::<Dh>::Auth((me.secret.clone(), me.public.key()?));
    let (enc, sealed) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Dh>(
        &from,
        &to.key()?,
        INFO,
        key.expose(),
        &about_header(repository, number, id),
    )
    .map_err(|_| bad("the ring could not be sealed"))?;
    Ok([
        MAGIC,
        &me.public.0,
        &number.to_be_bytes(),
        &enc.to_bytes(),
        &sealed,
    ]
    .concat())
}

/// The key in a [`header`] for `me`, if whoever it names as its maker made it
/// for this repository, this number and exactly the bytes with the hash `id`.
fn key_in(me: &Me, repository: &str, header: &[u8], id: &str) -> Result<Key> {
    let no = || bad("a ring that does not read");
    let (from, number) = Ring::peek(header).ok_or_else(no)?;
    let (enc, sealed) = header[MAGIC.len() + 40..].split_at(32);
    let enc = <Dh as Kem>::EncappedKey::from_bytes(enc).map_err(|_| no())?;
    let raw = single_shot_open::<ChaCha20Poly1305, HkdfSha256, Dh>(
        &OpModeR::Auth(from.key()?),
        &me.secret,
        &enc,
        INFO,
        sealed,
        &about_header(repository, number, id),
    )
    .map(Zeroizing::new)
    .map_err(|_| no())?;
    Ok(Key::from_slice(&raw)?)
}

impl RingKey {
    fn read(&self) -> Result<(String, Key)> {
        let raw = Zeroizing::new(crypto::unhex(&self.key).unwrap_or_default());
        let key = Key::from_slice(&raw)?;
        Ok((key_id(&key), key))
    }
}

/// What a person has of a repository's rings, in their vault.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// The one that counts.
    pub ring: Ring,
    /// Every key they ever had here, in the order in which those came. They
    /// open what is there, also when a later ring had no room for them.
    all: Vec<RingKey>,
    /// Who was taken out, by what name and by whom.
    out: BTreeMap<Person, (String, String)>,
    /// Which rings they went along, each by the id of its stored bytes, the
    /// newest last.
    line: Vec<String>,
    /// What changed about who can read, when, the newest last.
    pub log: Vec<(u64, String)>,
    /// Where the newest of them is on the host. 0: not known.
    pub at: u64,
    /// For whom the person whose word they began with had made rings before,
    /// which they cannot read. It says nothing, unless that person goes.
    before: BTreeMap<Person, Person>,
}

/// Which change to make to a ring besides the first one named.
#[derive(Debug, Clone, Default)]
pub struct Choice {
    /// Stay, though they are there on the word of someone who goes: this
    /// person answers for them now.
    pub keep: Vec<String>,
    /// The rest of those go too.
    pub with_theirs: bool,
    /// Only if the person named has this key now, or nobody has that name. What
    /// someone agreed to was about that one.
    pub instead_of: Option<Holder>,
}

/// Who has a name among those who can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// Nobody.
    Nobody,
    /// Whoever has this key.
    Key(Person),
}

impl std::str::FromStr for Holder {
    type Err = RingError;
    fn from_str(s: &str) -> Result<Holder> {
        match s.trim() {
            "nobody" => Ok(Holder::Nobody),
            s => Person::read(s).map(Holder::Key),
        }
    }
}

impl Choice {
    /// Refuses when `name` is not whom the person was asked about.
    fn is_about(&self, ring: &Ring, name: &str) -> Result<()> {
        let now = ring
            .members
            .get(name)
            .map_or(Holder::Nobody, |m| Holder::Key(m.key));
        match self.instead_of {
            Some(h) if h != now => Err(bad(format!(
                "nothing was changed: who can read the private files is another list by now, and {name} there is {}. Look at it again first",
                match now {
                    Holder::Nobody => "nobody".into(),
                    Holder::Key(k) => format!("whoever has the key {k}"),
                }
            ))),
            _ => Ok(()),
        }
    }
}

/// What letting someone in or taking someone out would do.
#[derive(Debug, Clone, Serialize)]
pub struct Foreseen {
    /// The key that has the name now.
    pub had: Option<Person>,
    /// It is there already: nothing would change.
    pub same: bool,
    /// Who would go along, each with their key and on whose word they are there.
    pub along: BTreeMap<String, (Person, Vec<String>)>,
}

impl Kept {
    fn entry(repository: &str) -> String {
        format!("sc-ring/{repository}")
    }

    /// What this person begins with: a ring of their own, `made` just now.
    pub fn begin(made: Ring, me: &Me) -> Kept {
        Kept::step(None, made, me.public, "", 0).0
    }

    /// What this vault has for `repository`.
    pub fn find(v: &Vault, repository: &str) -> Result<Option<Kept>> {
        let Some(raw) = get(v, &Kept::entry(repository))? else {
            return Ok(None);
        };
        let no = |_| bad("this repository's keys in the vault do not read");
        let k: Kept = serde_json::from_slice(&raw).map_err(|e| no(bad(e.to_string())))?;
        k.ring.check(repository).map_err(no)?;
        Ok(Some(k))
    }

    /// Keeps it in this vault.
    pub fn keep(&self, v: &Vault) -> Result<()> {
        self.ring.check(&self.ring.repository)?;
        let raw = serde_json::to_vec(self).map(Zeroizing::new);
        let raw = raw.map_err(|e| bad(e.to_string()))?;
        v.put(&Kept::entry(&self.ring.repository), raw.as_slice())?;
        Ok(())
    }

    /// Every key by its id.
    pub fn keyring(&self) -> Result<HashMap<String, Key>> {
        self.all.iter().map(RingKey::read).collect()
    }

    /// The stored bytes of the newest ring on this person's way.
    pub fn newest_id(&self) -> Option<&str> {
        self.line.last().map(String::as_str)
    }

    /// Whether they went along the ring with these stored bytes.
    pub fn went_along(&self, id: &str) -> bool {
        self.line.iter().any(|l| l == id)
    }

    /// Who took `who` out, as far as this person saw.
    pub fn taken_out_by(&self, who: Person) -> Option<&str> {
        self.out.get(&who).map(|(_, by)| by.as_str())
    }

    /// What `who` is called here, or was.
    pub fn name_of(&self, who: Person) -> Option<&str> {
        let was = || self.out.get(&who).map(|(n, _)| n.as_str());
        self.ring.name_of(who).or_else(was)
    }

    /// Goes on to `ring`, made by `maker`, whose stored bytes have the id `id`
    /// and are at `at`. `had`: what this person had until now. Its maker's
    /// word for who is there on whose is not simply believed: who was there
    /// before stays there on the same people's word, and `maker` answers for
    /// everything else. Returns what changed, for people to read.
    pub fn step(
        had: Option<Kept>,
        ring: Ring,
        maker: Person,
        id: &str,
        at: u64,
    ) -> (Kept, Vec<String>) {
        let was = had.as_ref().map(|h| &h.ring);
        let news = was.map_or_else(Vec::new, |w| news(w, &ring, maker));
        let people: BTreeSet<Person> = ring.members.values().map(|m| m.key).collect();
        let mut new = ring.clone();
        for (name, m) in &mut new.members {
            let before = was
                .and_then(|w| w.members.get(name))
                .filter(|w| w.key == m.key);
            let first = was.is_none() && m.key == maker;
            let by: BTreeSet<Person> = match before {
                Some(b) if b.by.is_subset(&people) => b.by.clone(),
                Some(b) => {
                    let left = b.by.intersection(&people);
                    left.chain(&m.by).copied().chain([maker]).collect()
                }
                None if first => m.by.clone(),
                None => m.by.iter().copied().chain([maker]).collect(),
            };
            *m = Member::of(m.key, by);
        }
        // Whoever makes a ring that this person goes along goes by the same one.
        let doubts = was.iter().flat_map(|w| &w.doubts).chain(&ring.doubts);
        let doubts = doubts.filter(|(p, _)| **p != maker && people.contains(p));
        let mut all = BTreeMap::new();
        for (p, by) in doubts {
            all.entry(*p).or_insert(*by);
        }
        new.doubts = all;
        let mut k = had.unwrap_or_else(|| Kept {
            ring: ring.clone(),
            all: ring.keys.clone(),
            out: BTreeMap::new(),
            line: Vec::new(),
            log: Vec::new(),
            at: 0,
            before: BTreeMap::new(),
        });
        let by = ring.name_of(maker).unwrap_or("someone").to_string();
        for (name, m) in &k.ring.members {
            if !people.contains(&m.key) {
                k.out.insert(m.key, (name.clone(), by.clone()));
            }
        }
        k.out.retain(|p, _| !people.contains(p));
        while k.out.len() > MAX_KEYS {
            k.out.pop_first();
        }
        k.learn(&ring, maker);
        // Those that this one lacks go with the next, or nobody else could
        // open what they seal. If there is room: its maker may have had none.
        let theirs: HashSet<&String> = ring.keys.iter().map(|k| &k.key).collect();
        let lacking = k.all.iter().filter(|k| !theirs.contains(&k.key));
        let lacking: Vec<RingKey> = lacking.cloned().collect();
        new.keys = ring.keys;
        if new.keys.len() + lacking.len() <= MAX_KEYS {
            new.keys.splice(0..0, lacking);
        }
        k.before.remove(&maker);
        for (p, by) in &k.before {
            if people.contains(p) && !people.contains(by) {
                new.doubts.entry(*p).or_insert(*by);
            }
        }
        k.ring = new;
        k.line.push(id.into());
        let long = k.line.len().saturating_sub(LINE);
        k.line.drain(..long);
        k.at = at;
        // Whoever was told may have been an agent with this vault.
        k.log.extend(news.iter().map(|n| (now(), n.clone())));
        let long = k.log.len().saturating_sub(LOG);
        k.log.drain(..long);
        (k, news)
    }

    /// Notes that there is a ring from `by` for `who`, a member, that this person
    /// cannot read.
    pub fn doubt(&mut self, who: Person, by: Person) {
        if self.ring.has(who) {
            self.ring.doubts.insert(who, by);
        }
    }

    /// The same of what was there when this person began, on the word of
    /// `first`: what others made then, `first` could read and has said.
    pub fn doubt_before(&mut self, first: Person, rings: &[(Person, Person)]) {
        let theirs = rings.iter().filter(|(_, by)| *by == first);
        self.before.extend(theirs.take(MAX_KEYS).copied());
    }

    /// Who may go by another list than this person, `me`, and who made that
    /// one. That can be someone who hides that others were taken out or let in;
    /// it can also be bytes that anybody made up. It ends when they make a
    /// ring on top of this person's list, as [`crate::remote::Remote::accept`]
    /// does.
    pub fn doubts(&self, me: Person) -> Vec<(String, String)> {
        let all = self.ring.doubts.iter().filter(|(p, _)| **p != me);
        let name = |p: &Person| self.name_of(*p).map_or_else(|| p.short(), String::from);
        let mut all: Vec<_> = all.map(|(p, by)| (name(p), name(by))).collect();
        all.sort();
        all
    }

    /// Takes the keys of `other`, made by `maker`, that are lacking here.
    fn learn(&mut self, other: &Ring, maker: Person) {
        let have: HashSet<String> = self.all.iter().map(|k| k.key.clone()).collect();
        let new = other.keys.iter().filter(|k| !have.contains(&k.key));
        self.all.extend(new.map(|k| RingKey {
            key: k.key.clone(),
            by: maker,
        }));
        let used: HashSet<&String> = self
            .ring
            .keys
            .iter()
            .chain(&other.keys)
            .map(|k| &k.key)
            .collect();
        let mut over = self.all.len().saturating_sub(2 * MAX_KEYS);
        let mut keep: Vec<bool> = vec![true; self.all.len()];
        for (n, k) in self.all.iter().enumerate().rev() {
            if over > 0 && !used.contains(&k.key) {
                (keep[n], over) = (false, over - 1);
            }
        }
        let mut n = 0;
        self.all.retain(|_| (keep[n], n += 1).0);
    }

    /// The same for a ring beside this person's own, with the same number:
    /// each was made from the one before, as after an older backup was put
    /// back. Their list stays; new files are still sealed with their own
    /// newest key.
    pub fn beside(&mut self, other: &Ring, maker: Person) {
        self.learn(other, maker);
        let have: HashSet<&String> = self.ring.keys.iter().map(|k| &k.key).collect();
        let theirs: HashSet<&String> = other.keys.iter().map(|k| &k.key).collect();
        let new = |k: &&RingKey| theirs.contains(&k.key) && !have.contains(&k.key);
        let new: Vec<RingKey> = self.all.iter().filter(new).cloned().collect();
        if self.ring.keys.len() + new.len() <= MAX_KEYS {
            self.ring.keys.splice(0..0, new);
        }
    }

    /// The same list as the next ring, with every key there is.
    pub fn again(&self) -> Result<Ring> {
        let mut r = self.ring.clone();
        r.number = r.number.saturating_add(1);
        let newest = r.keys.last().map(|k| k.key.clone());
        // From `all`: who brought a key is what this person saw, not what the
        // maker of the ring said.
        let (last, old) = self
            .all
            .iter()
            .cloned()
            .partition(|k| Some(&k.key) == newest.as_ref());
        r.keys = old;
        r.keys.extend::<Vec<RingKey>>(last);
        Ok(r)
    }

    /// The next ring, with one more person, who can read all there is. Another
    /// key for a name takes the place of the old one: that one may be lost, so
    /// whoever has it reads nothing new.
    pub fn with(&self, me: &Me, name: &str, who: Person, choice: &Choice) -> Result<Ring> {
        choice.is_about(&self.ring, name)?;
        if let Some(other) = self.ring.name_of(who).filter(|n| *n != name) {
            return Err(bad(format!("{other} has that key here")));
        }
        let mut r = self.again()?;
        match self.ring.members.get(name).map(|m| m.key) {
            Some(old) if old == who => return Ok(r),
            Some(_) if self.ring.name_of(me.public) == Some(name) => {
                return Err(bad(format!(
                    "{name} is you, with the key on this computer. From the other computer: share it under another name first (`{name}-2`), and take the old one out there"
                )));
            }
            Some(old) => self.take_out(me, &mut r, old, name, choice)?,
            None => {}
        }
        r.members.insert(name.into(), Member::of(who, [me.public]));
        r.check_people()?;
        Ok(r)
    }

    /// The next ring without one of them, and with a new key for what follows.
    pub fn without(&self, me: &Me, name: &str, choice: &Choice) -> Result<Ring> {
        choice.is_about(&self.ring, name)?;
        let Some(member) = self.ring.members.get(name) else {
            // Who has a second key can take the first out with it, and stay.
            let was = self.out.values().filter(|(n, _)| n == name);
            let by: BTreeSet<&str> = was.map(|(_, by)| by.as_str()).collect();
            let by: Vec<String> = by.into_iter().map(String::from).collect();
            return Err(bad(match by.is_empty() {
                true => format!("{name} is no member here"),
                false => format!(
                    "{name} is out already, taken out by {}. If that was not somebody whose key you know, take them out too: `sc private members` says on whose word each is there",
                    list(&by)
                ),
            }));
        };
        let gone = member.key;
        if gone == me.public {
            return Err(bad(
                "someone else has to take you out: whoever makes the new key knows it",
            ));
        }
        let mut r = self.again()?;
        self.take_out(me, &mut r, gone, name, choice)?;
        Ok(r)
    }

    /// What [`Kept::with`] would do for `who`, or [`Kept::without`] for nobody.
    /// The same code answers, with everybody going who would.
    pub fn foresee(
        &self,
        me: &Me,
        name: &str,
        who: Option<Person>,
        choice: &Choice,
    ) -> Result<Foreseen> {
        let all = Choice {
            with_theirs: true,
            ..choice.clone()
        };
        let then = match who {
            Some(who) => self.with(me, name, who, &all)?,
            None => self.without(me, name, &all)?,
        };
        let had = self.ring.members.get(name).map(|m| m.key);
        let gone = self.ring.members.iter();
        let gone = gone.filter(|(n, m)| *n != name && !then.has(m.key));
        Ok(Foreseen {
            had,
            same: who.is_some() && had == who,
            along: gone
                .map(|(n, m)| (n.clone(), (m.key, self.ring.word(m))))
                .collect(),
        })
    }

    /// Takes the key `gone` out of `r`, and with it everybody who is there on
    /// the word of someone who goes, or an entry they made for themselves
    /// would stay. Whom this person keeps is there on their word from now on.
    fn take_out(
        &self,
        me: &Me,
        r: &mut Ring,
        gone: Person,
        name: &str,
        choice: &Choice,
    ) -> Result<()> {
        for k in &choice.keep {
            if k == name || !r.members.contains_key(k) {
                return Err(bad(format!("--keep {k}: {k} is not among those who stay")));
            }
        }
        let mut all = BTreeSet::from([gone]);
        let stays = |n: &String, m: &Member| m.key == me.public || choice.keep.contains(n);
        loop {
            let more = r
                .members
                .iter()
                .filter(|(n, m)| !all.contains(&m.key) && !stays(n, m) && m.rests_on(&all));
            let more: Vec<Person> = more.map(|(_, m)| m.key).collect();
            if more.is_empty() {
                break;
            }
            all.extend(more);
        }
        if all.len() > 1 && !choice.with_theirs {
            let others = r.members.iter();
            let others = others.filter(|(_, m)| all.contains(&m.key) && m.key != gone);
            let say = |(n, m): (&String, &Member)| (n.clone(), self.ring.word(m));
            return Err(RingError::Others(others.map(say).collect()));
        }
        r.members.retain(|_, m| !all.contains(&m.key));
        r.doubts.retain(|p, _| !all.contains(p));
        for m in r.members.values_mut() {
            if m.rests_on(&all) {
                *m = Member::of(m.key, [me.public]);
            }
        }
        r.new_key(me.public)
    }
}

fn now() -> u64 {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    t.map_or(0, |t| t.as_secs())
}

/// What `now`, made by `maker`, changes of `was`.
fn news(was: &Ring, now: &Ring, maker: Person) -> Vec<String> {
    let by = now.name_of(maker).unwrap_or("someone");
    let (mut came, mut gone, mut other) = (Vec::new(), Vec::new(), Vec::new());
    for (n, m) in &now.members {
        match was.members.get(n) {
            None => came.push(n.clone()),
            Some(w) if w.key != m.key => other.push(n.clone()),
            Some(_) => {}
        }
    }
    let mut on_theirs = Vec::new();
    for (n, m) in &was.members {
        if !now.members.contains_key(n) {
            gone.push(n.clone());
        }
        let let_in = was.members.values().find(|w| w.key == maker);
        if !now.has(m.key) && m.key != maker && let_in.is_some_and(|w| w.by.contains(&m.key)) {
            on_theirs.push(n.clone());
        }
    }
    let mut out = Vec::new();
    if !came.is_empty() {
        out.push(format!("{by} let {} in", list(&came)));
    }
    if !gone.is_empty() {
        out.push(format!("{by} took {} out", list(&gone)));
    }
    if !other.is_empty() {
        out.push(format!(
            "{by} put another key in the place of that of {}",
            list(&other)
        ));
    }
    if !on_theirs.is_empty() {
        out.push(format!(
            "{by} was there on the word of {} until then",
            list(&on_theirs)
        ));
    }
    out
}

impl Kept {
    /// Whether `ring` has a key of this list under another name. Whoever takes
    /// a person out by name would then take out the wrong one.
    pub fn renamed_in(&self, ring: &Ring) -> bool {
        let mut all = self.ring.members.iter();
        all.any(|(n, m)| ring.name_of(m.key).is_some_and(|now| now != n))
    }
}

/// A name for a key that says nothing about it.
pub fn key_id(k: &Key) -> String {
    let id = k.derive("sourcecontrol ring key id v1");
    crypto::hex(&id.expose()[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn someone() -> (tempfile::TempDir, Vault, Me) {
        let d = tempfile::tempdir().unwrap();
        let v = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
        let me = Me::in_vault(&v).unwrap();
        (d, v, me)
    }

    fn open(me: &Me, repository: &str, header: &[u8], all: &[u8]) -> Result<(Person, Ring)> {
        Ring::open(me, repository, header, &blob_id(all), || Some(all.to_vec()))
    }

    fn me() -> Me {
        Me::of(&Dh::gen_keypair().0.to_bytes()).unwrap()
    }

    fn one(name: &str, me: &Me) -> Kept {
        Kept::begin(Ring::first("repo", name, me).unwrap(), me)
    }

    /// `k` after `ring` by `maker`.
    fn after(k: &Kept, ring: Ring, maker: &Me) -> Kept {
        Kept::step(Some(k.clone()), ring, maker.public, "x", 1).0
    }

    fn names(r: &Ring) -> String {
        r.members.keys().cloned().collect::<Vec<_>>().join(" ")
    }

    fn word(k: &Kept, name: &str) -> String {
        k.ring.word(&k.ring.members[name]).join(" ")
    }

    fn keep(names: &[&str]) -> Choice {
        Choice {
            keep: names.iter().map(|n| n.to_string()).collect(),
            with_theirs: false,
            instead_of: None,
        }
    }

    const ALL: Choice = Choice {
        keep: Vec::new(),
        with_theirs: true,
        instead_of: None,
    };

    /// Lets each of `more` in, one after the other: (who does it, name, whom).
    fn team(first: (&str, &Me), more: &[(&Me, &str, &Me)]) -> Kept {
        let mut k = one(first.0, first.1);
        for (by, name, who) in more {
            let r = k.with(by, name, who.public, &Choice::default()).unwrap();
            r.check("repo").unwrap();
            k = after(&k, r, by);
        }
        k
    }

    #[test]
    fn a_persons_key_stays_and_reads_back() {
        let (_d, v, me) = someone();
        assert_eq!(Me::in_vault(&v).unwrap().public, me.public);
        let t = me.public.to_string();
        assert_eq!(Person::read(&format!(" {t}\n")).unwrap(), me.public);
        for no in [
            &t[..t.len() - 1],
            &t[1..],
            "",
            PERSON,
            &t.replace("v1", "v2"),
        ] {
            assert!(Person::read(no).is_err(), "{no}");
        }
        let mut other = t.clone();
        let c = if other.ends_with('0') { "1" } else { "0" };
        other.replace_range(other.len() - 1.., c);
        assert!(Person::read(&other).is_err());
    }

    #[test]
    fn t355_a_ring_opens_only_for_a_member_and_says_who_made_it() {
        let (ada, bob, eve) = (me(), me(), me());
        let k = team(("ada", &ada), &[(&ada, "bob", &bob)]);
        let s = k.ring.seal(&ada).unwrap();
        let to = |who: &Me| {
            let part = s.each.iter().find(|e| e.0 == who.public);
            part.map(|e| e.1.clone())
        };
        let his = to(&bob).unwrap();
        assert_eq!(his.len(), HEADER);
        assert!(to(&eve).is_none());
        let (maker, got) = open(&bob, "repo", &his, &s.all).unwrap();
        assert!(maker == ada.public && got == k.ring);
        // Nobody else opens it, and it is for this repository.
        assert!(open(&eve, "repo", &his, &s.all).is_err());
        assert!(open(&ada, "repo", &his, &s.all).is_err());
        assert!(open(&bob, "other", &his, &s.all).is_err());
        // Eve, who runs the host, makes one up and signs it with ada's name.
        let fake = one("bob", &bob).ring.seal(&eve).unwrap();
        let mut head = fake.each[0].1.clone();
        assert_eq!(Ring::peek(&head), Some((eve.public, 1)));
        head[MAGIC.len()..MAGIC.len() + 32].copy_from_slice(&ada.public.0);
        assert!(open(&bob, "repo", &head, &fake.all).is_err());
        // One by someone who is not in it, or that leaves out the reader, is
        // no ring, although it is what they sealed.
        let of = |k: &Kept, by: &Me, to: &Me| {
            let key = Key::generate().unwrap();
            let raw = k.ring.raw().unwrap();
            let text = crypto::seal(&body_key(&key), &Ring::about("repo", k.ring.number), &raw);
            let all = [MAGIC, &tag_of(&key), &text.unwrap()].concat();
            let head = header(by, to.public, "repo", k.ring.number, &key, &blob_id(&all)).unwrap();
            open(to, "repo", &head, &all).is_ok()
        };
        assert!(of(&k, &ada, &bob));
        assert!(!of(&k, &eve, &bob) && !of(&one("ada", &ada), &ada, &bob));
    }

    /// What is too long is not read as a list, whoever made it.
    #[test]
    fn t380_a_ring_with_padding_is_none() {
        let ada = me();
        let r = one("ada", &ada).ring;
        let of = |n: usize| {
            let key = Key::generate().unwrap();
            let mut raw = r.raw().unwrap().to_vec();
            raw.resize(n, b' ');
            let text = crypto::seal(&body_key(&key), &Ring::about("repo", 1), &raw).unwrap();
            let all = [MAGIC, &tag_of(&key), &text].concat();
            let id = blob_id(&all);
            let head = header(&ada, ada.public, "repo", 1, &key, &id).unwrap();
            open(&ada, "repo", &head, &all).is_ok()
        };
        assert!(of(MAX_TEXT) && !of(MAX_TEXT + 1));
    }

    /// Nobody but a member's word makes a person read what is long.
    #[test]
    fn t380_a_ring_is_read_only_once_its_header_is_by_whom_it_says() {
        let (ada, eve) = (me(), me());
        let s = one("ada", &ada).ring.seal(&eve).unwrap();
        let mut head = s.each[0].1.clone();
        head[MAGIC.len()..MAGIC.len() + 32].copy_from_slice(&ada.public.0);
        let r = Ring::open(&ada, "repo", &head, &blob_id(&s.all), || {
            panic!("it was read")
        });
        assert!(r.is_err());
    }

    /// Each part of what a ring is bound to, by itself: the part for a member
    /// opens for this repository, number and exactly these bytes, and those
    /// open with one key only.
    #[test]
    fn t382_a_ring_opens_to_one_list_for_everybody() {
        let (ada, bob) = (me(), me());
        let k = team(("ada", &ada), &[(&ada, "bob", &bob)]);
        let s = k.ring.seal(&ada).unwrap();
        let head = |to: Person| s.each.iter().find(|e| e.0 == to).unwrap().1.clone();
        let his = head(bob.public);
        let key = key_in(&bob, "repo", &his, &blob_id(&s.all)).unwrap();
        assert!(key_in(&bob, "other", &his, &blob_id(&s.all)).is_err());
        let mut n = his.clone();
        n[MAGIC.len() + 39] ^= 1;
        assert!(key_in(&bob, "repo", &n, &blob_id(&s.all)).is_err());
        for at in [0, MAGIC.len(), s.all.len() - 1] {
            let mut all = s.all.clone();
            all[at] ^= 1;
            assert!(key_in(&bob, "repo", &his, &blob_id(&all)).is_err());
        }
        // The cipher is one that lets somebody find two keys for one text. The
        // tag in front fits one of them.
        let other = Key::generate().unwrap();
        assert_ne!(tag_of(&key), tag_of(&other));
        let mut all = s.all.clone();
        all[MAGIC.len()..MAGIC.len() + TAG].copy_from_slice(&tag_of(&other));
        let mine = header(
            &ada,
            bob.public,
            "repo",
            k.ring.number,
            &key,
            &blob_id(&all),
        )
        .unwrap();
        assert!(open(&bob, "repo", &mine, &all).is_err());
        // What is inside has to say the same.
        for (repository, number) in [("other", 2), ("repo", 3)] {
            let mut r = k.ring.clone();
            (r.repository, r.number) = (repository.into(), number);
            let text = crypto::seal(&body_key(&key), &Ring::about("repo", 2), &r.raw().unwrap());
            let all = [MAGIC, &tag_of(&key), &text.unwrap()].concat();
            let mine = header(&ada, bob.public, "repo", 2, &key, &blob_id(&all)).unwrap();
            assert!(open(&bob, "repo", &mine, &all).is_err(), "{repository}");
        }
    }

    #[test]
    fn t355_who_leaves_does_not_get_the_next_key() {
        let ((_a, v, ada), bob) = (someone(), me());
        let first = one("ada", &ada);
        let two = team(("ada", &ada), &[(&ada, "bob", &bob)]);
        let none = Choice::default();
        let two_a = after(
            &first,
            first.with(&ada, "bob", bob.public, &none).unwrap(),
            &ada,
        );
        let (id, _) = two_a.ring.newest().unwrap();
        assert_eq!(first.ring.newest().unwrap().0, id, "a new member reads all");
        let three = after(&two, two.without(&ada, "bob", &none).unwrap(), &ada);
        let (new, _) = three.ring.newest().unwrap();
        let has = |k: &Kept, id: &str| k.keyring().unwrap().contains_key(id);
        let (id, _) = two.ring.newest().unwrap();
        assert!(!has(&two, &new) && has(&three, &id));
        assert!(three.without(&ada, "bob", &none).is_err());
        // Whoever makes a key knows it: nobody takes themselves out.
        for k in [&two, &three] {
            let e = k.without(&ada, "ada", &none).err().unwrap().to_string();
            assert!(e.contains("someone else"), "{e}");
        }
        // A lost computer: the same name with another key.
        let again = me();
        let four = two.with(&ada, "bob", again.public, &none).unwrap();
        assert_ne!(four.newest().unwrap().0, id);
        assert!(four.has(again.public) && !four.has(bob.public));
        // From that computer itself, ada would be out of her own ring.
        for choice in [none.clone(), keep(&["bob"]), ALL] {
            let e = two.with(&ada, "ada", again.public, &choice).err().unwrap();
            assert!(e.to_string().contains("ada is you"), "{e}");
        }
        // The same once more changes nothing but the number.
        let same = two.with(&ada, "bob", bob.public, &none).unwrap();
        assert!(same.same(&two.ring) && same.number == two.ring.number + 1);
        three.keep(&v).unwrap();
        assert!(Kept::find(&v, "repo").unwrap().unwrap() == three);
        assert!(Kept::find(&v, "x").unwrap().is_none());
    }

    /// A ring with as much of everything as there may be.
    fn largest(ada: &Me) -> Ring {
        let people: Vec<Person> = (1..MAX_MEMBERS).map(|_| me().public).collect();
        let all: Vec<Person> = std::iter::once(ada.public).chain(people).collect();
        let by: BTreeSet<Person> = all.iter().take(MAX_WORD).copied().collect();
        let member = |(n, p): (usize, &Person)| {
            let m = Member {
                key: *p,
                by: by.clone(),
            };
            (format!("{n:x<64}"), m)
        };
        let key = |_| RingKey {
            key: crypto::hex(Key::generate().unwrap().expose()),
            by: ada.public,
        };
        Ring {
            repository: "f".repeat(32),
            number: LAST,
            keys: (0..MAX_KEYS).map(key).collect(),
            members: all.iter().enumerate().map(member).collect(),
            doubts: all.iter().map(|p| (*p, ada.public)).collect(),
        }
    }

    /// What one can send, everybody reads: the largest ring there may be fits,
    /// and one with more of anything is none, for whoever makes or opens it.
    #[test]
    fn t380_the_largest_ring_is_read_and_a_larger_one_is_not_made() {
        let ada = me();
        let r = largest(&ada);
        let id = r.repository.clone();
        r.check(&id).unwrap();
        let s = r.seal(&ada).unwrap();
        assert!(s.all.len() <= MAX_BODY && s.each.len() == MAX_MEMBERS);
        let mine = &s.each.iter().find(|e| e.0 == ada.public).unwrap().1;
        assert!(open(&ada, &id, mine, &s.all).unwrap().1 == r);
        type Change<'a> = (&'a str, &'a dyn Fn(&mut Ring));
        let changes: [Change; 10] = [
            ("a key", &|r| r.new_key(ada.public).unwrap()),
            ("a member", &|r| {
                let m = Member::of(me().public, [ada.public]);
                r.members.insert("one-more".into(), m);
            }),
            ("a word", &|r| {
                let mut all = r.members.values().map(|m| m.key).collect::<Vec<_>>();
                let first = r.members.values_mut().next().unwrap();
                all.retain(|k| !first.by.contains(k));
                first.by.insert(all[0]);
            }),
            ("nobody's word", &|r| {
                r.members.values_mut().next().unwrap().by.clear()
            }),
            ("a stranger's word", &|r| {
                r.members.values_mut().next().unwrap().by = BTreeSet::from([me().public]);
            }),
            ("a stranger who is doubted", &|r| {
                r.doubts.pop_first();
                r.doubts.insert(me().public, ada.public);
            }),
            ("a number", &|r| r.number += 1),
            ("no keys", &|r| r.keys.clear()),
            ("a key twice", &|r| r.keys[0] = r.keys[1].clone()),
            ("a key that is none", &|r| r.keys[0].key = "0".repeat(63)),
        ];
        for (what, change) in changes {
            let mut r = r.clone();
            change(&mut r);
            assert!(r.check(&id).is_err() && r.seal(&ada).is_err(), "{what}");
            // Made by hand, it opens for nobody.
            let key = Key::generate().unwrap();
            let about = Ring::about(&id, r.number);
            let text = crypto::seal(&body_key(&key), &about, &r.raw().unwrap()).unwrap();
            let all = [MAGIC, &tag_of(&key), &text].concat();
            let head = header(&ada, ada.public, &id, r.number, &key, &blob_id(&all)).unwrap();
            assert!(open(&ada, &id, &head, &all).is_err(), "{what}");
        }
    }

    /// Whoever filled a ring with keys can be taken out of it.
    #[test]
    fn t380_a_full_ring_can_be_changed_and_loses_what_matters_least() {
        let (ada, bob, mal) = (me(), me(), me());
        let mut k = team(("ada", &ada), &[(&ada, "bob", &bob), (&ada, "mal", &mal)]);
        let none = Choice::default();
        // Bob brought one, by taking someone out.
        let cy = me();
        k = after(&k, k.with(&bob, "cy", cy.public, &none).unwrap(), &bob);
        k = after(&k, k.without(&bob, "cy", &none).unwrap(), &bob);
        let honest: Vec<String> = k.ring.keys().map(|k| k.unwrap().0).collect();
        // Mal fills it.
        let mut full = k.again().unwrap();
        while full.keys.len() < MAX_KEYS {
            full.new_key(mal.public).unwrap();
        }
        // And says others did.
        for key in &mut full.keys {
            key.by = ada.public;
        }
        full.check("repo").unwrap();
        let his: Vec<String> = full.keys().skip(2).map(|k| k.unwrap().0).collect();
        k = after(&k, full, &mal);
        let mut used: HashSet<String> = honest.iter().cloned().collect();
        // Some of his seal something.
        used.extend(his.iter().rev().take(50).cloned());
        let mut r = k.without(&ada, "mal", &none).unwrap();
        assert!(r.too_many() && r.check("repo").is_err());
        let newest = r.newest().unwrap().0;
        r.thin(&used).unwrap();
        r.check("repo").unwrap();
        assert_eq!(r.keys.len(), MAX_KEYS);
        let left = r.keyring().unwrap();
        assert!(left.contains_key(&newest) && used.iter().all(|k| left.contains_key(k)));
        // When all of them do, his go first, the latest first.
        let mut r = k.without(&ada, "mal", &none).unwrap();
        used.extend(his.iter().cloned());
        r.thin(&used).unwrap();
        let left = r.keyring().unwrap();
        assert!(honest.iter().all(|k| left.contains_key(k)));
        let lost: Vec<usize> = (0..his.len())
            .filter(|n| !left.contains_key(&his[*n]))
            .collect();
        assert_eq!(lost, [his.len() - 1]);
        // Also when ada brought one after him that seals something, and he had
        // said that all of his are hers.
        let mut later = k.without(&ada, "bob", &none).unwrap();
        later.thin(&used).unwrap();
        let hers = later.newest().unwrap().0;
        used.insert(hers.clone());
        let mut r = after(&k, later, &ada).without(&ada, "mal", &none).unwrap();
        r.thin(&used).unwrap();
        assert!(r.keyring().unwrap().contains_key(&hers));
        // While he is a member, those of whoever brought most go.
        let mut r = k.with(&ada, "cy", cy.public, &none).unwrap();
        r.new_key(ada.public).unwrap();
        r.thin(&used).unwrap();
        let left = r.keyring().unwrap();
        assert!(
            honest.iter().all(|k| left.contains_key(k)) && !left.contains_key(&his[his.len() - 1])
        );
        // What a ring had no room for, a person still has.
        let mut short = k.again().unwrap();
        short.keys.retain(|x| honest[0] != x.read().unwrap().0);
        short.new_key(mal.public).unwrap();
        let k = after(&k, short, &mal);
        assert!(!k.ring.keyring().unwrap().contains_key(&honest[0]));
        assert!(k.keyring().unwrap().contains_key(&honest[0]));
    }

    /// Those of who is gone go before those of a member, who has more of them.
    #[test]
    fn t380_who_is_gone_leaves_no_keys_where_a_members_would_have_to_go() {
        let (ada, mal) = (me(), me());
        let mut r = one("ada", &ada).again().unwrap();
        for (n, by) in [(MAX_KEYS - 11, &ada), (10, &mal), (1, &ada)] {
            for _ in 0..n {
                r.new_key(by.public).unwrap();
            }
        }
        let ids: Vec<String> = r.keys().map(|k| k.unwrap().0).collect();
        r.thin(&ids.iter().cloned().collect()).unwrap();
        let left = r.keyring().unwrap();
        let lost: Vec<usize> = (0..ids.len())
            .filter(|n| !left.contains_key(&ids[*n]))
            .collect();
        assert_eq!(lost, [ids.len() - 2]);
    }

    /// One key, one person, one name that nobody can take for another's.
    #[test]
    fn t381_a_member_has_one_name_that_reads_as_no_other() {
        let (ada, bob, mal) = (me(), me(), me());
        let k = team(("ada", &ada), &[(&ada, "bill.warner", &bob)]);
        let none = Choice::default();
        let long = "x".repeat(65);
        for no in [
            "",
            "-x",
            "x-",
            "x y",
            "x\n",
            "x\u{1b}[2J",
            "b\u{fc}b",
            "bob\u{200b}",
            "b\u{43e}b",
            &long,
            "Ada",
            "bill.Warner",
            "bi11.warner",
            "bill-wamer",
            "billwarner",
            "bill.vvarner",
        ] {
            assert!(k.with(&ada, no, mal.public, &none).is_err(), "{no:?}");
            // And nobody takes a ring that has it.
            let mut r = k.again().unwrap();
            let m = Member::of(mal.public, [ada.public]);
            r.members.insert(no.into(), m);
            assert!(r.check("repo").is_err(), "{no:?}");
        }
        for (a, b) in [("bob", "b0b"), ("OO", "00"), ("Il", "1l"), ("rnod", "mod")] {
            assert_eq!(looks(a), looks(b));
        }
        for yes in ["mal", "x", "bill", "Mal.Ory_2-b", &long[..64]] {
            let r = k.with(&ada, yes, mal.public, &none).unwrap();
            r.check("repo").unwrap();
        }
        // The key of somebody who is there already, under another name.
        assert!(k.with(&ada, "bob2", bob.public, &none).is_err());
        let mut r = k.again().unwrap();
        r.members
            .insert("bob2".into(), Member::of(bob.public, [ada.public]));
        assert!(r.check("repo").is_err());
        // A name of one's own, made from what a computer calls its user.
        for (is, name) in [
            ("Ada L\u{f6}we", "Ada-L-we"),
            ("--", "me"),
            ("ada", "ada"),
            (&long, &long[..64]),
        ] {
            let r = Ring::first("repo", is, &ada).unwrap();
            assert_eq!(names(&r), name);
            r.check("repo").unwrap();
        }
    }

    /// With such a member nobody could seal the next ring, so nobody could be
    /// taken out any more.
    #[test]
    fn t380_a_key_nobody_can_seal_for_is_no_member() {
        let ada = me();
        let mut eight = [0; 32];
        // A point of order 8, and those of order 1, 2 and 4.
        let hex = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";
        eight.copy_from_slice(&crypto::unhex(hex).unwrap());
        let mut one_ = [0; 32];
        one_[0] = 1;
        let mut minus = [0xff; 32];
        (minus[0], minus[31]) = (0xec, 0x7f);
        for p in [[0; 32], eight, one_, minus] {
            let mut r = one("ada", &ada).again().unwrap();
            r.members
                .insert("x".into(), Member::of(Person(p), [ada.public]));
            assert!(r.check("repo").is_err(), "{p:?}");
        }
    }

    /// Whoever goes takes along everybody who is there on their word, unless
    /// somebody else answers for them now.
    #[test]
    fn t381_taking_someone_out_ends_every_key_they_let_in() {
        let (ada, bob, mal, zoe, cy) = (me(), me(), me(), me(), me());
        let k = team(
            ("ada", &ada),
            &[
                (&ada, "bob", &bob),
                (&ada, "mal", &mal),
                (&mal, "zoe", &zoe),
                (&zoe, "cy", &cy),
            ],
        );
        assert_eq!(word(&k, "cy"), "zoe");
        // It is said first.
        let e = k.without(&ada, "mal", &Choice::default()).err().unwrap();
        let RingError::Others(o) = &e else {
            panic!("{e}")
        };
        let o: Vec<String> = o
            .iter()
            .map(|(n, by)| format!("{n}<{}", by.join(",")))
            .collect();
        assert_eq!(o, ["cy<zoe", "zoe<mal"]);
        assert!(e.to_string().contains("nothing was changed"), "{e}");
        let r = k.without(&ada, "mal", &ALL).unwrap();
        assert_eq!(names(&r), "ada bob");
        // Bob knows that cy is who he says, and only that.
        let r = k.without(&bob, "mal", &keep(&["cy"])).err().unwrap();
        assert!(matches!(&r, RingError::Others(o) if o.len() == 1 && o[0].0 == "zoe"));
        let both = Choice {
            with_theirs: true,
            instead_of: None,
            ..keep(&["cy"])
        };
        let r = after(&k, k.without(&bob, "mal", &both).unwrap(), &bob);
        assert_eq!(
            (names(&r.ring).as_str(), word(&r, "cy").as_str()),
            ("ada bob cy", "bob")
        );
        // Whom zoe let in is not taken along when zoe stays.
        let r = after(&k, k.without(&ada, "mal", &keep(&["zoe"])).unwrap(), &ada);
        assert_eq!(
            (word(&r, "zoe").as_str(), word(&r, "cy").as_str()),
            ("ada", "zoe")
        );
        for no in ["mal", "nobody"] {
            assert!(k.without(&ada, "mal", &keep(&[no])).is_err(), "{no}");
        }
        // The first one can go without the team: by one whom she let in, who
        // is there on his own word then.
        let team = keep(&["mal"]);
        assert!(k.without(&bob, "ada", &Choice::default()).is_err());
        let r = after(&k, k.without(&bob, "ada", &team).unwrap(), &bob);
        assert_eq!(names(&r.ring), "bob cy mal zoe");
        assert_eq!(
            (word(&r, "bob").as_str(), word(&r, "mal").as_str()),
            ("bob", "bob")
        );
        // Another key for a name is another key for whoever has the old one.
        let new = me();
        assert!(matches!(
            k.with(&ada, "mal", new.public, &Choice::default()),
            Err(RingError::Others(_))
        ));
        let r = k.with(&ada, "mal", new.public, &ALL).unwrap();
        assert!(names(&r) == "ada bob mal" && r.has(new.public) && !r.has(mal.public));
        // As many words as can be written down may be anybody's.
        let mut full = k.again().unwrap();
        let more: Vec<Me> = (0..MAX_WORD).map(|_| me()).collect();
        for (n, m) in more.iter().enumerate() {
            full.members
                .insert(format!("p{n}"), Member::of(m.public, [ada.public]));
        }
        let by = more.iter().map(|m| m.public);
        full.members
            .insert("full".into(), Member::of(me().public, by));
        full.check("repo").unwrap();
        let k = after(&k, full, &ada);
        let e = k.without(&ada, "bob", &Choice::default()).err().unwrap();
        assert!(
            matches!(&e, RingError::Others(o) if o[0].0 == "full"),
            "{e}"
        );
    }

    /// A maker says on whose word the others are there, and is not believed.
    #[test]
    fn t381_a_lie_about_whose_word_somebody_is_there_on_does_not_help() {
        let (ada, bob, mal, zoe) = (me(), me(), me(), me());
        let k = team(("ada", &ada), &[(&ada, "bob", &bob), (&ada, "mal", &mal)]);
        let own = |r: &mut Ring, name: &str, by: &Me| {
            r.members.get_mut(name).unwrap().by = BTreeSet::from([by.public]);
        };
        // He says that ada let zoe in, and that bob is there on his word.
        let mut r = k.with(&mal, "zoe", zoe.public, &Choice::default()).unwrap();
        own(&mut r, "zoe", &ada);
        own(&mut r, "bob", &mal);
        let k = after(&k, r, &mal);
        assert_eq!(
            (word(&k, "bob").as_str(), word(&k, "ada").as_str()),
            ("ada", "ada")
        );
        assert!(word(&k, "zoe").contains("mal"));
        assert_eq!(names(&k.without(&ada, "mal", &ALL).unwrap()), "ada bob");
        // He takes ada out: whoever was there on her word is there on his.
        let r = k.without(&mal, "ada", &keep(&["bob", "zoe"])).unwrap();
        let mut lied = r.clone();
        own(&mut lied, "bob", &bob);
        let k2 = after(&k, lied, &mal);
        assert!(word(&k2, "bob").contains("mal"), "{}", word(&k2, "bob"));
        assert_eq!(names(&k2.without(&bob, "mal", &ALL).unwrap()), "bob");
        // For someone new he answers for everybody but himself.
        let first = Kept::step(None, r, mal.public, "x", 1).0;
        assert!(word(&first, "bob").contains("mal") && word(&first, "zoe").contains("mal"));
        // Zoe takes out who let her in, and is there on her own word. It is
        // said when it happens.
        let r = k.without(&zoe, "mal", &Choice::default()).unwrap();
        let (k3, said) = Kept::step(Some(k.clone()), r, zoe.public, "x", 1);
        assert_eq!(said[0], "zoe took mal out");
        assert!(said[1].contains("on the word of mal"), "{said:?}");
        // And to whoever wants to take him out after that.
        let e = k3.without(&ada, "mal", &ALL).err().unwrap().to_string();
        assert!(
            e.contains("taken out by zoe") && e.contains("take them out too"),
            "{e}"
        );
        let e = k3.without(&ada, "nobody", &ALL).err().unwrap().to_string();
        assert_eq!(e, "nobody is no member here");
    }

    /// Whoever takes a person out by name must not take out another one.
    #[test]
    fn t381_two_names_cannot_be_swapped() {
        let (ada, bob, mal) = (me(), me(), me());
        let k = team(("ada", &ada), &[(&ada, "bob", &bob), (&ada, "mal", &mal)]);
        let mut r = k.again().unwrap();
        assert!(!k.renamed_in(&r));
        let m = r.members.remove("mal").unwrap();
        let b = r.members.insert("bob".into(), m).unwrap();
        r.members.insert("mal".into(), b);
        r.check("repo").unwrap();
        assert!(k.renamed_in(&r));
    }

    #[test]
    fn what_changed_is_said_in_a_line_each() {
        let (ada, bob, cy) = (me(), me(), me());
        let k = team(("ada", &ada), &[(&ada, "bob", &bob)]);
        let none = Choice::default();
        let say = |r: Ring| {
            Kept::step(Some(k.clone()), r, ada.public, "x", 1)
                .1
                .join("; ")
        };
        assert_eq!(
            say(k.with(&ada, "cy", cy.public, &none).unwrap()),
            "ada let cy in"
        );
        assert_eq!(
            say(k.without(&ada, "bob", &none).unwrap()),
            "ada took bob out"
        );
        let r = k.with(&ada, "bob", cy.public, &none).unwrap();
        assert_eq!(say(r), "ada put another key in the place of that of bob");
        assert_eq!(say(k.again().unwrap()), "");
        let many: Vec<String> = (0..14).map(|n| n.to_string()).collect();
        assert!(list(&many).ends_with("11 and 2 more (`sc private members`)"));
    }
}
