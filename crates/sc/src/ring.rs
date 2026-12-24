//! Who can read a repository's private files, on a host that cannot
//! (docs/private-files.md, docs/security/research/sharing-keys.md).
//!
//! A repository's private files are sealed under keys of its own, the *ring*.
//! Each person has a key pair that never leaves their vault, and gets the ring
//! sealed to it with HPKE (RFC 9180) in its authenticated mode: it opens only
//! if it comes from someone they already know. So a host that made up a ring
//! of its own, to read what is written from then on, would be noticed. Who
//! someone's key belongs to is settled between the two people, not by the host.

use crate::crypto::{self, CryptoError, Key};
use crate::vault::{Vault, VaultError};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, single_shot_open, single_shot_seal,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
/// Most members of one ring.
pub const MAX_MEMBERS: usize = 500;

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
#[derive(Clone, Serialize, Deserialize)]
struct RingKey {
    key: String,
}

/// A repository's keys and who has them.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ring {
    repository: String,
    /// Goes up by one with each change.
    pub number: u64,
    /// The oldest first. New files are sealed with the last one.
    keys: Vec<RingKey>,
    /// By name.
    pub members: BTreeMap<String, Person>,
}

impl Ring {
    /// The first ring of a repository, for one person.
    pub fn first(repository: &str, name: &str, me: &Me) -> Result<Ring> {
        let mut r = Ring {
            repository: repository.into(),
            number: 1,
            keys: Vec::new(),
            members: BTreeMap::from([(name.to_string(), me.public)]),
        };
        r.new_key()?;
        Ok(r)
    }

    fn new_key(&mut self) -> Result<()> {
        let k = Key::generate()?;
        self.keys.push(RingKey {
            key: crypto::hex(k.expose()),
        });
        Ok(())
    }

    /// The number after `number`, which someone may have made as large as they
    /// like.
    pub fn after(number: u64) -> Result<u64> {
        number.checked_add(1).ok_or_else(|| {
            bad("the list of who can read the private files has a number after which there is none: nothing was changed")
        })
    }

    /// Whether `who` is a member.
    pub fn has(&self, who: Person) -> bool {
        self.members.values().any(|p| *p == who)
    }

    /// Takes the keys of `other` that are lacking here. They open what is
    /// there; new files are still sealed with this ring's own last one. Keys
    /// that only one of two rings has are no fault: after a backup is put back,
    /// two people can each go on from the ring they know.
    pub fn learn(&mut self, other: &Ring) {
        let have: std::collections::HashSet<String> =
            self.keys.iter().map(|k| k.key.clone()).collect();
        let new = other.keys.iter().filter(|k| !have.contains(&k.key));
        self.keys.splice(0..0, new.cloned().collect::<Vec<_>>());
    }

    /// The same members and the same keys.
    pub fn same(&self, other: &Ring) -> bool {
        let keys = |r: &Ring| -> std::collections::BTreeSet<String> {
            r.keys.iter().map(|k| k.key.clone()).collect()
        };
        self.members == other.members && keys(self) == keys(other)
    }

    /// This ring with one more person, who can read all there is.
    pub fn with(&self, name: &str, who: Person) -> Result<Ring> {
        if let Some((other, _)) = self.members.iter().find(|(n, p)| **p == who && *n != name) {
            return Err(bad(format!("{other} has that key here")));
        }
        if self.members.len() >= MAX_MEMBERS {
            return Err(bad(format!("a ring has {MAX_MEMBERS} members at most")));
        }
        let mut r = self.clone();
        r.number = Ring::after(r.number)?;
        if r.members.insert(name.into(), who).is_some_and(|p| p != who) {
            // Another key for the same name: the old one may be lost.
            r.new_key()?;
        }
        Ok(r)
    }

    /// This ring without one of them, and with a new key for what follows.
    pub fn without(&self, name: &str) -> Result<Ring> {
        let mut r = self.clone();
        r.number = Ring::after(r.number)?;
        r.members
            .remove(name)
            .ok_or_else(|| bad(format!("{name} is no member here")))?;
        if r.members.is_empty() {
            return Err(bad("someone must be left who can read the files"));
        }
        r.new_key()?;
        Ok(r)
    }

    fn keys(&self) -> impl DoubleEndedIterator<Item = Result<(String, Key)>> {
        self.keys.iter().map(|k| {
            let raw = Zeroizing::new(crypto::unhex(&k.key).unwrap_or_default());
            let key = Key::from_slice(&raw)?;
            Ok((key_id(&key), key))
        })
    }

    /// The key for new files and its id.
    pub fn newest(&self) -> Result<(String, Key)> {
        self.keys()
            .next_back()
            .ok_or_else(|| bad("a ring without keys"))?
    }

    /// The key with this id, if it is among them.
    pub fn key(&self, id: &str) -> Result<Option<Key>> {
        for k in self.keys() {
            let (i, key) = k?;
            if i == id {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    fn entry(repository: &str) -> String {
        format!("sc-ring/{repository}")
    }

    /// The ring of `repository` this vault has.
    pub fn find(v: &Vault, repository: &str) -> Result<Option<Ring>> {
        let Some(raw) = get(v, &Ring::entry(repository))? else {
            return Ok(None);
        };
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|_| bad("this repository's keys in the vault do not read"))
    }

    /// Keeps it in this vault.
    pub fn keep(&self, v: &Vault) -> Result<()> {
        v.put(&Ring::entry(&self.repository), self.raw()?.as_slice())?;
        Ok(())
    }

    fn raw(&self) -> Result<Zeroizing<Vec<u8>>> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|e| bad(e.to_string()))
    }

    fn about(repository: &str, number: u64) -> Vec<u8> {
        format!("{repository}\n{number}").into_bytes()
    }

    /// For one member's eyes, from `me`.
    pub fn seal(&self, me: &Me, to: Person) -> Result<Vec<u8>> {
        let from = OpModeS::<Dh>::Auth((me.secret.clone(), me.public.key()?));
        let about = Ring::about(&self.repository, self.number);
        let (enc, sealed) = single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Dh>(
            &from,
            &to.key()?,
            INFO,
            &self.raw()?,
            &about,
        )
        .map_err(|_| bad("the ring could not be sealed"))?;
        Ok([MAGIC, &me.public.0, &enc.to_bytes(), &sealed].concat())
    }

    /// Who says to have made this, if it can be what [`Ring::seal`] makes as
    /// far as one can tell who it is not for. Only a hint: anybody can make
    /// such bytes.
    pub fn maker(sealed: &[u8]) -> Option<Person> {
        let rest = sealed.strip_prefix(MAGIC)?;
        let (from, rest) = rest.split_at_checked(32)?;
        let (enc, sealed) = rest.split_at_checked(32)?;
        <Dh as Kem>::EncappedKey::from_bytes(enc).ok()?;
        // Longer than its JSON with one member and one key.
        Person::new(from).ok().filter(|_| sealed.len() > 200)
    }

    /// Opens what [`Ring::seal`] made for `me`, if `from` wrote it. Says who
    /// claims to have written it if that is not among those `trusted`.
    pub fn open(
        me: &Me,
        trusted: impl Fn(Person) -> bool,
        repository: &str,
        number: u64,
        sealed: &[u8],
    ) -> Result<Opened> {
        let no = || bad("a ring that does not read");
        let rest = sealed.strip_prefix(MAGIC).ok_or_else(no)?;
        let (from, rest) = rest.split_at_checked(32).ok_or_else(no)?;
        let (enc, sealed) = rest.split_at_checked(32).ok_or_else(no)?;
        let from = Person::new(from)?;
        if !trusted(from) {
            return Ok(Opened::Stranger(from));
        }
        let enc = <Dh as Kem>::EncappedKey::from_bytes(enc).map_err(|_| no())?;
        let raw = single_shot_open::<ChaCha20Poly1305, HkdfSha256, Dh>(
            &OpModeR::Auth(from.key()?),
            &me.secret,
            &enc,
            INFO,
            sealed,
            &Ring::about(repository, number),
        )
        .map(Zeroizing::new)
        .map_err(|_| no())?;
        let r: Ring = serde_json::from_slice(&raw).map_err(|_| no())?;
        let mine = r.members.values().any(|p| *p == me.public);
        if r.repository != repository || r.number != number || !mine || r.keys.is_empty() {
            return Err(no());
        }
        for k in r.keys() {
            k?;
        }
        Ok(Opened::Ring(Box::new(r)))
    }
}

/// What came of [`Ring::open`].
pub enum Opened {
    /// It is from someone trusted.
    Ring(Box<Ring>),
    /// It says it is from this person, whom nobody vouched for.
    Stranger(Person),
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
        // A point of small order would make every shared secret the same.
        assert!(
            Person::new(&[0; 32]).is_err() || {
                let (_d, _v, me) = someone();
                Ring::first("r", "x", &me)
                    .unwrap()
                    .seal(&me, Person([0; 32]))
                    .is_err()
            }
        );
    }

    #[test]
    fn t355_a_ring_opens_only_for_a_member_and_from_someone_known() {
        let ((_a, _, ada), (_b, _, bob), (_e, _, eve)) = (someone(), someone(), someone());
        let r = Ring::first("repo", "ada", &ada).unwrap();
        let r = r.with("bob", bob.public).unwrap();
        let s = r.seal(&ada, bob.public).unwrap();
        let from_ada = |p| p == ada.public;
        let Opened::Ring(got) = Ring::open(&bob, from_ada, "repo", 2, &s).unwrap() else {
            panic!()
        };
        assert_eq!(got.newest().unwrap().0, r.newest().unwrap().0);
        assert!(Ring::open(&eve, from_ada, "repo", 2, &s).is_err());
        assert!(Ring::open(&bob, from_ada, "other", 2, &s).is_err());
        assert!(Ring::open(&bob, from_ada, "repo", 3, &s).is_err());
        assert!(matches!(
            Ring::open(&bob, |_| false, "repo", 2, &s).unwrap(),
            Opened::Stranger(p) if p == ada.public
        ));
        // Eve, who runs the host, makes one up and signs it with ada's name.
        let fake = Ring::first("repo", "bob", &bob).unwrap();
        let mut s = fake.seal(&eve, bob.public).unwrap();
        s[MAGIC.len()..MAGIC.len() + 32].copy_from_slice(&ada.public.0);
        assert!(Ring::open(&bob, from_ada, "repo", 1, &s).is_err());
        // One that leaves out the reader is not theirs to use.
        let s = Ring::first("repo", "ada", &ada).unwrap();
        let s = s.seal(&ada, bob.public).unwrap();
        assert!(Ring::open(&bob, from_ada, "repo", 1, &s).is_err());
    }

    #[test]
    fn t355_who_leaves_does_not_get_the_next_key() {
        let ((_a, v, ada), (_b, _, bob)) = (someone(), someone());
        let one = Ring::first("repo", "ada", &ada).unwrap();
        let two = one.with("bob", bob.public).unwrap();
        let (id, _) = two.newest().unwrap();
        assert_eq!(one.newest().unwrap().0, id, "a new member reads all");
        let three = two.without("bob").unwrap();
        let (new, _) = three.newest().unwrap();
        assert!(two.key(&new).unwrap().is_none() && three.key(&id).unwrap().is_some());
        assert!(three.without("bob").is_err() && three.without("ada").is_err());
        assert!(two.with("bobby", bob.public).is_err());
        // A lost computer: the same name with another key.
        let (_c, _, again) = someone();
        let four = two.with("bob", again.public).unwrap();
        assert_ne!(four.newest().unwrap().0, id);
        three.keep(&v).unwrap();
        assert_eq!(Ring::find(&v, "repo").unwrap().unwrap().number, 3);
        assert!(Ring::find(&v, "x").unwrap().is_none());
    }
}
