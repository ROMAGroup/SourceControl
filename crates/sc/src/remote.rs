//! `sc://host[:port]/repository` as a remote: push, pull and clone over the
//! network. What is sent and in which order: docs/host.md, "Push and pull".
//!
//! A connection that breaks is made again and goes on where it was: objects
//! that arrived are not sent twice, and a push whose answer was lost is asked
//! about, not repeated.

use crate::host::{Address, Client, HostError, Offered, PORT, Wanted};
use crate::hosts::Known;
use crate::packet::{self, Kind, PIECE_HEADER, Piece};
use crate::repo::{
    Absorbed, Accept, By, Elsewhere, FileLock, Incoming, LockEvent, Named, Outbound, Outgoing,
    Repo, RepoError, SEALED, SyncResult,
};
use crate::ring::{self, Choice, Kept, Me, Person, Ring};
use crate::sync::{
    Ask, Changed, FaultKind, Fetched, LockLog, Locks, OFFER, PART, Pushed, Refs, TELL, Upload,
};
use crate::vault::Vault;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

mod branches;
mod landing;
pub use landing::Landing;

/// How such a remote begins.
pub const SCHEME: &str = "sc://";
/// The CA that signed the host's certificate.
pub const HOST_CA: &str = "SC_HOST_CA";
/// The token to sign in with.
pub const TOKEN: &str = "SC_TOKEN";
/// This client's own certificate and key, for a host that asks for one.
pub const CLIENT_CERT: &str = "SC_HOST_CLIENT_CERT";
/// See [`CLIENT_CERT`].
pub const CLIENT_KEY: &str = "SC_HOST_CLIENT_KEY";

/// Bytes of a request that a host reads at most, less a little.
const ASK: usize = 250 << 10;
/// What a file takes on a host besides its bytes; the records of a commit are
/// two at most.
const FILE: u64 = 4096;

/// Tries after a connection that broke, with these pauses.
const PAUSES: [Duration; 7] = [
    Duration::from_millis(200),
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(30),
    Duration::from_secs(60),
];

/// Why something with a host did not work.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    /// These commits have private files, which go before them.
    #[error("the private files of {} commit(s) go first", .0.len())]
    PrivateFirst(Vec<String>),
    /// On this side.
    #[error(transparent)]
    Repo(#[from] RepoError),
    /// On the way or on the host.
    #[error(transparent)]
    Host(#[from] HostError),
    /// A setting or address.
    #[error("{0}")]
    Setup(String),
    /// Others changed the list each time first.
    #[error(
        "NOT done: others sent private files or a list of who can read them in between, {0} times one after the other. Nothing of yours is there, and nothing you wanted to change about who can read them counts. Run it again; if somebody does that on purpose, who runs the host can keep them off it (`sc-host account off`)"
    )]
    Overtaken(u32),
}

impl RemoteError {
    /// Exit code: 1 when the host's rules say no or the caller can fix it, 3
    /// when trying again later may work, 2 otherwise.
    pub fn exit_code(&self) -> u8 {
        match self {
            RemoteError::Repo(e) => e.exit_code(),
            RemoteError::Setup(_) => 2,
            RemoteError::Host(HostError::Fault(f)) => match f.kind {
                FaultKind::Refused => 1,
                FaultKind::Busy | FaultKind::TooMuch | FaultKind::Stopping => 3,
                _ => 2,
            },
            RemoteError::PrivateFirst(_) => 2,
            RemoteError::Overtaken(_) => 3,
            RemoteError::Host(e) if e.lasting() => 2,
            RemoteError::Host(
                HostError::Unreachable(_) | HostError::Nowhere { .. } | HostError::Silent,
            ) => 3,
            RemoteError::Host(HostError::Strange(_)) => 2,
        }
    }

    /// Whether the same request may work on a new connection, and after
    /// which pause at least.
    pub(crate) fn again(&self) -> Option<Duration> {
        match self {
            RemoteError::Host(HostError::Fault(f)) => {
                let soon = matches!(
                    f.kind,
                    FaultKind::Busy | FaultKind::TooMuch | FaultKind::Stopping
                );
                soon.then(|| Duration::from_millis(f.retry_ms.unwrap_or(500).min(60_000)))
            }
            RemoteError::Host(e) if e.lasting() => None,
            RemoteError::Host(
                HostError::Unreachable(_)
                | HostError::Nowhere { .. }
                | HostError::Silent
                | HostError::Strange("it closed the connection"),
            ) => Some(Duration::ZERO),
            _ => None,
        }
    }
}

type Result<T> = std::result::Result<T, RemoteError>;

/// Makes the next ring from what this person has.
type Change<'a> = &'a dyn Fn(&Kept, &Me) -> std::result::Result<Ring, ring::RingError>;

/// What came of sending private files or who can read them.
#[derive(Debug, Default)]
pub struct Done {
    /// This person's own key, for the others.
    pub mine: Option<Person>,
    /// Who came in or went out meanwhile and by whom, and what else people
    /// should know.
    pub notes: Vec<String>,
    /// Members who may go by another list, each with who made that one
    /// ([`Kept::doubts`]).
    pub doubts: Vec<(String, String)>,
}

/// Which branches a fetch brings.
pub(super) enum Which {
    /// These, those that are there.
    Named(Vec<String>),
    /// Every one; with the encrypted private files or without.
    All { sealed: bool },
}

/// Tries to send private files or a list of who can read them on top of what
/// others sent meanwhile. Somebody can send lists without a pause, to keep who
/// takes them out from being first; each try is a new chance.
const TRIES: u32 = 20;

/// Commits a fetch names as here already. What others are here is offered
/// again, and not taken.
const HAVE: usize = 1000;

/// How a [`Remote`] was named.
#[derive(Clone)]
enum Where {
    /// By an address, with the rest from the environment.
    Address(Address, Option<(PathBuf, PathBuf)>),
    /// By the name of a host this person joined ([`crate::hosts`]).
    Known(String, Box<Known>),
}

/// A repository on a host.
#[derive(Clone)]
pub struct Remote {
    at: Where,
    repository: String,
    token: String,
    pauses: Vec<Duration>,
    /// Whether the connection before the one under way brought the work
    /// forward.
    moved: Cell<bool>,
    /// How many objects and commits' records were missing when this was asked
    /// last, and how many bytes of the objects were there.
    last: Cell<Option<(usize, u64)>>,
    /// See [`Remote::notes`].
    notes: RefCell<Vec<String>>,
}

fn not_an_address() -> RemoteError {
    RemoteError::Setup("a host's repository is written sc://host[:port]/name".into())
}

/// Splits `sc://host[:port]/repository`.
fn split(url: &str) -> Option<(String, u16, String)> {
    let (place, repository) = url.strip_prefix(SCHEME)?.split_once('/')?;
    // No user name or password in an address: it ends up in files and logs.
    if place.contains('@') || repository.is_empty() || repository.contains(['/', '?', '#', '\\']) {
        return None;
    }
    let (name, port) = match place.strip_prefix('[') {
        Some(v6) => {
            let (name, rest) = v6.split_once(']')?;
            (
                name,
                rest.strip_prefix(':')
                    .map_or(Some(PORT), |p| p.parse().ok())?,
            )
        }
        None => match place.split_once(':') {
            Some((n, p)) => (n, p.parse().ok()?),
            None => (place, PORT),
        },
    };
    (!name.is_empty() && port != 0).then(|| (name.to_string(), port, repository.to_string()))
}

/// Signs in to the joined host `name`: with the token that is to take the
/// place of the present one, if that one is over.
async fn sign_in(name: &str, k: Known) -> Result<(Client, String)> {
    let way = k.way()?;
    match (Client::through(&way, Some(k.token.clone())).await, k.next) {
        (Err(HostError::Fault(f)), Some(next)) if f.kind == FaultKind::SignIn => {
            let c = Client::through(&way, Some(next.clone())).await?;
            crate::hosts::step_on(name, &next)?;
            Ok((c, next))
        }
        (c, _) => Ok((c?, k.token)),
    }
}

/// A connection to the joined host `name`, as the person who joined it.
pub(crate) async fn signed_in(name: &str) -> Result<Client> {
    let k = crate::hosts::find(name)?.ok_or_else(|| {
        RemoteError::Setup(format!("no host {name:?} was joined here (`sc host list`)"))
    })?;
    let (mut c, token) = sign_in(name, k).await?;
    crate::hosts::keep_signed_in(name, &token, &mut c).await;
    Ok(c)
}

impl Remote {
    /// The repository `url` names: on a host this person joined, or one whose
    /// CA and token are in the environment. Neither is ever part of the
    /// address, which is stored.
    pub fn open(url: &str) -> Result<Remote> {
        let (name, port, _) = split(url).ok_or_else(not_an_address)?;
        // A port makes it an address.
        match crate::hosts::find(&name)?.filter(|_| port == PORT) {
            Some(k) => Remote::known(url, &name, k),
            None => Remote::from_env(url),
        }
    }

    /// The repository `url` names on the joined host `name`.
    pub fn known(url: &str, name: &str, k: Known) -> Result<Remote> {
        let mut r = Remote::new(url, PathBuf::new(), &k.token)?;
        r.at = Where::Known(name.into(), Box::new(k));
        Ok(r)
    }

    fn from_env(url: &str) -> Result<Remote> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(|| {
                    RemoteError::Setup(format!(
                        "no host of this name was joined here (`sc host list`), and {name} is not set (docs/host.md, \"Using a host\")"
                    ))
                })
        };
        let mut r = Remote::new(url, PathBuf::from(var(HOST_CA)?), var(TOKEN)?.trim())?;
        if let (Ok(cert), Where::Address(_, own)) = (var(CLIENT_CERT), &mut r.at) {
            *own = Some((cert.into(), var(CLIENT_KEY)?.into()));
        }
        Ok(r)
    }

    /// The repository `url` names, on a host whose certificate `ca` signed.
    pub fn new(url: &str, ca: PathBuf, token: &str) -> Result<Remote> {
        let (name, port, repository) = split(url).ok_or_else(not_an_address)?;
        Ok(Remote {
            at: Where::Address(Address { name, port, ca }, None),
            repository,
            token: token.to_string(),
            pauses: PAUSES.to_vec(),
            moved: Cell::new(false),
            last: Cell::new(None),
            notes: RefCell::default(),
        })
    }

    /// What people should know that came with something that then failed: who
    /// can read the private files now, and who did that. It is not said again.
    pub fn notes(&self) -> Vec<String> {
        self.notes.take()
    }

    /// Other pauses between tries after a break, one for each try.
    pub fn with_pauses(mut self, pauses: Vec<Duration>) -> Remote {
        self.pauses = pauses;
        self
    }

    fn run<T>(&self, f: impl AsyncFnMut(&mut Client) -> Result<T>) -> Result<T> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(RepoError::from)?
            .block_on(self.persist(f))
    }

    /// Does `f` on a connection, and again on a new one when that may help.
    /// The tries count anew whenever something arrived for good: over a line
    /// that breaks every few minutes a large transfer needs many.
    async fn persist<T>(&self, mut f: impl AsyncFnMut(&mut Client) -> Result<T>) -> Result<T> {
        let mut pauses = self.pauses.iter().copied();
        self.last.set(None);
        loop {
            self.moved.set(false);
            let done: Result<T> = async {
                let (name, k) = match &self.at {
                    Where::Address(a, own) => {
                        let way = a.way(own.as_ref())?;
                        let mut c = Client::through(&way, Some(self.token.clone())).await?;
                        return f(&mut c).await;
                    }
                    Where::Known(name, k) => (name, crate::hosts::latest(name, k)),
                };
                let (mut c, token) = sign_in(name, k).await?;
                let done = f(&mut c).await?;
                crate::hosts::keep_signed_in(name, &token, &mut c).await;
                Ok(done)
            }
            .await;
            let e = match done {
                Ok(t) => return Ok(t),
                Err(e) => e,
            };
            if self.moved.get() {
                pauses = self.pauses.iter().copied();
            }
            let (Some(least), Some(pause)) = (e.again(), pauses.next()) else {
                return Err(e);
            };
            tokio::time::sleep(pause.max(least)).await;
        }
    }

    /// Compares what is still missing with what was missing on the last
    /// connection. Bytes that went out or came in do not count: they may be
    /// lost again with it, every time.
    fn note(&self, missing: &[(String, u64)], records: usize) {
        let there = missing.iter().map(|m| m.1).sum::<u64>();
        let now = (missing.len() + records, there);
        let before = self.last.replace(Some(now));
        let nearer = |b: (usize, u64)| now.0 < b.0 || now.0 == b.0 && now.1 > b.1;
        self.moved.set(before.is_some_and(nearer));
    }

    /// [`Remote::push_with`] for a branch without private files.
    pub fn push(&self, repo: &Repo, branch: &str) -> Result<SyncResult> {
        self.push_with(repo, branch, &By::default(), None)
    }

    /// [`Repo::push`] to the host. The host's name for the pusher is the
    /// token's, whatever `sc` was told here. Private files go first and
    /// encrypted (docs/private-files.md), which takes the vault.
    pub fn push_with(
        &self,
        repo: &Repo,
        branch: &str,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<SyncResult> {
        match self.push_branch(repo, branch, false) {
            Err(RemoteError::PrivateFirst(commits)) => {
                let v = v.ok_or(RepoError::OnlyInVault)?;
                let sent = self.send_private(repo, &commits, by, v, None, false)?;
                let mut done = self.push_branch(repo, branch, true)?;
                done.private = commits.len();
                done.notes.splice(0..0, sent.notes);
                Ok(done)
            }
            done => done,
        }
    }

    /// Asks for all the host's locks, a part at a time, and keeps them in
    /// `repo`.
    async fn learn_locks(&self, c: &mut Client, repo: &Repo) -> Result<Vec<FileLock>> {
        let mut all: Vec<FileLock> = Vec::new();
        let mut tip: Option<String> = None;
        // Each round begins anew only because someone changed a lock.
        for _ in 0..100_000 {
            let ask = Ask::Locks {
                repository: self.repository.clone(),
                after: all.last().map(|l| l.path.clone()).unwrap_or_default(),
            };
            let part: Locks = c.ask(&ask).await?;
            if tip.as_ref().is_some_and(|t| *t != part.tip) {
                all.clear();
                tip = None;
                continue;
            }
            let on = part.locks.first().map(|l| &l.path) > all.last().map(|l| &l.path);
            if part.more && !on || all.len() > 1_000_000 {
                return Err(HostError::Strange("a list of locks without an end").into());
            }
            all.extend(part.locks);
            if !part.more {
                repo.know_locks(&part.tip, all.clone())?;
                return Ok(all);
            }
            tip = Some(part.tip);
        }
        Err(RepoError::Usage("the locks change too fast to be read".into()).into())
    }

    /// The same if they are others than `repo` knows. What it was part of is
    /// done: a failure here only leaves the old ones, and the host judges by
    /// its own.
    async fn refresh_locks(&self, c: &mut Client, repo: &Repo, tip: &str) {
        if repo.known_locks_tip().as_deref() != Some(tip) {
            let _ = self.learn_locks(c, repo).await;
        }
    }

    /// Which files are locked on the host now.
    pub fn locks(&self, repo: &Repo) -> Result<Vec<FileLock>> {
        self.run(async |c: &mut Client| self.learn_locks(c, repo).await)
    }

    /// Every lock, unlock and break there, oldest first.
    pub fn lock_log(&self) -> Result<Vec<LockEvent>> {
        self.run(async |c: &mut Client| {
            let mut all: Vec<LockEvent> = Vec::new();
            loop {
                let ask = Ask::LockLog {
                    repository: self.repository.clone(),
                    from: all.len(),
                };
                let part: LockLog = c.ask(&ask).await?;
                if part.more && part.events.is_empty() {
                    return Err(HostError::Strange("a log without an end").into());
                }
                all.extend(part.events);
                if !part.more {
                    return Ok(all);
                }
            }
        })
    }

    /// [`Repo::lock_files`] on the host, for the account of the token. Private
    /// names never leave this computer.
    pub fn lock(&self, repo: &Repo, paths: &[String], note: &str) -> Result<Vec<FileLock>> {
        repo.check_public(paths)?;
        let ask = Ask::Lock {
            repository: self.repository.clone(),
            paths: paths.to_vec(),
            note: note.into(),
        };
        let (changed, all) = self.change_locks(repo, &ask)?;
        let mine: HashSet<String> = changed.into_iter().collect();
        Ok(all.into_iter().filter(|l| mine.contains(&l.path)).collect())
    }

    /// [`Repo::unlock_files`] on the host.
    pub fn unlock(
        &self,
        repo: &Repo,
        paths: &[String],
        reason: Option<&str>,
    ) -> Result<Vec<String>> {
        let paths = repo.may_name(paths)?;
        if paths.is_empty() {
            return Ok(paths);
        }
        let ask = Ask::Unlock {
            repository: self.repository.clone(),
            paths,
            reason: reason.map(String::from),
        };
        Ok(self.change_locks(repo, &ask)?.0)
    }

    /// Asked again after a lost answer, both do nothing more.
    fn change_locks(&self, repo: &Repo, ask: &Ask) -> Result<(Vec<String>, Vec<FileLock>)> {
        // What a host reads of one request.
        if serde_json::to_vec(ask).map_or(0, |v| v.len()) > ASK {
            return Err(RepoError::Usage("too many files at once: name fewer".into()).into());
        }
        self.run(async |c: &mut Client| {
            let done: Changed = c.ask(ask).await?;
            Ok((done.paths, self.learn_locks(c, repo).await?))
        })
    }

    fn refs(&self) -> Result<Refs> {
        let ask = Ask::Refs {
            repository: self.repository.clone(),
        };
        self.run(async |c: &mut Client| Ok(c.ask(&ask).await?))
    }

    /// Brings what the host has of encrypted files here, and opens what this
    /// person has the keys for.
    fn take_private(
        &self,
        repo: &Repo,
        by: &By,
        v: &Vault,
        also: Option<Accept>,
    ) -> Result<Absorbed> {
        // A host nothing was pushed to yet does not even know which repository
        // this is.
        if self.refs()?.branches.contains_key(SEALED) {
            let parcel = self.fetch(repo, Which::Named(vec![SEALED.into()]))?;
            repo.take_sealed(Some(&parcel), by)?;
        } else {
            repo.take_sealed(None, by)?;
        }
        let _ = repo.drop_parcel();
        Ok(repo.open_sealed(v, also)?)
    }

    /// Sends the private files of `commits`, encrypted, and the ring if the
    /// host does not have it as this person does. `change` makes a new ring
    /// from the present one; it runs again on the newest when someone else was
    /// faster. `begin`: this person starts a ring of their own, whatever is
    /// there. With either, all else that is there is looked at too.
    fn send_private(
        &self,
        repo: &Repo,
        commits: &[String],
        by: &By,
        v: &Vault,
        change: Option<Change>,
        begin: bool,
    ) -> Result<Done> {
        let person = by.agent.is_none();
        if change.is_some() && !person {
            return Err(RemoteError::Setup(
                "a person decides who can read private files, not an agent".into(),
            ));
        }
        let me = Me::in_vault(v).map_err(RepoError::from)?;
        let mut out = Done {
            mine: Some(me.public),
            ..Done::default()
        };
        let mut tries = 0;
        loop {
            let found = self.take_private(repo, by, v, None)?;
            out.notes.extend(self.said(repo, v, &found)?);
            let had = Kept::find(v, repo.id()).map_err(RepoError::from)?;
            // Until they say which list counts, no file goes to whoever the
            // other one is without. Either answer is one command of their own.
            if change.is_none()
                && let (Some(k), Some(p)) = (&had, found.other)
            {
                return Err(RemoteError::Setup(format!(
                    "nothing was sent: {0} made another list of who can read the private files than the one you go by. Ask {0}. If theirs is right: `sc private accept --name {0} {p}`; if yours is: `sc private accept {1}`",
                    k.name_of(p).unwrap_or("someone"),
                    me.public
                )));
            }
            let (mut ring, new) = match (&had, &by.person) {
                (Some(k), _) => match change {
                    Some(f) => (f(k, &me).map_err(RepoError::from)?, true),
                    // The host was put back to an earlier day, or is another
                    // one; or someone went on from a ring of then, and with
                    // this one everybody has all keys.
                    None if person && !repo.has_ring(&me, k)? => {
                        (k.again().map_err(RepoError::from)?, true)
                    }
                    None => (k.ring.clone(), false),
                },
                (None, _) if !begin && repo.someones_ring()? => {
                    return Err(RemoteError::Setup(not_yet(&found, &me)));
                }
                (None, Some(name)) => {
                    let ring = Ring::first(repo.id(), name, &me).map_err(RepoError::from)?;
                    match change.filter(|_| !begin) {
                        None => (ring, true),
                        Some(f) => {
                            let k = Kept::begin(ring, &me);
                            (f(&k, &me).map_err(RepoError::from)?, true)
                        }
                    }
                }
                (None, None) => {
                    return Err(RemoteError::Setup(
                        "say who you are (SC_PERSON): the first to send private files is the first who can read them".into(),
                    ));
                }
            };
            let there = match &had {
                Some(k) if !person => repo.has_newest(&me, k)?,
                _ => person,
            };
            if !there {
                return Err(RemoteError::Setup(
                    "the host does not have the list of who can read the private files, and only a person sends it: `sc push` by a person first, with the vault".into(),
                ));
            }
            if let Some(k) = &had
                && let Some(mut other) = repo.elsewhere(&me, k)?
            {
                let key = |r: &Ring, n: &String| r.members.get(n).map(|m| m.key);
                (other.strange).retain(|n| key(&ring, n) == key(&k.ring, n));
                // Their own key says that their list is meant for here.
                if !begin && !other.strange.is_empty() {
                    return Err(RemoteError::Setup(from_a_copy(&other, &me)));
                }
                if tries == 0 {
                    out.notes.push(another_list(&other));
                }
            }
            if ring.too_many() {
                ring.thin(&repo.used_keys()?).map_err(RepoError::from)?;
            }
            let before = self.refs()?.branches;
            let look = match change {
                Some(_) => repo.private_before(before.values())?,
                None => Vec::new(),
            };
            let before = before.get(SEALED).cloned();
            let sent = repo.seal(v, &me, (&ring, new), commits, &look, by)?;
            let Some(tip) = &sent.tip else {
                return Ok(out);
            };
            let e = match self.push_branch(repo, SEALED, true) {
                Ok(r) if r.tip.as_ref() == Some(tip) => None,
                Ok(_) => Some(HostError::Strange("it took something else").into()),
                Err(e) => Some(e),
            };
            let now = match e {
                None => Some(tip.clone()),
                Some(_) => self.refs()?.branches.remove(SEALED),
            };
            // Also when only the answer was lost.
            if now.as_ref() == Some(tip) {
                if sent.again > 0 {
                    out.notes.push(format!(
                        "the private files of {} commit(s) were there already, but not whole or not as you have them: sent again beside that",
                        sent.again
                    ));
                }
                if sent.lost > 0 {
                    out.notes.push(format!(
                        "the private files of {} commit(s) are locked for you and not on the host: a note that says so went in their place. Whoever can read them sends them with their next push",
                        sent.lost
                    ));
                }
                if let Some((id, place)) = &sent.ring {
                    let mut kept = Kept::step(had.clone(), ring, me.public, id, *place).0;
                    kept.keep(v).map_err(RepoError::from)?;
                    if change.is_some() {
                        repo.look_back(&me, had.as_ref(), &mut kept)?;
                        kept.keep(v).map_err(RepoError::from)?;
                        out.doubts = kept.doubts(me.public);
                    }
                }
                repo.note_sent(&sent)?;
                return Ok(out);
            }
            tries += 1;
            // Someone else's came first: ours goes on top of it.
            let moved = now != before || repo.sealed_parent()? != before;
            match e {
                Some(e) if !moved => return Err(e),
                _ if tries == TRIES => return Err(RemoteError::Overtaken(TRIES)),
                _ => {}
            }
            // Two who both begin again at once would meet again.
            let mut rnd = [0u8; 1];
            let _ = getrandom::fill(&mut rnd);
            let longest = u64::from(tries.saturating_sub(2).min(8)) * 100;
            std::thread::sleep(Duration::from_millis(longest * u64::from(rnd[0]) / 255));
        }
    }

    /// Lets the person `name` with the key `who` read this repository's
    /// private files. [`Done::mine`] is this person's own key, for them to
    /// accept. In the place of another key of that name, as after a computer
    /// was lost, that one goes as with [`Remote::unshare`].
    pub fn share(
        &self,
        repo: &Repo,
        name: &str,
        who: Person,
        choice: &Choice,
        by: &By,
        v: &Vault,
    ) -> Result<Done> {
        let with = |k: &Kept, me: &Me| k.with(me, name, who, choice);
        self.send_private(repo, &[], by, v, Some(&with), false)
    }

    /// Takes `name` out of those who can read what is private from now on, and
    /// everybody who is there on their word, unless this person answers for
    /// them.
    pub fn unshare(
        &self,
        repo: &Repo,
        name: &str,
        choice: &Choice,
        by: &By,
        v: &Vault,
    ) -> Result<Done> {
        let without = |k: &Kept, me: &Me| k.without(me, name, choice);
        self.send_private(repo, &[], by, v, Some(&without), false)
    }

    /// Asks the host who can read now, as a pull does, and touches no branch.
    pub fn look_private(&self, repo: &Repo, by: &By, v: &Vault) -> Result<(Absorbed, Vec<String>)> {
        let found = self.take_private(repo, by, v, None)?;
        let notes = self.said(repo, v, &found)?;
        Ok((found, notes))
    }

    /// Takes the ring that `who`, called `name`, sealed for this person. With
    /// their own key it is theirs that counts: they begin one if they have
    /// none, whoever put something there before, and send it again if the host
    /// lost it. `again`: also if someone took them out since. Whoever had a list
    /// before sends the one they go by now, so that the others know it.
    pub fn accept(
        &self,
        repo: &Repo,
        name: &str,
        who: Person,
        again: bool,
        by: &By,
        v: &Vault,
    ) -> Result<(Absorbed, Done)> {
        let same = |k: &Kept, _: &Me| k.again();
        if who == Me::in_vault(v).map_err(RepoError::from)?.public {
            let done = self.send_private(repo, &[], by, v, Some(&same), true)?;
            return Ok((Absorbed::default(), done));
        }
        if by.agent.is_some() {
            return Err(RemoteError::Setup(
                "a person decides whose word counts for private files, not an agent".into(),
            ));
        }
        ring::trust(v, repo.id(), name, who).map_err(RepoError::from)?;
        let had = Kept::find(v, repo.id()).map_err(RepoError::from)?;
        let found = self.take_private(repo, by, v, Some(Accept { who, again }))?;
        let notes = self.said(repo, v, &found)?;
        repo.fill_private(v)?;
        let mut done = Done::default();
        if had.is_some() && found.taken_out_by.is_none() {
            match self.send_private(repo, &[], by, v, Some(&same), false) {
                Ok(sent) => done = sent,
                Err(e) => done.notes.push(format!(
                    "the others could not be told that you go by this list now, so do it once more later: {e}"
                )),
            }
        }
        done.notes.splice(0..0, notes);
        Ok((found, done))
    }

    /// `private_sent`: what its commits have of private files is there.
    fn push_branch(&self, repo: &Repo, branch: &str, private_sent: bool) -> Result<SyncResult> {
        let tip = repo
            .branches()?
            .get(branch)
            .cloned()
            .ok_or_else(|| RepoError::Usage(format!("no branch named {branch:?} here")))?;
        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd)
            .map_err(|_| RepoError::Io(std::io::Error::other("random failed")))?;
        let attempt = crate::crypto::hex(&rnd);
        let done = self.run(async |c: &mut Client| {
            let refs: Refs = c
                .ask(&Ask::Refs {
                    repository: self.repository.clone(),
                })
                .await?;
            self.refresh_locks(c, repo, &refs.locks).await;
            let have: Vec<String> = refs.branches.into_values().collect();
            let mut out = repo.outgoing(std::slice::from_ref(&tip), &have)?;
            // An approval given after an earlier push must still get there.
            let mut with_tip = out.commits.clone();
            if !with_tip.contains(&tip) {
                with_tip.push(tip.clone());
            }
            if !private_sent {
                let private = repo.with_private(&out.commits)?;
                if !private.is_empty() {
                    return Err(RemoteError::PrivateFirst(private));
                }
            }
            let records = repo.record_names(&with_tip, true)?;
            self.send(c, repo, branch, &tip, &mut out, &attempt, records)
                .await
        })?;
        Ok(SyncResult {
            branch: branch.to_string(),
            outcome: match done.outcome.as_str() {
                "up-to-date" => "up-to-date",
                "created" => "created",
                _ => "pushed",
            },
            tip: Some(done.tip),
            commits: done.commits,
            objects: done.objects,
            private: 0,
            private_skipped: 0,
            no_place: done.no_place,
            locked: None,
            notes: crate::repo::yes_notes(&done.yes_brought),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn send(
        &self,
        c: &mut Client,
        repo: &Repo,
        branch: &str,
        tip: &str,
        out: &mut Outgoing,
        attempt: &str,
        records: Vec<Named>,
    ) -> Result<Pushed> {
        let ask = Ask::Push {
            repository: self.repository.clone(),
            id: repo.id().to_string(),
            branch: branch.to_string(),
            tip: tip.to_string(),
            objects: out.objects.len() as u64,
            bytes: out.bytes,
            records: records.iter().map(|r| r.bytes + 2 * FILE).sum(),
        };
        let up: Upload = c.ask(&ask).await?;
        let mut wanted = Vec::new();
        for part in out.objects.chunks(OFFER) {
            let list = packet::id_list(part).ok_or(HostError::Strange("a bad id here"))?;
            c.send(Kind::Offer, list).await?;
            wanted.extend(c.wants().await?);
        }
        let mut told = Vec::new();
        for part in records.chunks(TELL) {
            let part: Vec<_> = part
                .iter()
                .map(|r| (r.commit.clone(), r.name.clone()))
                .collect();
            let list = packet::told_list(&part).ok_or(HostError::Strange("a bad id here"))?;
            c.send(Kind::Told, list).await?;
            told.extend(c.wants().await?.into_iter().map(|w| w.0));
        }
        self.note(&wanted, told.len());
        send_objects(c, repo, &wanted).await?;
        let mut out = Outbound::new(told, true);
        while let Some(message) = out.next(repo)? {
            c.send(Kind::Records, message).await?;
        }
        let finish = Ask::Finish {
            upload: up.upload,
            attempt: attempt.to_string(),
        };
        Ok(c.same(&finish).await?)
    }

    /// Fetches what the host has on some of its branches and `into` lacks into
    /// a parcel.
    fn fetch(&self, into: &Repo, which: Which) -> Result<Repo> {
        self.fetch_also(into, which, &[])
    }

    /// The same with these commits of the landing queue.
    fn fetch_also(&self, into: &Repo, which: Which, also: &[String]) -> Result<Repo> {
        let (only, sealed) = match which {
            Which::Named(only) => (only, false),
            Which::All { sealed } => (Vec::new(), sealed),
        };
        // First those that say most: what comes stands on them.
        let mut here = into.branches()?;
        let mut first = only.clone();
        first.extend([into.current_branch()?, "main".into()]);
        let mut have: Vec<String> = first.iter().filter_map(|b| here.remove(b)).collect();
        have.extend(here.into_values());
        have.truncate(HAVE);
        self.run(async |c: &mut Client| {
            let ask = Ask::Fetch {
                repository: self.repository.clone(),
                have: have.clone(),
                branches: only.clone(),
                sealed,
                also: also.to_vec(),
            };
            let Fetched { refs, objects, bytes } = c.ask(&ask).await?;
            if refs.id != into.id() {
                return Err(RepoError::Usage(
                    "the host has a different repository under this name; only clones of one repository sync".into(),
                )
                .into());
            }
            let parcel = into.parcel_here(&refs.id)?;
            let mut halves = parcel.halves()?;
            let mut missing = Vec::new();
            let mut due = Due { left: objects, ids: HashSet::new(), bytes, records: HashSet::new() };
            while let Some(offered) = c.offer().await? {
                let wants: Vec<_> = match offered {
                    Offered::Objects(ids) => {
                        let lacking = parcel.lacking(&ids);
                        due.offered(ids.len(), &lacking)?;
                        let from = |id: &String| halves.get(id).map_or(0, Incoming::got);
                        lacking.iter().map(|i| (i.clone(), from(i))).collect()
                    }
                    Offered::Records(all) => {
                        let lacking = parcel.lacking_records(&all)?;
                        due.told(all.len(), &lacking)?;
                        lacking.into_iter().map(|c| (c, 0)).collect()
                    }
                };
                let list = packet::want_list(&wants).ok_or(HostError::Strange("a bad id"))?;
                c.send(Kind::Want, list).await?;
                missing.extend(wants.into_iter().filter(|w| !due.records.contains(&w.0)));
            }
            self.note(&missing, due.records.len());
            receive_wanted(c, &parcel, &mut halves, due).await?;
            parcel.seal_parcel(&refs.head, &refs.branches)?;
            self.refresh_locks(c, into, &refs.locks).await;
            Ok(parcel)
        })
    }

    /// [`Repo::pull`] from the host.
    pub fn pull(
        &self,
        repo: &Repo,
        branch: &str,
        take_remote: bool,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<SyncResult> {
        // Without the vault the encrypted files are of no use here.
        let mut only = vec![branch.to_string()];
        only.extend(v.map(|_| SEALED.to_string()));
        let parcel = self.fetch(repo, Which::Named(only))?;
        if !parcel.branches()?.contains_key(branch) {
            return Err(
                RepoError::Usage(format!("the host has no branch named {branch:?}")).into(),
            );
        }
        let (locked, notes) = self.open_private(repo, &parcel, by, v)?;
        if let Some(v) = v {
            repo.fill_private(v)?;
        }
        let mut done = repo.pull_parcel(&parcel, branch, take_remote, by, v)?;
        (done.locked, done.notes) = (locked, notes);
        if let Some(v) = v {
            // What did not get into it could not be opened: said above.
            done.private_skipped = 0;
            mended(repo, branch, v, &mut done.locked)?;
        }
        // Everything in it is in the repository now, or not wanted.
        let _ = repo.drop_parcel();
        Ok(done)
    }

    /// A new working copy of the branch `branch` alone, without private files.
    pub fn clone_branch(&self, url: &str, dst: &Path, branch: &str, by: &By) -> Result<Repo> {
        let repo = Repo::new_clone(dst, &self.refs()?.id, branch, url)?;
        let parcel = self.fetch(&repo, Which::Named(vec![branch.into()]))?;
        repo.clone_parcel(&parcel, by, None)?;
        if repo.head()?.is_none() {
            return Err(RepoError::Usage(format!("the host has no branch {branch:?}")).into());
        }
        let _ = repo.drop_parcel();
        Ok(repo)
    }

    /// [`Repo::clone_from`] a host. If it is cut off, run it again: what
    /// arrived is still there.
    pub fn clone_to(
        &self,
        url: &str,
        dst: &Path,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<(Repo, Vec<SyncResult>)> {
        let unfinished = Repo::open(dst).ok().filter(|r| {
            // The current branch comes last.
            let whole = r
                .branches()
                .and_then(|b| Ok(b.contains_key(&r.current_branch()?)));
            r.host_remote().as_deref() == Some(url) && whole.is_ok_and(|w| !w)
        });
        let repo = match unfinished {
            Some(r) => r,
            None => {
                let refs = self.refs()?;
                Repo::new_clone(dst, &refs.id, &refs.head, url)?
            }
        };
        let sealed = v.is_some();
        let parcel = self.fetch(&repo, Which::All { sealed })?;
        let (locked, notes) = self.open_private(&repo, &parcel, by, v)?;
        let mut done = repo.clone_parcel(&parcel, by, v)?;
        if let Some(d) = done.first_mut() {
            (d.locked, d.notes) = (locked, notes);
            if let Some(v) = v {
                mended(&repo, &repo.current_branch()?, v, &mut d.locked)?;
            }
        }
        let _ = repo.drop_parcel();
        Ok((repo, done))
    }
}

impl Remote {
    /// What changed about who can read, for the person to see: how anybody notices
    /// what one of them did.
    fn said(&self, repo: &Repo, v: &Vault, found: &Absorbed) -> Result<Vec<String>> {
        let mut out: Vec<String> = found.news.clone();
        if out.len() > 20 {
            out.drain(..out.len() - 20);
            out.insert(0, "more changed before this".into());
        }
        for l in &mut out {
            *l = format!("private files: {l}");
        }
        if let Some(p) = found.other
            && let Some(k) = Kept::find(v, repo.id()).map_err(RepoError::from)?
        {
            out.push(format!(
            "private files: {0} made another list of who can read them than the one you go by. Ask {0}; if theirs is right, `sc private accept --name {0} {p}`",
            k.name_of(p).unwrap_or("someone")
        ));
        }
        self.notes.borrow_mut().extend(out.clone());
        Ok(out)
    }

    /// What came encrypted goes into the vault, before the commits it belongs to.
    /// Says what could not be opened, if anything, and who can read now.
    fn open_private(
        &self,
        repo: &Repo,
        parcel: &Repo,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<(Option<String>, Vec<String>)> {
        let Some(v) = v else {
            return Ok((None, Vec::new()));
        };
        repo.take_sealed(Some(parcel), by)?;
        let found = repo.open_sealed(v, None)?;
        let notes = self.said(repo, v, &found)?;
        let broken = (found.broken > 0).then(|| {
        format!(
            "the encrypted private files of {} commit(s) are damaged, or were never any: whoever made them has them (`sc log`). If the newest one is among them, `sc private restore` goes on from the last ones you can read",
            found.broken
        )
    });
        if found.locked == 0 {
            return Ok((broken, notes));
        }
        let me = Me::in_vault(v).map_err(RepoError::from)?;
        let has = Kept::find(v, repo.id()).map_err(RepoError::from)?.is_some();
        let locked = if has {
            let other = found.stranger.map(|p| {
            format!(
                ". They may be by someone whose word does not count here: if that is a person who should be among those who can read, and this is the key they told you themselves, `sc private accept {p}`"
            )
        });
            let why = match repo.left_out_by(v)? {
                Some(by) => format!(
                    "it seems that {by} took you out of those who can read them. Ask for `sc private share` if that is wrong"
                ),
                None => crate::repo::CANNOT_OPEN.into(),
            };
            format!(
                "the private files of {} commit(s) are locked for you: {why}{}",
                found.locked,
                other.unwrap_or_default()
            )
        } else {
            not_yet(&found, &me)
        };
        Ok((Some(locked), notes))
    }
}

/// Nothing is to be done about commits that cannot be opened when those after
/// them can.
fn mended(repo: &Repo, branch: &str, v: &Vault, locked: &mut Option<String>) -> Result<()> {
    if locked.is_some()
        && Kept::find(v, repo.id()).map_err(RepoError::from)?.is_some()
        && repo.reads_private(branch, v)?
    {
        *locked = Some(format!(
            "some commits have private files that you cannot open (`sc log`). You have those of {branch} as it is now"
        ));
    }
    Ok(())
}

/// The list this person goes by is not from here, for them to see.
fn another_list(other: &Elsewhere) -> String {
    let mut said = Vec::new();
    if !other.new.is_empty() {
        said.push(format!("lets {} read as well", other.new.join(", ")));
    }
    if !other.gone.is_empty() {
        said.push(format!("leaves out {}", other.gone.join(", ")));
    }
    format!(
        "private files: this host had an older list of who can read them, and gets yours now, which {}. That is so after an older backup was put back. If it is wrong, `sc private members` shows yours",
        said.join(" and ")
    )
}

/// The same when somebody is on it on no word that counts here: nothing goes to
/// them before the person has said so in this repository.
fn from_a_copy(other: &Elsewhere, me: &Me) -> String {
    let who = other.strange.join(", ");
    let mut s = format!(
        "nothing was sent: the list of who can read the private files that you go by lets {who} read, and nobody here let them in. Did you accept somebody in another copy of this repository? The two have the same id, so that counts here too. If {who} may read what is here: `sc private accept {}` (your own key) says so. If not: `sc private remove` for each of them",
        me.public
    );
    if !other.gone.is_empty() {
        let gone = other.gone.join(", ");
        s += &format!(", then `sc private share` for {gone}, whom that list leaves out");
    }
    s
}

/// Why this person cannot read a repository's private files yet.
fn not_yet(found: &Absorbed, me: &Me) -> String {
    let first = format!(
        "If nobody you work with has any here, `sc private accept {}` (your own key) makes you the first",
        me.public
    );
    match found.stranger {
        Some(p) => format!(
            "someone whose key you did not accept yet lets you read this repository's private files. If this is the key they told you themselves, `sc private accept {p}`. {first}"
        ),
        None => format!(
            "others have private files here, and you cannot read them yet. Send one of them your key, {}, and ask for `sc private share`. {first}",
            me.public
        ),
    }
}

/// Sends `wants`, many small ones to a message.
async fn send_objects(c: &mut Client, repo: &Repo, wants: &[(String, u64)]) -> Result<()> {
    let mut frame = Vec::new();
    for (hex, from) in wants {
        let id = crate::crypto::unhex(hex)
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or(HostError::Strange("it wants something that is no object"))?;
        let mut from = *from;
        loop {
            if frame.len() + PIECE_HEADER + 1024 > PART {
                c.send(Kind::Part, std::mem::take(&mut frame)).await?;
            }
            let room = PART - frame.len() - PIECE_HEADER;
            let (total, bytes) = repo.object_piece(hex, from, room)?;
            if bytes.is_empty() {
                return Err(RepoError::Corrupt(format!("object {hex} is cut short")).into());
            }
            Piece {
                id,
                total,
                from,
                bytes: &bytes,
            }
            .put(&mut frame);
            from += bytes.len() as u64;
            if from >= total {
                break;
            }
        }
    }
    if !frame.is_empty() {
        c.send(Kind::Part, frame).await?;
    }
    Ok(())
}

/// Puts the pieces of one [`Kind::Part`] frame where they belong. Objects come
/// one after the other, each from its beginning or, if that is among `halves`,
/// from its end; `now` is the one under way. Both sides receive with this.
/// Returns how many are whole now.
pub fn take_in(
    parcel: &Repo,
    halves: &mut HashMap<String, Incoming>,
    now: &mut Option<Incoming>,
    payload: &[u8],
) -> std::result::Result<usize, RepoError> {
    let bad = |what: &str| RepoError::Usage(format!("the other side sent {what}"));
    let mut whole = 0;
    for p in packet::pieces(payload).ok_or_else(|| bad("a message that does not read"))? {
        let id = crate::crypto::hex(&p.id);
        let mut o = match now.take() {
            Some(o) if o.id() == id && o.got() == p.from => o,
            None if p.from == 0 => parcel.incoming(&id, p.total)?,
            None => halves
                .remove(&id)
                .and_then(|o| o.goes_on(p.from, p.total))
                .ok_or_else(|| bad("the end of something it was not asked for"))?,
            _ => return Err(bad("pieces out of order")),
        };
        o.add(p.bytes)?;
        if o.whole() {
            o.finish()?;
            whole += 1;
        } else {
            *now = Some(o);
        }
    }
    Ok(whole)
}

/// What a host still owes us. It sends that and nothing else, or a hostile one
/// could fill this disk with whatever has a right id.
struct Due {
    /// Objects it may still offer, by its own count.
    left: u64,
    /// Those we asked for.
    ids: HashSet<String>,
    /// Bytes they may have, by its own count.
    bytes: u64,
    /// Commits whose records we asked for.
    records: HashSet<String>,
}

impl Due {
    fn bad(what: impl std::fmt::Display) -> RepoError {
        RepoError::Usage(format!("the host sent {what}: nothing here was changed"))
    }

    fn offered(&mut self, n: usize, lacking: &[String]) -> std::result::Result<(), RepoError> {
        self.left = (self.left)
            .checked_sub(n as u64)
            .filter(|_| n > 0)
            .ok_or_else(|| Self::bad("an offer it had not announced"))?;
        for id in lacking {
            if !self.ids.insert(id.clone()) {
                return Err(Self::bad("the same offer twice"));
            }
        }
        Ok(())
    }

    /// The same for the records of `n` commits.
    fn told(&mut self, n: usize, lacking: &[String]) -> std::result::Result<(), RepoError> {
        if n == 0 {
            return Err(Self::bad("an offer it had not announced"));
        }
        for commit in lacking {
            if !self.records.insert(commit.clone()) {
                return Err(Self::bad("the same offer twice"));
            }
        }
        Ok(())
    }

    /// Looks at objects before any of them is stored.
    fn arrives(&mut self, payload: &[u8]) -> std::result::Result<(), RepoError> {
        for p in packet::pieces(payload).unwrap_or_default() {
            let id = crate::crypto::hex(&p.id);
            if !self.ids.remove(&id) {
                if p.from > 0 {
                    continue; // [`take_in`] knows what it belongs to.
                }
                return Err(Self::bad(format_args!(
                    "object {}, which it was not asked for",
                    &id[..12]
                )));
            }
            self.bytes = (self.bytes)
                .checked_sub(p.total)
                .ok_or_else(|| Self::bad("more bytes than it announced"))?;
        }
        Ok(())
    }
}

/// Receives what was wanted until the host's last answer.
async fn receive_wanted(
    c: &mut Client,
    parcel: &Repo,
    halves: &mut HashMap<String, Incoming>,
    mut due: Due,
) -> Result<()> {
    let mut now = None;
    loop {
        match c.wanted().await? {
            Some(Wanted::Pieces(payload)) => {
                due.arrives(&payload)?;
                take_in(parcel, halves, &mut now, &payload)?;
            }
            Some(Wanted::Records(all)) => {
                if let Some(r) = all.iter().find(|r| !due.records.contains(&r.commit)) {
                    let c = r.commit.get(..12).unwrap_or_default();
                    let what = format_args!("records of {c}, which it was not asked for");
                    return Err(Due::bad(what).into());
                }
                parcel.take_records(&all, false)?;
            }
            None if now.is_some() || !due.ids.is_empty() => {
                return Err(Due::bad("less than it had offered").into());
            }
            None => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_read_strictly() {
        let ok = |s: &str| split(s).unwrap_or_else(|| panic!("{s}"));
        assert_eq!(ok("sc://host/game"), ("host".into(), PORT, "game".into()));
        assert_eq!(ok("sc://host:99/game"), ("host".into(), 99, "game".into()));
        assert_eq!(
            ok("sc://[2001:db8::1]:99/game"),
            ("2001:db8::1".into(), 99, "game".into())
        );
        assert_eq!(ok("sc://[2001:db8::1]/game").1, PORT);
        for bad in [
            "sc://host",
            "sc://host/",
            "sc:///game",
            "sc://host:x/game",
            "sc://host:0/game",
            "https://host/game",
            concat!("sc://ada:", "secret@host/game"),
            "sc://token@host/game",
            "sc://host/a/b",
            "sc://host/game?x",
            "sc://[2001:db8::1/game",
        ] {
            assert!(split(bad).is_none(), "{bad}");
        }
    }
}
