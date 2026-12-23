//! `sc://host[:port]/repository` as a remote: push, pull and clone over the
//! network. What is sent and in which order: docs/host.md, "Push and pull".
//!
//! A connection that breaks is made again and goes on where it was: objects
//! that arrived are not sent twice, and a push whose answer was lost is asked
//! about, not repeated.

use crate::host::{Address, Client, HostError, PORT};
use crate::hosts::Known;
use crate::packet::{self, Kind, PIECE_HEADER, Piece};
use crate::repo::{By, Incoming, Outgoing, Records, Repo, RepoError, SyncResult};
use crate::sync::{Ask, FaultKind, Fetched, OFFER, PART, Pushed, Refs, Upload};
use crate::vault::Vault;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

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
    /// On this side.
    #[error(transparent)]
    Repo(#[from] RepoError),
    /// On the way or on the host.
    #[error(transparent)]
    Host(#[from] HostError),
    /// A setting or address.
    #[error("{0}")]
    Setup(String),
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
            RemoteError::Host(e) if e.lasting() => 2,
            RemoteError::Host(
                HostError::Unreachable(_) | HostError::Nowhere { .. } | HostError::Silent,
            ) => 3,
            RemoteError::Host(HostError::Strange(_)) => 2,
        }
    }

    /// Whether the same request may work on a new connection, and after
    /// which pause at least.
    fn again(&self) -> Option<Duration> {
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
    /// How many objects were missing when this was asked last, and how many
    /// bytes of them were there.
    last: Cell<Option<(usize, u64)>>,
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
        })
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
                let way = match &self.at {
                    Where::Address(a, own) => a.way(own.as_ref())?,
                    Where::Known(_, k) => k.way()?,
                };
                let mut c = Client::through(&way, Some(self.token.clone())).await?;
                let done = f(&mut c).await?;
                if let Where::Known(name, _) = &self.at {
                    crate::hosts::keep_signed_in(name, &mut c).await;
                }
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
    fn note(&self, missing: &[(String, u64)]) {
        let now = (missing.len(), missing.iter().map(|m| m.1).sum::<u64>());
        let before = self.last.replace(Some(now));
        let nearer = |b: (usize, u64)| now.0 < b.0 || now.0 == b.0 && now.1 > b.1;
        self.moved.set(before.is_some_and(nearer));
    }

    /// [`Repo::push`] to the host. The host's name for the pusher is the
    /// token's, whatever `sc` was told here.
    pub fn push(&self, repo: &Repo, branch: &str) -> Result<SyncResult> {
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
            let refs: Refs = c.ask(&Ask::Refs { repository: self.repository.clone() }).await?;
            let have: Vec<String> = refs.branches.into_values().collect();
            let mut out = repo.outgoing(std::slice::from_ref(&tip), &have)?;
            // An approval given after an earlier push must still get there.
            let mut with_tip = out.commits.clone();
            if !with_tip.contains(&tip) {
                with_tip.push(tip.clone());
            }
            for id in &out.commits {
                if repo.read_commit(id)?.private.is_some() {
                    return Err(RepoError::Usage(format!(
                        "commit {} has private files, and a host cannot take those over the network yet. Nothing was pushed",
                        &id[..12]
                    ))
                    .into());
                }
            }
            let records = repo.records_of(&with_tip)?;
            self.send(c, repo, branch, &tip, &mut out, &attempt, records).await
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
        records: Vec<Records>,
    ) -> Result<Pushed> {
        let ask = Ask::Push {
            repository: self.repository.clone(),
            id: repo.id().to_string(),
            branch: branch.to_string(),
            tip: tip.to_string(),
            objects: out.objects.len() as u64,
            bytes: out.bytes,
        };
        let up: Upload = c.ask(&ask).await?;
        let mut wanted = Vec::new();
        for part in out.objects.chunks(OFFER) {
            let list = packet::id_list(part).ok_or(HostError::Strange("a bad id here"))?;
            c.send(Kind::Offer, list).await?;
            wanted.extend(c.wants().await?);
        }
        self.note(&wanted);
        send_objects(c, repo, &wanted).await?;
        let finish = Ask::Finish {
            upload: up.upload,
            attempt: attempt.to_string(),
            records,
        };
        Ok(c.same(&finish).await?)
    }

    /// Fetches what the host has and `into` lacks into a parcel.
    fn fetch(&self, into: &Repo) -> Result<Repo> {
        let dir = into.parcel_dir();
        let have: Vec<String> = into.branches()?.into_values().take(1000).collect();
        self.run(async |c: &mut Client| {
            let ask = Ask::Fetch { repository: self.repository.clone(), have: have.clone() };
            let Fetched { refs, objects, bytes } = c.ask(&ask).await?;
            if refs.id != into.id() {
                return Err(RepoError::Usage(
                    "the host has a different repository under this name; only clones of one repository sync".into(),
                )
                .into());
            }
            let parcel = Repo::parcel(&dir, &refs.id, into)?;
            let mut halves = parcel.halves()?;
            let mut missing = Vec::new();
            let mut due = Due { left: objects, ids: HashSet::new(), bytes };
            while let Some(offered) = c.offer().await? {
                let lacking = parcel.lacking(&offered);
                due.offered(offered.len(), &lacking)?;
                let from = |id: &String| halves.get(id).map_or(0, Incoming::got);
                let wants: Vec<_> = lacking.iter().map(|i| (i.clone(), from(i))).collect();
                let list = packet::want_list(&wants).ok_or(HostError::Strange("a bad id"))?;
                c.send(Kind::Want, list).await?;
                missing.extend(wants);
            }
            self.note(&missing);
            let records: Vec<Records> =
                receive_objects(c, &parcel, &mut halves, due).await?;
            parcel.seal_parcel(&refs.head, &refs.branches, &records)?;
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
        let parcel = self.fetch(repo)?;
        if !parcel.branches()?.contains_key(branch) {
            return Err(
                RepoError::Usage(format!("the host has no branch named {branch:?}")).into(),
            );
        }
        let done = repo.pull_parcel(&parcel, branch, take_remote, by, v)?;
        // Everything in it is in the repository now, or not wanted.
        let _ = std::fs::remove_dir_all(repo.parcel_dir());
        Ok(done)
    }

    /// [`Repo::clone_from`] a host. If it is cut off, run it again: what
    /// arrived is still there.
    pub fn clone_to(&self, url: &str, dst: &Path, by: &By) -> Result<(Repo, Vec<SyncResult>)> {
        let unfinished = Repo::open(dst).ok().filter(|r| {
            r.host_remote().as_deref() == Some(url) && r.branches().is_ok_and(|b| b.is_empty())
        });
        let repo = match unfinished {
            Some(r) => r,
            None => {
                let ask = Ask::Refs {
                    repository: self.repository.clone(),
                };
                let refs: Refs = self.run(async |c: &mut Client| Ok(c.ask(&ask).await?))?;
                Repo::new_clone(dst, &refs.id, &refs.head, url)?
            }
        };
        let parcel = self.fetch(&repo)?;
        let done = repo.clone_parcel(&parcel, by)?;
        let _ = std::fs::remove_dir_all(repo.parcel_dir());
        Ok((repo, done))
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

/// Receives objects until the host's last answer.
async fn receive_objects(
    c: &mut Client,
    parcel: &Repo,
    halves: &mut HashMap<String, Incoming>,
    mut due: Due,
) -> Result<Vec<Records>> {
    let mut now = None;
    loop {
        match c.part_or_answer().await? {
            Ok(payload) => {
                due.arrives(&payload)?;
                take_in(parcel, halves, &mut now, &payload)?;
            }
            Err(_) if now.is_some() || !due.ids.is_empty() => {
                return Err(Due::bad("less than it had offered").into());
            }
            Err(records) => return Ok(records),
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
