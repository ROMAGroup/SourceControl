//! Push and pull on a connection: the messages. What happens to a push is in
//! [`crate::uploads`].

use crate::accounts::{Permission, Place, Who};
use crate::db::View;
use crate::dir::free_space;
use crate::error::DbError;
use crate::jobs;
use crate::limits::{Cost, Key, place_name, places as address_places};
use crate::places;
use crate::quota::NoRoom;
use crate::record::{self, Line, Outcome};
use crate::server::{Bye, Conn, Host, Turn, WAIT};
use crate::uploads::{self, Announced, HandOver, Upload};
use sc::packet::{self, Frame, Kind, MAX_PAYLOAD, PIECE_HEADER, Piece};
use sc::remote::take_in;
use sc::repo::{By, Incoming, Named, Outbound, Outgoing, Records, Repo, RepoError, SEALED};
use sc::sync::{self, Ask, Fault, FaultKind, Fetched, LOG, OFFER, PAGE, PART, Refs, TELL};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::timeout;

/// The largest message of a push or pull: a list of what is offered.
const LIST: usize = MAX_PAYLOAD;
/// A fetch of more commits than this waits for its turn.
const FEW: usize = 500;

/// What happens to a branch as a whole.
pub(crate) enum Change {
    /// It goes, and is at this commit now.
    Remove(String),
    /// It comes back: to where it was last, or at the removal that this commit
    /// names.
    Restore(Option<String>),
}

/// Why a step with a repository did not work.
pub(crate) enum Trouble {
    Db(DbError),
    Repo(RepoError),
    /// The upload ended, or another connection has it: the same push finds
    /// what became of it on a new one.
    Over,
    /// A job takes the same push in, and that lacks approvals or results that
    /// this one has: they can come when it is done.
    Landing,
}

fn over() -> Fault {
    soon(NoRoom::Over.to_string())
}

fn soon(why: String) -> Fault {
    Fault {
        retry_ms: Some(500),
        ..Fault::new(FaultKind::Busy, why)
    }
}

impl From<DbError> for Trouble {
    fn from(e: DbError) -> Trouble {
        Trouble::Db(e)
    }
}

impl From<RepoError> for Trouble {
    fn from(e: RepoError) -> Trouble {
        Trouble::Repo(e)
    }
}

impl From<NoRoom> for Trouble {
    fn from(e: NoRoom) -> Trouble {
        match e {
            NoRoom::Db(e) => Trouble::Db(e),
            NoRoom::Over => Trouble::Over,
            e => Trouble::Repo(RepoError::Usage(e.to_string())),
        }
    }
}

impl Conn {
    fn no<T>(stream: u32, kind: FaultKind, text: impl Into<String>) -> Result<T, Bye> {
        Err(Bye::No(stream, Fault::new(kind, text)))
    }

    /// Blocking work with a repository. A client hears what is wrong with
    /// what it sent; what is wrong here goes to the log.
    pub(crate) async fn work<T: Send + 'static>(
        &self,
        stream: u32,
        f: impl FnOnce(&Host) -> Result<T, Trouble> + Send + 'static,
    ) -> Result<T, Bye> {
        let done = self.h.blocking(move |h| Ok(f(h))).await;
        match done.map_err(Trouble::Db).and_then(|r| r) {
            Ok(t) => Ok(t),
            Err(Trouble::Db(e)) => Err(self.failed(stream, &e)),
            Err(Trouble::Repo(e @ (RepoError::Io(_) | RepoError::Setup(_)))) => {
                (self.h.log)(&format!("work in a repository failed: {e}"));
                Self::no(
                    stream,
                    FaultKind::Internal,
                    "something failed inside the host; who runs it can see what",
                )
            }
            Err(Trouble::Over) => Err(Bye::No(stream, over())),
            Err(Trouble::Landing) => {
                let why = "this push is being taken in, without the approvals or results that came since: push again when it is done";
                Err(Bye::No(stream, soon(why.into())))
            }
            Err(Trouble::Repo(e)) => {
                let root = self.h.dir.root().to_string_lossy().into_owned();
                Self::no(
                    stream,
                    FaultKind::Refused,
                    e.to_string().replace(&root, "(host)"),
                )
            }
        }
    }

    fn payers(&self, w: &Who, p: &Place) -> Vec<Key> {
        let mut k: Vec<Key> = address_places(self.ip).into_iter().flatten().collect();
        k.extend([
            Key::Token(w.token),
            Key::Person(w.person),
            Key::Repository(p.id),
        ]);
        k
    }

    /// Counts a request that makes the host work.
    pub(crate) fn heavy(&self, stream: u32, w: &Who, p: &Place) -> Result<(), Bye> {
        let wants: Vec<_> = self
            .payers(w, p)
            .into_iter()
            .map(|k| (k, Cost::Heavy, 1.0))
            .collect();
        self.h.limiter.take(Instant::now(), &wants).map_err(|wait| {
            Bye::No(
                stream,
                Fault {
                    retry_ms: u64::try_from(wait.as_millis().max(1)).ok(),
                    ..Fault::new(
                        FaultKind::TooMuch,
                        "too many pushes and pulls at once: wait a moment",
                    )
                },
            )
        })
    }

    /// Counts bytes, and slows the transfer down when it is over its rate.
    /// Nothing is refused: the other side just waits.
    async fn bytes(&self, w: &Who, p: &Place, n: usize) {
        self.pay(w, p, &[(Cost::Bytes, n as f64)]).await;
    }

    /// Which of what was `offered` the client wants. Only of that: an id alone
    /// opens nothing else here.
    async fn wanted(
        &mut self,
        s: u32,
        offered: impl Iterator<Item = &String>,
    ) -> Result<Vec<(String, u64)>, Bye> {
        let offered: std::collections::HashSet<&String> = offered.collect();
        let (f, _room) = self.next(s).await?;
        let ids = Some(&f)
            .filter(|f| f.kind == Kind::Want)
            .and_then(|f| packet::wants(&f.payload));
        match ids {
            Some(ids)
                if ids.len() <= offered.len() && ids.iter().all(|(i, _)| offered.contains(i)) =>
            {
                Ok(ids)
            }
            _ => Self::no(
                s,
                FaultKind::BadRequest,
                "say which of the offered objects you want",
            ),
        }
    }

    /// Counts an offer of `ids` objects in `n` bytes, and waits like
    /// [`Conn::bytes`]. The host looks for each on the disk, so a whole list
    /// is as much work as a push, and a few are next to none.
    async fn offered(&self, w: &Who, p: &Place, ids: usize, n: usize) {
        let work = ids as f64 / OFFER as f64;
        let costs = [
            (Cost::Requests, 1.0),
            (Cost::Bytes, n as f64),
            (Cost::Heavy, work),
        ];
        self.pay(w, p, &costs).await;
    }

    async fn pay(&self, w: &Who, p: &Place, costs: &[(Cost, f64)]) {
        let payers = self.payers(w, p);
        let wants: Vec<_> = costs
            .iter()
            .flat_map(|(c, n)| payers.iter().map(|k| (*k, *c, *n)))
            .collect();
        while let Err(wait) = self.h.limiter.take(Instant::now(), &wants) {
            tokio::time::sleep(wait.min(Duration::from_secs(1))).await;
        }
    }

    /// The next message of the request under way.
    async fn next(&mut self, stream: u32) -> Result<(Frame, OwnedSemaphorePermit), Bye> {
        self.io.set_idle_timeout(self.h.set.message);
        let mut stopping = self.h.stopping.clone();
        let head = tokio::select! {
            // A push that was not finished goes on after the restart.
            _ = stopping.wait_for(|s| *s) => {
                let f = Fault::new(FaultKind::Stopping, "the host is stopping; try again in a minute");
                return Err(Bye::Last(stream, f));
            }
            h = self.io.recv_header() => h?.ok_or(Bye::Silent)?,
        };
        let got = self.message(head, LIST).await?;
        if got.0.stream != stream {
            return Err(Bye::Last(
                stream,
                Fault::new(FaultKind::BadRequest, "one request at a time"),
            ));
        }
        Ok(got)
    }

    async fn frame(&mut self, kind: Kind, stream: u32, payload: Vec<u8>) -> Result<(), Bye> {
        let f = Frame::new(kind, stream, payload).map_err(|_| Bye::Silent)?;
        match timeout(self.h.set.message, self.io.send(&f)).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(Bye::Silent),
        }
    }

    pub(crate) async fn refs(&mut self, s: u32, repository: &str) -> Result<(), Bye> {
        let (_, p) = self.may(s, repository, Permission::Read).await?;
        let refs = self
            .work(s, move |h| Ok(refs_of(&places::open(&h.dir, p.id)?)?))
            .await?;
        self.say(Kind::Answer, s, &refs).await
    }

    pub(crate) async fn locks(
        &mut self,
        s: u32,
        repository: &str,
        after: String,
    ) -> Result<(), Bye> {
        let (_, p) = self.may(s, repository, Permission::Read).await?;
        let (tip, locks, more) = self
            .work(s, move |h| {
                Ok(places::open(&h.dir, p.id)?.locks_after(&after, PAGE)?)
            })
            .await?;
        self.say(Kind::Answer, s, &sync::Locks { tip, locks, more })
            .await
    }

    pub(crate) async fn lock_log(
        &mut self,
        s: u32,
        repository: &str,
        from: usize,
    ) -> Result<(), Bye> {
        let (w, p) = self.may(s, repository, Permission::Read).await?;
        // It reads all of the log each time.
        self.heavy(s, &w, &p)?;
        let (events, more) = self
            .work(s, move |h| {
                Ok(places::open(&h.dir, p.id)?.lock_events_from(from, LOG)?)
            })
            .await?;
        self.say(Kind::Answer, s, &sync::LockLog { events, more })
            .await
    }

    /// Locks files, or lets go of them, for the account of the token: what the
    /// client says of who it is counts for nothing.
    pub(crate) async fn change_locks(
        &mut self,
        s: u32,
        repository: &str,
        f: impl FnOnce(&Repo, &By) -> Result<Vec<String>, RepoError> + Send + 'static,
    ) -> Result<(), Bye> {
        let (w, p) = self.may(s, repository, Permission::Push).await?;
        self.heavy(s, &w, &p)?;
        let _turn = self.a_turn(s).await?;
        let by = w.by();
        let paths = self
            .work(s, move |h| Ok(f(&places::open(&h.dir, p.id)?, &by)?))
            .await?;
        self.say(Kind::Answer, s, &sync::Changed { paths }).await
    }

    /// Takes `branch` away or puts one back. Written down before and after,
    /// like a push.
    pub(crate) async fn change_branch(
        &mut self,
        s: u32,
        repository: &str,
        branch: String,
        change: Change,
    ) -> Result<(), Bye> {
        let (w, p) = self.may(s, repository, Permission::Push).await?;
        self.heavy(s, &w, &p)?;
        let (tip, least) = match &change {
            Change::Remove(tip) => (Some(tip), 64),
            Change::Restore(at) => (at.as_ref(), 12),
        };
        let hex = |t: &&String| {
            (least..=64).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_hexdigit())
        };
        if sc::repo::check_branch_name(&branch).is_err() || !tip.as_ref().is_none_or(hex) {
            return Self::no(s, FaultKind::BadRequest, "this is no branch or commit id");
        }
        // As for commits of others in a push: never an agent.
        let others = w.kind == crate::accounts::Kind::Person
            && self.may(s, repository, Permission::Admin).await.is_ok();
        let line = Line {
            what: match change {
                Change::Remove(_) => "branch.remove",
                Change::Restore(_) => "branch.restore",
            },
            who: w.by().display(),
            token: Some(w.token),
            repository: Some(p.name.clone()),
            address: Some(place_name(self.ip)),
            note: Some(match tip {
                Some(t) => format!(
                    "{} at {}",
                    branch.chars().take(60).collect::<String>(),
                    &t[..12]
                ),
                None => branch.chars().take(60).collect(),
            }),
        };
        let _turn = self.a_turn(s).await?;
        let done = self
            .work(s, move |h| {
                let repo = places::open(&h.dir, p.id)?;
                let line = h.db.write("begin branch", WAIT, move |tx| {
                    record::add(tx, &line, Outcome::Started, None, 1)
                })?;
                let done = match &change {
                    Change::Remove(t) => {
                        repo.remove_branch(&branch, Some(t), others, &w.by(), None)
                    }
                    Change::Restore(at) => uploads::room_for_branch(&repo.branches()?, &branch)
                        .and_then(|()| {
                            repo.restore_branch_at(&branch, at.as_deref(), &w.by(), None)
                        }),
                };
                let (how, note) = match &done {
                    Ok(d) => (Outcome::Done, format!("at {}", &d.tip[..12])),
                    Err(RepoError::Io(_) | RepoError::Setup(_) | RepoError::Locked(_)) => {
                        (Outcome::Failed, "not done".into())
                    }
                    Err(_) => (Outcome::Refused, "refused by the repository".into()),
                };
                h.db.write("end branch", WAIT, move |tx| {
                    record::end(tx, line, how, Some(note)).map(|_| ())
                })?;
                let done = done?;
                let ends = match &change {
                    // It is back, whatever else there is to say.
                    Change::Restore(None) => repo.other_ends(&branch, &done.tip),
                    _ => Ok(vec![]),
                };
                Ok(sync::BranchAt {
                    tip: done.tip,
                    only_there: done.only_there,
                    ends: ends.unwrap_or_default(),
                })
            })
            .await?;
        self.say(Kind::Answer, s, &done).await
    }

    pub(crate) async fn fetch(
        &mut self,
        s: u32,
        repository: &str,
        have: Vec<String>,
        (only, sealed): (Vec<String>, bool),
        also: Vec<String>,
    ) -> Result<(), Bye> {
        let (w, p) = self.may(s, repository, Permission::Read).await?;
        self.heavy(s, &w, &p)?;
        let id = p.id;
        let (all, had) = (only.clone(), have.clone());
        let long = self
            .work(s, move |h| {
                let repo = places::open(&h.dir, id)?;
                let mut tips = refs_of(&repo)?.branches;
                tips.retain(|b, _| all.is_empty() || all.contains(b));
                let tips: Vec<String> = tips.into_values().collect();
                Ok(repo.lacks_more_than(FEW, &tips, &had)?)
            })
            .await?;
        let turn = match long {
            true => Some(self.a_turn(s).await?),
            false => None,
        };
        // One moment of the repository: what is offered belongs to these refs.
        let (refs, out, records) = self
            .work(s, move |h| {
                let repo = places::open(&h.dir, id)?;
                let mut refs = refs_of(&repo)?;
                if !only.is_empty() {
                    refs.branches.retain(|b, _| only.contains(b));
                } else if !sealed {
                    refs.branches.remove(SEALED);
                }
                let mut tips: Vec<String> = refs.branches.values().cloned().collect();
                // Only what waits to land: a commit no branch has any more is
                // nobody's to ask for.
                let mut also = also;
                if !also.is_empty() {
                    let waits = repo.queue_waits()?.0;
                    also.retain(|c| waits.contains(c));
                }
                tips.extend(also.iter().cloned());
                let out: Outgoing = repo.outgoing(&tips, &have)?;
                also.extend(out.commits.iter().cloned());
                let records: Vec<Named> = repo.record_names(&also, false)?;
                Ok((refs, out, records))
            })
            .await?;
        drop(turn);
        // Another one: what was read of the first is not kept until the last
        // byte is out.
        let repo = self
            .work(s, move |h| Ok(Arc::new(places::open(&h.dir, id)?)))
            .await?;
        let first = Fetched {
            refs,
            objects: out.objects.len() as u64,
            bytes: out.bytes,
        };
        self.say(Kind::Answer, s, &first).await?;
        let mut wanted = Vec::new();
        for part in out.objects.chunks(OFFER) {
            let list = packet::id_list(part).ok_or(Bye::Silent)?;
            self.frame(Kind::Offer, s, list).await?;
            let ids = self.wanted(s, part.iter()).await?;
            self.may(s, repository, Permission::Read).await?;
            wanted.extend(ids);
        }
        let mut told = Vec::new();
        for part in records.chunks(TELL) {
            let all: Vec<_> = part
                .iter()
                .map(|r| (r.commit.clone(), r.name.clone()))
                .collect();
            let list = packet::told_list(&all).ok_or(Bye::Silent)?;
            self.frame(Kind::Told, s, list).await?;
            let ids = self.wanted(s, part.iter().map(|r| &r.commit)).await?;
            self.may(s, repository, Permission::Read).await?;
            told.extend(ids.into_iter().map(|w| w.0));
        }
        self.frame(Kind::End, s, Vec::new()).await?;
        let mut at = (0usize, 0u64);
        let wanted = Arc::new(wanted);
        while at.0 < wanted.len() {
            let _room = self.for_a_part(s).await?;
            let (r, ids) = (repo.clone(), wanted.clone());
            let (payload, next) = self.work(s, move |_| Ok(pack(&r, &ids, at)?)).await?;
            at = next;
            self.bytes(&w, &p, payload.len()).await;
            // The token may be gone since; a long pull must not outlive it.
            self.may(s, repository, Permission::Read).await?;
            self.frame(Kind::Part, s, payload).await?;
        }
        let out = Arc::new(Mutex::new(Outbound::new(told, false)));
        loop {
            let _room = self.for_a_part(s).await?;
            let (r, o) = (repo.clone(), out.clone());
            let next =
                move |_: &Host| Ok(o.lock().unwrap_or_else(PoisonError::into_inner).next(&r)?);
            let Some(payload) = self.work(s, next).await? else {
                break;
            };
            self.bytes(&w, &p, payload.len()).await;
            self.may(s, repository, Permission::Read).await?;
            self.frame(Kind::Records, s, payload).await?;
        }
        self.say(Kind::Answer, s, &serde_json::json!({ "ok": true }))
            .await
    }

    /// Waits for a turn to do what may take much memory: not as long as the
    /// other side waits for an answer.
    pub(crate) async fn a_turn(&self, s: u32) -> Result<Turn, Bye> {
        match timeout(self.h.set.message / 2, self.h.turn()).await {
            Ok(Some(turn)) => Ok(turn),
            _ => Self::no(s, FaultKind::Busy, "the host is busy; try again soon"),
        }
    }

    /// Memory for one message with objects or records.
    async fn for_a_part(&self, s: u32) -> Result<OwnedSemaphorePermit, Bye> {
        let room = self.h.memory.clone().acquire_many_owned(PART as u32);
        match timeout(self.h.set.message, room).await {
            Ok(Ok(room)) => Ok(room),
            _ => Self::no(s, FaultKind::Busy, "the host is busy; try again soon"),
        }
    }

    pub(crate) async fn push(&mut self, s: u32, repository: &str, a: Announced) -> Result<(), Bye> {
        let (w, p) = self.may(s, repository, Permission::Push).await?;
        self.heavy(s, &w, &p)?;
        let hex = |t: &str, n: usize| {
            t.len() == n && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        if !hex(&a.of, 32)
            || !hex(&a.tip, 64)
            || sc::repo::check_branch_name(&a.branch).is_err()
            || a.branch.len() > 300
        {
            return Self::no(
                s,
                FaultKind::BadRequest,
                "this is no branch, commit or repository id",
            );
        }
        let (who, place, all) = (w.clone(), p.clone(), a.room());
        let begun = self
            .h
            .blocking(move |h| {
                let disk = (free_space(h.dir.root())?, h.set.floor);
                Ok(h.db.write("begin upload", WAIT, move |tx| {
                    uploads::begin(tx, &who, &place, &a, disk)
                }))
            })
            .await;
        let up = match begun {
            Ok(Ok(u)) => u,
            Ok(Err(NoRoom::Db(e))) | Err(e) => return Err(self.failed(s, &e)),
            Ok(Err(e @ NoRoom::Many)) => {
                let f = Fault {
                    retry_ms: Some(5000),
                    ..Fault::new(FaultKind::Busy, e.to_string())
                };
                return Err(Bye::No(s, f));
            }
            Ok(Err(e)) => return Self::no(s, FaultKind::Refused, e.to_string()),
        };
        let u = up.clone();
        let open = move |h: &Host| match u.landing {
            true => Ok(None),
            false => Store::open(h, u, all).map(Some),
        };
        // None while a job takes in what came: then no object is missing.
        let store = Arc::new(Mutex::new(self.work(s, open).await?));
        self.say(Kind::Answer, s, &sync::Upload { upload: up.id })
            .await?;
        loop {
            let (f, _room) = self.next(s).await?;
            match f.kind {
                Kind::Offer => {
                    let Some(ids) = packet::ids(&f.payload).filter(|i| i.len() <= OFFER) else {
                        return Self::no(s, FaultKind::BadRequest, "this offer does not read");
                    };
                    self.offered(&w, &p, ids.len(), f.payload.len()).await;
                    self.may(s, repository, Permission::Push).await?;
                    let st = store.clone();
                    let wants = self
                        .work(s, move |_| {
                            let st = st.lock().unwrap_or_else(PoisonError::into_inner);
                            Ok(st.as_ref().map_or(vec![], |st| st.wants(&ids)))
                        })
                        .await?;
                    let list = packet::want_list(&wants).ok_or(Bye::Silent)?;
                    self.frame(Kind::Want, s, list).await?;
                }
                Kind::Told => {
                    let Some(all) = packet::told(&f.payload).filter(|a| a.len() <= TELL) else {
                        return Self::no(s, FaultKind::BadRequest, "this offer does not read");
                    };
                    self.offered(&w, &p, all.len(), f.payload.len()).await;
                    self.may(s, repository, Permission::Push).await?;
                    // Approvals and check results are none of a run's to
                    // bring, whoever gave them.
                    if w.run.is_some() {
                        let none = packet::want_list(&[]).ok_or(Bye::Silent)?;
                        self.frame(Kind::Want, s, none).await?;
                        continue;
                    }
                    let (st, id) = (store.clone(), up.id);
                    let wants = self
                        .work(s, move |h| {
                            let mut st = st.lock().unwrap_or_else(PoisonError::into_inner);
                            if let Some(st) = st.as_mut() {
                                return Ok(st.wants_records(&all)?);
                            }
                            let there = places::open(&h.dir, p.id)?;
                            match there.has_records(&uploads::dir(&h.dir, id)?, &all) {
                                true => Ok(vec![]),
                                false => Err(Trouble::Landing),
                            }
                        })
                        .await?;
                    let wants: Vec<_> = wants.into_iter().map(|c| (c, 0)).collect();
                    let list = packet::want_list(&wants).ok_or(Bye::Silent)?;
                    self.frame(Kind::Want, s, list).await?;
                }
                Kind::Records if w.run.is_some() => {
                    let why = "a run brings files and commits, and nothing else";
                    return Err(Bye::Last(s, Fault::new(FaultKind::NotAllowed, why)));
                }
                Kind::Part | Kind::Records => {
                    self.bytes(&w, &p, f.payload.len()).await;
                    let st = store.clone();
                    let took = self
                        .work(s, move |h| {
                            let mut st = st.lock().unwrap_or_else(PoisonError::into_inner);
                            let st = st.as_mut().ok_or(Trouble::Over)?;
                            match f.kind {
                                Kind::Part => st.take(h, &f.payload),
                                _ => st.take_records(h, sync::read(&f)),
                            }
                        })
                        .await;
                    // More of it may be on the way already, so what follows
                    // could not be told apart: say why, and end.
                    if let Err(Bye::No(s, f)) = took {
                        return Err(Bye::Last(s, f));
                    }
                    took?;
                    self.may(s, repository, Permission::Push).await?;
                }
                Kind::Ask => {
                    let Some(Ask::Finish { upload, attempt }) = sync::read(&f) else {
                        return Self::no(s, FaultKind::BadRequest, "finish the push first");
                    };
                    if upload != up.id || !hex(&attempt, 32) {
                        return Self::no(s, FaultKind::BadRequest, "this is another upload");
                    }
                    drop(store);
                    return self.finish(s, repository, up, attempt).await;
                }
                Kind::End => {
                    return self
                        .say(Kind::Answer, s, &serde_json::json!({ "ok": true }))
                        .await;
                }
                _ => return Self::no(s, FaultKind::BadRequest, "this does not belong into a push"),
            }
        }
    }

    async fn finish(
        &mut self,
        s: u32,
        repository: &str,
        up: Upload,
        attempt: String,
    ) -> Result<(), Bye> {
        // Asked anew: hours may have passed since the push began.
        let (w, p) = self.may(s, repository, Permission::Push).await?;
        // An agent never brings in what says it is a person's: such a commit
        // can say that a person agreed to what its rules open.
        let others = w.kind == crate::accounts::Kind::Person
            && self.may(s, repository, Permission::Admin).await.is_ok();
        let from = place_name(self.ip);
        let key = format!("push:{}:{attempt}", w.account);
        let job = self
            .work(s, move |h| {
                let known =
                    h.db.read("push job", |v: &View<'_>| jobs::by_key(v, &key))?;
                if known.is_none() && !up.landing {
                    uploads::seal(&h.dir, &up)?;
                }
                let l = h.jobs.clone();
                Ok(h.db.write("hand over push", WAIT, move |tx| {
                    uploads::hand_over(tx, &l, &w, &p, others, from, up.id, &attempt)
                }))
            })
            .await?;
        let job = match job {
            Ok(id) => id,
            Err(HandOver::Job(jobs::JobError::Db(e))) => return Err(self.failed(s, &e)),
            Err(HandOver::NoUpload) => return Err(Bye::No(s, over())),
            Err(e) => {
                let f = Fault {
                    retry_ms: Some(5000),
                    ..Fault::new(FaultKind::Busy, e.to_string())
                };
                return Err(Bye::No(s, f));
            }
        };
        let mut ended = self.h.workers.ended();
        self.h.workers.wake();
        let mut stopping = self.h.stopping.clone();
        let mut pause = Duration::from_millis(2);
        loop {
            let j = self
                .work(s, move |h| {
                    Ok(h.db.read("push job", |v: &View<'_>| jobs::get(v, job))?)
                })
                .await?;
            match j.as_ref().and_then(uploads::answer) {
                Some(Ok(done)) => return self.say(Kind::Answer, s, &done).await,
                Some(Err(why)) => return Self::no(s, FaultKind::Refused, why),
                None if j.is_none() => {
                    return Self::no(s, FaultKind::Refused, "this push was forgotten: push again");
                }
                None => {}
            }
            tokio::select! {
                _ = stopping.wait_for(|s| *s) => {
                    let f = Fault::new(FaultKind::Stopping, "the host is stopping; the push goes on after it: ask again in a minute");
                    return Err(Bye::Last(s, f));
                }
                () = its_end(&mut ended, job) => {}
                () = tokio::time::sleep(pause) => {}
            }
            pause = (pause * 2).min(Duration::from_millis(200));
        }
    }
}

/// Until `job` ended, or may have.
async fn its_end(ended: &mut broadcast::Receiver<i64>, job: i64) {
    loop {
        match ended.recv().await {
            Ok(id) if id != job => {}
            Err(RecvError::Closed) => std::future::pending().await,
            Ok(_) | Err(RecvError::Lagged(_)) => return,
        }
    }
}

fn refs_of(r: &Repo) -> Result<Refs, RepoError> {
    Ok(Refs {
        id: r.id().to_string(),
        head: r.current_branch()?,
        branches: r.branches()?,
        locks: r.locks_tip()?,
    })
}

/// An upload's parcel while its objects come in.
struct Store {
    parcel: Repo,
    /// Objects an earlier connection left unfinished.
    halves: HashMap<String, Incoming>,
    now: Option<Incoming>,
    upload: Upload,
    /// Room for all that was announced.
    all: u64,
    /// Room taken so far.
    came: u64,
    /// How large `came` may get before room is asked for again.
    promised: u64,
    asked: Option<Instant>,
}

/// An upload that grows says so at least this often, or it would seem to have
/// stopped.
const COUNT: Duration = Duration::from_secs(60);

impl Store {
    /// Opens an upload's parcel, with what an earlier connection left in it.
    fn open(h: &Host, upload: Upload, all: u64) -> Result<Store, Trouble> {
        let mut parcel = uploads::parcel(&h.dir, &upload)?;
        // What got into the repository another way since is not announced any
        // more: with it, the rest would seem to be too much.
        parcel.drop_what_is_there()?;
        let mut halves = parcel.halves()?;
        let objects = parcel.root().join(".sc").join("objects");
        let (n, bytes) = parcel.record_room()?;
        let mut came = uploads::size_of(&objects).map_err(RepoError::from)?
            + bytes
            + n * uploads::EACH
            + halves
                .values()
                .map(|o| o.got() + uploads::EACH)
                .sum::<u64>();
        if came > all {
            // More than this push needs: objects of an earlier plan.
            halves.clear();
            std::fs::remove_dir_all(parcel.root()).map_err(RepoError::from)?;
            (parcel, came) = (uploads::parcel(&h.dir, &upload)?, 0);
        }
        let mut st = Store {
            parcel,
            halves,
            now: None,
            upload,
            all,
            came,
            promised: 0,
            asked: None,
        };
        if came > 0 || st.upload.came > 0 {
            st.ask(h, 0)?;
        }
        Ok(st)
    }

    /// Asks for room for `new` bytes more and for some of what follows.
    fn ask(&mut self, h: &Host, new: u64) -> Result<(), Trouble> {
        let free = free_space(h.dir.root()).map_err(RepoError::from)?;
        let disk = (free, h.set.floor);
        let (u, came, all) = (self.upload.clone(), self.came + new, self.all);
        self.promised = h.db.write("grow upload", WAIT, move |tx| {
            uploads::grow(tx, &u, came, all, disk)
        })?;
        self.asked = Some(Instant::now());
        Ok(())
    }

    /// Those of `ids` that did not come yet, and from which byte on.
    fn wants(&self, ids: &[String]) -> Vec<(String, u64)> {
        let from = |id: &String| self.halves.get(id).map_or(0, Incoming::got);
        let lacking = self.parcel.lacking(ids).into_iter();
        lacking.map(|id| (id.clone(), from(&id))).collect()
    }

    fn take(&mut self, h: &Host, payload: &[u8]) -> Result<(), Trouble> {
        let new = packet::pieces(payload).unwrap_or_default();
        let new: u64 = new
            .iter()
            .map(|p| p.bytes.len() as u64 + if p.from == 0 { uploads::EACH } else { 0 })
            .sum();
        self.make_room(h, new)?;
        take_in(&self.parcel, &mut self.halves, &mut self.now, payload)?;
        Ok(())
    }

    /// The same for the records of commits, by the names those have.
    fn wants_records(&mut self, all: &[(String, String)]) -> Result<Vec<String>, RepoError> {
        let room = |p: &Repo| {
            let (files, bytes) = p.record_room()?;
            Ok::<_, RepoError>(files * uploads::EACH + bytes)
        };
        let before = room(&self.parcel)?;
        let wants = self.parcel.lacking_records(all)?;
        self.came = (self.came).saturating_sub(before.saturating_sub(room(&self.parcel)?));
        Ok(wants)
    }

    fn take_records(&mut self, h: &Host, all: Option<Vec<Records>>) -> Result<(), Trouble> {
        let Some(all) = all else {
            return Err(RepoError::Usage("these records do not read".into()).into());
        };
        let (files, bytes) = self.parcel.new_record_room(&all);
        self.make_room(h, files * uploads::EACH + bytes)?;
        Ok(self.parcel.take_records(&all, true)?)
    }

    /// Counts `new` bytes that came, before they are stored.
    fn make_room(&mut self, h: &Host, new: u64) -> Result<(), Trouble> {
        if new > self.all - self.came {
            return Err(RepoError::Usage("this is more than was announced".into()).into());
        }
        if self.came + new > self.promised || self.asked.is_none_or(|t| t.elapsed() >= COUNT) {
            self.ask(h, new)?;
        } else {
            let u = self.upload.clone();
            let on =
                h.db.read("upload", |v: &View<'_>| uploads::goes_on(v, &u))?;
            if !on {
                return Err(NoRoom::Over.into());
            }
        }
        self.came += new;
        Ok(())
    }
}

/// Fills one message with pieces of `wants`, from object `at.0` on, where
/// `at.1` bytes more than wanted of it were sent.
/// Returns where the next message begins.
fn pack(
    repo: &Repo,
    wants: &[(String, u64)],
    mut at: (usize, u64),
) -> Result<(Vec<u8>, (usize, u64)), RepoError> {
    let mut out = Vec::new();
    while let Some((hex, first)) = wants.get(at.0) {
        if out.len() + PIECE_HEADER + 1024 > PART {
            break;
        }
        let id = packet::id_list(std::slice::from_ref(hex))
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| RepoError::Corrupt("a bad id".into()))?;
        let (total, bytes) = {
            let from = first.checked_add(at.1);
            let from = from.ok_or_else(|| RepoError::Usage("no object is so long".into()))?;
            repo.object_piece(hex, from, PART - out.len() - PIECE_HEADER)?
        };
        if bytes.is_empty() {
            return Err(RepoError::Corrupt(format!("object {hex} is cut short")));
        }
        Piece {
            id,
            total,
            from: first + at.1,
            bytes: &bytes,
        }
        .put(&mut out);
        at.1 += bytes.len() as u64;
        if first + at.1 >= total {
            at = (at.0 + 1, 0);
        }
    }
    Ok((out, at))
}
