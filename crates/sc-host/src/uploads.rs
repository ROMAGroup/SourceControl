//! Taking in a push. Objects wait in a directory of their own, seen by
//! nobody, until all are there; then a job hands them to `sc`'s own push into
//! the hosted repository, which judges them by that repository's rules. How
//! the messages go: docs/host.md, "Push and pull".

use crate::accounts::{Place, Who};
use crate::clock::now_ms;
use crate::db::{Db, Tx, View};
use crate::dir::DataDir;
use crate::error::DbError;
use crate::jobs::{Also, Did, End, Handle, Job, Limits, NewJob, State, Urgency, Workers, submit};
use crate::places;
use crate::quota::{self, NoRoom};
use crate::record::{self, Line, Outcome};
use sc::packet::MAX_PAYLOAD;
use sc::repo::{By, Last, Repo, RepoError};
use sc::sync::Pushed;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// How long an upload that stopped can go on, and keeps its room.
const LIFE: Duration = quota::LONGEST;
/// The same while nothing of it has arrived.
const FIRST: Duration = Duration::from_secs(600);
/// Room is promised as an upload grows, this far ahead, so that announcing
/// something large takes little from the others.
const AHEAD: u64 = 16 << 20;
/// Uploads one person can have under way.
const OPEN: u32 = 32;
/// What an object takes besides its bytes: a file is never smaller on disk,
/// and without this a flood of tiny ones would cost its sender nothing.
pub const EACH: u64 = 4096;
/// How long one try may take to judge and land a push. The next goes on with
/// what this one stored.
const LONGEST_PUSH: Duration = Duration::from_secs(3600);
/// Kinds of job.
pub const PUSH: &str = "push";
/// Removes an ended upload's directory.
pub const CLEAN: &str = "clean";

/// A push that is coming in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// Its number.
    pub id: i64,
    /// The repository.
    pub repository: i64,
    /// Whose account sends it.
    pub account: i64,
    /// Whose room it takes.
    pub person: i64,
    /// The id of the client's repository.
    pub of: String,
    /// The branch.
    pub branch: String,
    /// The commit it will be at.
    pub tip: String,
    /// The room promised.
    pub hold: i64,
    /// Bytes that have arrived, when they were last counted.
    pub came: u64,
    /// All of it came, and a job takes it in: nothing is added any more.
    pub landing: bool,
}

const COLUMNS: &str = "id, repository, account, person, of, branch, tip, hold, bytes";

fn upload(r: &rusqlite::Row<'_>) -> rusqlite::Result<Upload> {
    Ok(Upload {
        id: r.get(0)?,
        repository: r.get(1)?,
        account: r.get(2)?,
        person: r.get(3)?,
        of: r.get(4)?,
        branch: r.get(5)?,
        tip: r.get(6)?,
        hold: r.get(7)?,
        came: r.get(8)?,
        landing: false,
    })
}

/// An upload by its number, if `account` sends it.
pub fn find(v: &View<'_>, id: i64, account: i64) -> Result<Option<Upload>, DbError> {
    v.one(
        &format!("SELECT {COLUMNS} FROM uploads WHERE id = ?1 AND account = ?2"),
        (id, account),
        upload,
    )
}

/// What a client announces.
#[derive(Debug, Clone)]
pub struct Announced {
    /// The id of its repository.
    pub of: String,
    /// The branch.
    pub branch: String,
    /// The commit.
    pub tip: String,
    /// Objects it may send.
    pub objects: u64,
    /// Bytes of all of them.
    pub bytes: u64,
    /// Room for the approvals and check results that may come.
    pub records: u64,
}

impl Announced {
    /// Room for all of it.
    pub fn room(&self) -> u64 {
        (self.objects.saturating_mul(EACH))
            .saturating_add(self.bytes)
            .saturating_add(self.records)
    }
}

fn from_now(d: Duration) -> i64 {
    now_ms() + i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 2)
}

/// How far ahead of an upload room is promised in this repository.
fn ahead(tx: &Tx<'_>, repository: i64) -> Result<(u64, u64), DbError> {
    let most: Option<u64> = tx.one(
        "SELECT max_bytes FROM repositories WHERE id = ?1",
        [repository],
        |r| r.get(0),
    )?;
    let most = most.unwrap_or(0);
    Ok(((most / 16).clamp(1 << 20, AHEAD), most))
}

/// What the disk would have free if nothing of any upload had arrived. All of
/// what is promised counts against it, also what is there already.
fn disk_before(tx: &Tx<'_>, (free, floor): (u64, u64)) -> Result<(u64, u64), DbError> {
    let came: Option<u64> = tx.one("SELECT coalesce(sum(bytes), 0) FROM uploads", [], |r| {
        r.get(0)
    })?;
    Ok((free.saturating_add(came.unwrap_or(0)), floor))
}

/// The job that takes an upload in, or will.
fn landing(tx: &Tx<'_>, upload: i64) -> Result<Option<i64>, DbError> {
    let sql = "SELECT id FROM jobs WHERE kind = ?1 AND ended IS NULL AND json_extract(payload, '$.upload') = ?2";
    tx.one(sql, (PUSH, upload), |r| r.get(0))
}

/// Starts an upload, or goes on with the one that was cut off. All of it must
/// fit now, but only room for its beginning is promised: see [`grow`]. The
/// connection that had it before can store no more.
pub fn begin(
    tx: &Tx<'_>,
    who: &Who,
    place: &Place,
    a: &Announced,
    disk: (u64, u64),
) -> Result<Upload, NoRoom> {
    let there = tx.one(
        &format!("SELECT {COLUMNS} FROM uploads WHERE account = ?1 AND repository = ?2 AND branch = ?3 AND tip = ?4"),
        (who.account, place.id, &a.branch, &a.tip),
        upload,
    )?;
    if let Some(u) = &there {
        // Its client lost the answer, and will ask for that job. Whatever else
        // it did here would get in the way of the job.
        if landing(tx, u.id)?.is_some() {
            return Ok(Upload {
                landing: true,
                ..u.clone()
            });
        }
        // Its old promise ends; what it needs now is asked for anew.
        tx.run("DELETE FROM holds WHERE id = ?1", [u.hold])?;
    }
    let ids = (place.id, who.person);
    let disk = disk_before(tx, disk)?;
    quota::fits(tx, ids, a.room(), disk)?;
    let (step, most) = ahead(tx, place.id)?;
    let first = a.room().min(step);
    // Under way: nothing arrived yet, or something did in the last minutes.
    // One that broke off half way waits for its client and is not in the way.
    let (open, promised) = tx
        .one(
            "SELECT (SELECT count(*) FROM uploads WHERE person = ?2 AND id <> ?3 AND (until <= ?4 OR until > ?5)),
                    (SELECT coalesce(sum(max(h.bytes - u.bytes, 0)), 0) FROM uploads AS u
                     JOIN holds AS h ON h.id = u.hold WHERE u.person = ?2 AND u.repository = ?1)",
            (
                place.id,
                who.person,
                there.as_ref().map_or(0, |u| u.id),
                from_now(FIRST),
                from_now(LIFE - FIRST),
            ),
            |r| Ok((r.get::<_, u32>(0)?, r.get::<_, u64>(1)?)),
        )?
        .unwrap_or_default();
    // However often someone announces something and sends nothing, others
    // find three quarters of the repository's room.
    if open >= OPEN || promised > 0 && promised + first > most / 4 {
        return Err(NoRoom::Many);
    }
    let came = there.as_ref().map_or(0, |u| u.came);
    let life = if came == 0 { FIRST } else { LIFE };
    let hold = quota::hold(tx, ids, first, disk, life)?;
    let id = match &there {
        Some(u) => {
            tx.run(
                "UPDATE uploads SET hold = ?2, until = ?3, of = ?4 WHERE id = ?1",
                rusqlite::params![u.id, hold, from_now(life), a.of],
            )?;
            u.id
        }
        None => {
            tx.run(
                "INSERT INTO uploads (repository, account, person, of, branch, tip, hold, bytes, until)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
                rusqlite::params![place.id, who.account, who.person, a.of, a.branch, a.tip, hold, from_now(life)],
            )?;
            tx.last_id()
        }
    };
    Ok(Upload {
        id,
        repository: place.id,
        account: who.account,
        person: who.person,
        of: a.of.clone(),
        branch: a.branch.clone(),
        tip: a.tip.clone(),
        hold,
        came,
        landing: false,
    })
}

/// Counts what has arrived of an upload, `came` bytes of `all`, and promises
/// room for what comes next. Returns how large it may get before this has to
/// be asked for again.
pub fn grow(tx: &Tx<'_>, u: &Upload, came: u64, all: u64, disk: (u64, u64)) -> Result<u64, NoRoom> {
    let disk = disk_before(tx, disk)?;
    let (step, _) = ahead(tx, u.repository)?;
    let bytes = came.saturating_add(step).min(all.max(came));
    quota::grow(tx, u.hold, (u.repository, u.person), bytes, disk, LIFE)?;
    tx.run(
        "UPDATE uploads SET bytes = ?2, until = ?3 WHERE id = ?1",
        (u.id, came, from_now(LIFE)),
    )?;
    Ok(bytes)
}

/// Whether an upload is still the one `u` was, and not over or taken on by
/// another connection.
pub fn goes_on(v: &View<'_>, u: &Upload) -> Result<bool, DbError> {
    let sql = "SELECT 1 FROM uploads WHERE id = ?1 AND hold = ?2";
    Ok(v.one(sql, (u.id, u.hold), |_| Ok(()))?.is_some())
}

/// Where an upload's objects wait.
pub fn dir(d: &DataDir, id: i64) -> Result<PathBuf, DbError> {
    Ok(d.sub("uploads")?.join(id.to_string()))
}

/// Opens an upload's parcel.
pub fn parcel(d: &DataDir, u: &Upload) -> Result<Repo, RepoError> {
    let setup = |e: DbError| RepoError::Setup(e.to_string());
    let into = places::open(d, u.repository)?;
    let at = dir(d, u.id).map_err(setup)?;
    d.sub(&format!("uploads/{}", u.id)).map_err(setup)?;
    Repo::parcel(&at, &u.of, &into)
}

/// What the job needs to know. Who it is for was decided by the token when
/// the push was asked for.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Payload {
    upload: i64,
    repository: i64,
    person: i64,
    hold: i64,
    of: String,
    branch: String,
    tip: String,
    by: By,
    others: bool,
    line: i64,
    /// The run it is the work of: its branch moves only while that may go on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run: Option<i64>,
}

/// Hands a finished upload to the workers. `attempt` is the client's own word
/// for this one push: the same again finds the same job. Written into the
/// record in the same write, so before anything is done.
#[allow(clippy::too_many_arguments)]
pub fn hand_over(
    tx: &Tx<'_>,
    l: &Limits,
    who: &Who,
    place: &Place,
    others: bool,
    address: String,
    upload: i64,
    attempt: &str,
) -> Result<i64, HandOver> {
    // The key names the account, so nobody can ask about another's push.
    let key = format!("push:{}:{attempt}", who.account);
    let same = tx.one("SELECT id, payload FROM jobs WHERE key = ?1", [&key], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
    })?;
    if let Some((id, payload)) = same {
        // Sent again after a lost answer, with a new, empty upload.
        let first = serde_json::from_str::<Payload>(&payload).map_or(0, |p| p.upload);
        if let Some(u) = find(tx, upload, who.account)?.filter(|u| u.id != first) {
            tx.run("DELETE FROM holds WHERE id = ?1", [u.hold])?;
            tx.run("DELETE FROM uploads WHERE id = ?1", [u.id])?;
            clean_later(tx, l, u.id)?;
        }
        return Ok(id);
    }
    let u = find(tx, upload, who.account)?
        .filter(|u| u.repository == place.id)
        .ok_or(HandOver::NoUpload)?;
    // The same push once more, by the same account: one of them is enough.
    if let Some(job) = landing(tx, u.id)? {
        return Ok(job);
    }
    let line = Line {
        what: "push",
        who: who.by().display(),
        token: Some(who.token),
        repository: Some(place.name.clone()),
        address: Some(address),
        note: Some(format!(
            "{} to {}",
            u.branch.chars().take(60).collect::<String>(),
            &u.tip[..12]
        )),
    };
    let line = record::add(tx, &line, Outcome::Started, None, 1)?;
    let payload = Payload {
        upload: u.id,
        repository: u.repository,
        person: u.person,
        hold: u.hold,
        of: u.of,
        branch: u.branch,
        tip: u.tip,
        by: who.by(),
        others,
        line,
        run: who.run.as_ref().map(|r| r.id),
    };
    let payload =
        serde_json::to_string(&payload).map_err(|_| DbError::Crashed("handing over a push"))?;
    let new = NewJob {
        person: Some(who.person),
        writes: true,
        urgency: Urgency::Now,
        payload,
        ..NewJob::new(key, PUSH, place.id)
    };
    // It waits for its turn now, also if nothing had to be sent.
    for sql in [
        "UPDATE uploads SET until = ?2 WHERE id = ?1",
        "UPDATE holds SET until = ?2 WHERE id = (SELECT hold FROM uploads WHERE id = ?1)",
    ] {
        tx.run(sql, (upload, from_now(LIFE)))?;
    }
    Ok(submit(tx, l, &new)?.0)
}

/// Why a push was not handed over.
#[derive(Debug, thiserror::Error)]
pub enum HandOver {
    /// The queue.
    #[error(transparent)]
    Job(#[from] crate::jobs::JobError),
    /// There is no such upload (any more).
    #[error("this upload is over: push again")]
    NoUpload,
}

impl From<DbError> for HandOver {
    fn from(e: DbError) -> HandOver {
        HandOver::Job(e.into())
    }
}

/// Notes in the parcel of a push that all of it came, and the branch it is for.
pub fn seal(d: &DataDir, u: &Upload) -> Result<(), RepoError> {
    let p = parcel(d, u)?;
    // Sent again after it landed: there is nothing left to seal.
    let branches = BTreeMap::from([(u.branch.clone(), u.tip.clone())]);
    p.seal_parcel(&u.branch, &branches)
}

/// Lines of the record that pushes still in the queue will end.
pub fn going(v: &View<'_>) -> Result<Vec<i64>, DbError> {
    let jobs = v.all(
        "SELECT payload FROM jobs WHERE kind = ?1 AND ended IS NULL",
        [PUSH],
        |r| r.get::<_, String>(0),
    )?;
    Ok(jobs
        .iter()
        .filter_map(|p| serde_json::from_str::<Payload>(p).ok())
        .map(|p| p.line)
        .collect())
}

/// Ends what a push held: its promise, its upload, the act in the record.
fn over(
    tx: &Tx<'_>,
    p: &Payload,
    used: u64,
    outcome: Outcome,
    note: String,
) -> Result<(), DbError> {
    // Two jobs can be for one upload, when its client asked again under
    // another name. The first to end pays for what is there.
    let upload = "SELECT 1 FROM uploads WHERE id = ?1";
    let first = tx.one(upload, [p.upload], |_| Ok(()))?.is_some();
    let used = if first { used } else { 0 };
    quota::settle(tx, p.hold, (p.repository, p.person), used)?;
    // Asked for again while this ran, it was promised room anew.
    tx.run(
        "DELETE FROM holds WHERE id = (SELECT hold FROM uploads WHERE id = ?1)",
        [p.upload],
    )?;
    tx.run("DELETE FROM uploads WHERE id = ?1", [p.upload])?;
    record::end_again(tx, p.line, outcome, Some(note))?;
    Ok(())
}

/// Ends what a push held whose job was cancelled or given up without its
/// code. What a try that was killed put into the repository stays there, so
/// it is counted before its files go.
pub fn let_go(tx: &Tx<'_>, job: &Job) -> Result<(), DbError> {
    let Ok(p) = serde_json::from_str::<Payload>(&job.payload) else {
        return Ok(());
    };
    let note = match job.state {
        State::Cancelled => "cancelled",
        _ => "given up",
    };
    over(tx, &p, 0, Outcome::Failed, note.into())?;
    let left = Left {
        upload: p.upload,
        repository: p.repository,
        person: p.person,
    };
    let new = NewJob {
        payload: serde_json::to_string(&left).map_err(|_| DbError::Crashed("counting"))?,
        ..NewJob::new(format!("count:{}", p.upload), CLEAN, 0)
    };
    match submit(tx, &Limits::default(), &new) {
        Ok(_) | Err(crate::jobs::JobError::TooMany(_)) => Ok(()),
        Err(crate::jobs::JobError::Db(e)) => Err(e),
    }
}

/// An upload that is over without its code having said how much of it is in
/// the repository.
#[derive(Debug, Serialize, Deserialize)]
struct Left {
    upload: i64,
    repository: i64,
    person: i64,
}

/// Room taken in the repository by what an upload brought there.
fn brought(d: &DataDir, upload: i64, repository: i64) -> Result<u64, RepoError> {
    let at = dir(d, upload).map_err(|e| RepoError::Setup(e.to_string()))?;
    if !at.join(".sc").join("config.json").is_file() {
        return Ok(0);
    }
    let (n, bytes) = Repo::open(&at)?.brought_into(&places::open(d, repository)?)?;
    Ok(bytes + n * EACH)
}

/// Does one push job.
pub fn push(d: &DataDir, db: &Arc<Db>, l: &Limits, job: &Job, handle: &Handle) -> Did {
    let Ok(p) = serde_json::from_str::<Payload>(&job.payload) else {
        return End::Never("its payload does not read".into()).into();
    };
    let done = match land(d, db, &p, handle) {
        Ok(Some(done)) => Ok(done),
        Ok(None) => return End::NotNow("told to stop".into(), Duration::ZERO).into(),
        Err(e) => Err(e),
    };
    // What goes to the client must not say where things lie here.
    let root = d.root().to_string_lossy().into_owned();
    let say = |e: &RepoError| e.to_string().replace(&root, "(host)");
    let last = job.tries >= job.max_tries;
    let (end, outcome, note) = match done {
        Ok(r) => {
            let note = format!("{}, {} commits", r.outcome, r.commits);
            let answer = serde_json::to_string(&r).unwrap_or_default();
            (End::Done(answer), Outcome::Done, note)
        }
        Err(e) => match judge(&e) {
            Judged::No => (
                End::Never(say(&e)),
                Outcome::Refused,
                "refused by the repository".into(),
            ),
            Judged::Later if !last => return End::NotNow(say(&e), Duration::from_secs(2)).into(),
            Judged::Broken if !last => return End::Again(say(&e)).into(),
            _ => (
                End::Never("it could not be stored; who runs the host can see why".into()),
                Outcome::Failed,
                "not stored".into(),
            ),
        },
    };
    // Also when it failed, or landed in a try that was killed before the
    // database knew: what is there is paid for.
    let used = match brought(d, p.upload, p.repository) {
        Ok(used) => used,
        Err(e) if !last => return End::Again(say(&e)).into(),
        Err(_) => 0,
    };
    let l = l.clone();
    let then = gone_with(d, p.upload);
    let also: Also = Arc::new(move |tx| {
        over(tx, &p, used, outcome, note.clone())?;
        clean_later(tx, &l, p.upload)
    });
    Did {
        end,
        also: Some(also),
        then,
    }
}

/// Removes an upload's files right after the write that ended its promise:
/// from then on they are counted to nobody. So there are never more such files
/// than those of as many uploads as threads work, however many are refused.
fn gone_with(d: &DataDir, upload: i64) -> Option<Arc<dyn Fn() + Send + Sync>> {
    let at = dir(d, upload).ok()?;
    // What fails here, [`clean`] does.
    Some(Arc::new(move || drop(std::fs::remove_dir_all(&at))))
}

/// Removing files is a job as well: it must happen after the write that ends
/// the push, and also when the host stops in between.
fn clean_later(tx: &Tx<'_>, l: &Limits, upload: i64) -> Result<(), DbError> {
    let new = NewJob {
        payload: upload.to_string(),
        urgency: Urgency::Sometime,
        ..NewJob::new(format!("clean:{upload}"), CLEAN, 0)
    };
    match submit(tx, l, &new) {
        // A full queue: `sweep` finds the directory later.
        Ok(_) | Err(crate::jobs::JobError::TooMany(_)) => Ok(()),
        Err(crate::jobs::JobError::Db(e)) => Err(e),
    }
}

enum Judged {
    /// The rules, or the push itself: the client must change something.
    No,
    /// Something passing.
    Later,
    /// Something is wrong here.
    Broken,
}

fn judge(e: &RepoError) -> Judged {
    match e {
        RepoError::Locked(_) => Judged::Later,
        RepoError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => Judged::No,
        RepoError::Io(_) | RepoError::Setup(_) | RepoError::Vault(_) => Judged::Broken,
        _ => Judged::No,
    }
}

/// The push itself. Safe to do again from the start: objects that are there
/// stay, and a branch that is at the commit already stays. `None`: it was
/// told to stop before it changed anything.
fn land(
    d: &DataDir,
    db: &Arc<Db>,
    p: &Payload,
    handle: &Handle,
) -> Result<Option<Pushed>, RepoError> {
    let into = places::open(d, p.repository)?;
    let at = dir(d, p.upload).map_err(|e| RepoError::Setup(e.to_string()))?;
    let is_there = into.id() == p.of && into.branches()?.get(&p.branch) == Some(&p.tip);
    if !is_there {
        return take_in(&into, &at, db, p, handle);
    }
    // Done before, then, but what came may bring an approval. If the host
    // stopped after the branch moved, the client asks again, has nothing left
    // to send, and its upload begins anew and empty, maybe while this reads it.
    let whole = at.join(".sc").join("refs.json").is_file();
    match whole.then(|| take_in(&into, &at, db, p, handle)) {
        None => {}
        Some(Err(RepoError::Io(e))) if e.kind() == std::io::ErrorKind::NotFound => {}
        Some(Err(RepoError::Usage(e))) if e == UNFINISHED => {}
        Some(r) => return r,
    }
    let r = Pushed {
        outcome: "up-to-date".into(),
        tip: p.tip.clone(),
        commits: 0,
        objects: 0,
        no_place: 0,
        yes_brought: vec![],
    };
    Ok(Some(r))
}

const UNFINISHED: &str = "this upload was not finished: push again";

/// Room for the names and tips of all branches of a repository: 48,000 long
/// ones. Every clone, pull and push begins with a list of them, and a client
/// takes no more than 64 MB of it: nobody could do any of these again.
const BRANCHES: usize = 8 * MAX_PAYLOAD;

/// Whether the list of branches has room for `new`.
pub(crate) fn room_for_branch(all: &BTreeMap<String, String>, new: &str) -> Result<(), RepoError> {
    // Quotes, a colon and a comma.
    let size = |name: &str| name.len() + 64 + 6;
    let has: usize = all.keys().map(|b| size(b)).sum();
    if !all.contains_key(new) && has + size(new) > BRANCHES {
        return Err(RepoError::Usage(format!(
            "this repository has {} branches, and there is no room for the names of more: push to one that is there",
            all.len()
        )));
    }
    Ok(())
}

/// Judges what arrived at `at` and brings it into the repository.
fn take_in(
    into: &Repo,
    at: &Path,
    db: &Arc<Db>,
    p: &Payload,
    handle: &Handle,
) -> Result<Option<Pushed>, RepoError> {
    if !at.exists() {
        return Err(RepoError::Usage("this upload is over: push again".into()));
    }
    let parcel = Repo::parcel(at, &p.of, into)?;
    if parcel.branches()?.get(&p.branch) != Some(&p.tip) {
        return Err(RepoError::Usage(UNFINISHED.into()));
    }
    room_for_branch(&into.branches()?, &p.branch)?;
    parcel.check_parcel(into, &p.tip, &p.by, p.others)?;
    // Judging can take long, and the job may be somebody else's by now.
    let last = p.run.map(|run| at_last(db.clone(), run));
    let r = match parcel.land_parcel(into.root(), &p.branch, &p.by, handle.flag(), last) {
        Err(RepoError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted => return Ok(None),
        r => r?,
    };
    Ok(Some(Pushed {
        outcome: r.outcome.to_string(),
        tip: r.tip.unwrap_or_else(|| p.tip.clone()),
        commits: r.commits,
        objects: r.objects,
        no_place: r.no_place,
        yes_brought: r.notes,
    }))
}

/// Asks for a run's push, where its branch moves, whether the run may still go
/// on: hours can have passed since it began to send.
fn at_last(db: Arc<Db>, run: i64) -> Last {
    Arc::new(move |f| match crate::runs::while_it_may(&db, run, f) {
        Ok(true) => Ok(()),
        Ok(false) => Err(RepoError::Usage(
            "this run is over, or the right to it was taken away: its branch stays as it is".into(),
        )),
        Err(e) => Err(RepoError::Setup(e.to_string())),
    })
}

/// Room the objects in an `objects/` directory take.
pub fn size_of(dir: &Path) -> std::io::Result<u64> {
    let mut n = 0;
    for shard in std::fs::read_dir(dir)? {
        let shard = shard?.path();
        if shard.is_dir() {
            for f in std::fs::read_dir(shard)? {
                n += f?.metadata()?.len() + EACH;
            }
        }
    }
    Ok(n)
}

/// Does one clean-up job.
pub fn clean(d: &DataDir, l: &Limits, job: &Job) -> Did {
    if let Ok(left) = serde_json::from_str::<Left>(&job.payload) {
        let used = match brought(d, left.upload, left.repository) {
            Ok(used) => used,
            Err(e) => return End::Again(e.to_string()).into(),
        };
        let l = l.clone();
        let then = gone_with(d, left.upload);
        let also: Also = Arc::new(move |tx| {
            quota::settle(tx, 0, (left.repository, left.person), used)?;
            clean_later(tx, &l, left.upload)
        });
        return Did {
            end: End::Done(String::new()),
            also: Some(also),
            then,
        };
    }
    let Ok(id) = job.payload.parse::<i64>() else {
        return End::Never("its payload does not read".into()).into();
    };
    let gone = dir(d, id).map_err(|e| e.to_string()).and_then(|p| {
        if p.exists() {
            std::fs::remove_dir_all(p).map_err(|e| e.to_string())?;
        }
        Ok(())
    });
    match gone {
        Ok(()) => End::Done(String::new()).into(),
        Err(e) => End::Again(e).into(),
    }
}

/// Ends uploads nobody went on with, and removes directories no upload has.
pub fn sweep(tx: &Tx<'_>, l: &Limits, there: &[i64]) -> Result<(), DbError> {
    // From when the machine's clock was ahead.
    tx.run(
        "UPDATE uploads SET until = ?1 WHERE until > ?1",
        [from_now(LIFE)],
    )?;
    let old = tx.all(
        "SELECT id, hold FROM uploads WHERE until <= ?1 LIMIT 500",
        [now_ms()],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
    )?;
    for (id, hold) in old {
        tx.run("DELETE FROM holds WHERE id = ?1", [hold])?;
        tx.run("DELETE FROM uploads WHERE id = ?1", [id])?;
        clean_later(tx, l, id)?;
    }
    for id in there {
        if tx
            .one("SELECT 1 FROM uploads WHERE id = ?1", [id], |_| Ok(()))?
            .is_none()
        {
            clean_later(tx, l, *id)?;
        }
    }
    Ok(())
}

/// The numbers of the directories that are there.
pub fn directories(d: &DataDir) -> Result<Vec<i64>, DbError> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d.sub("uploads")?)? {
        out.extend(e?.file_name().to_str().and_then(|n| n.parse::<i64>().ok()));
    }
    Ok(out)
}

/// How a push job stands, for whoever waits for it.
pub fn answer(j: &Job) -> Option<Result<Pushed, String>> {
    match j.state {
        State::Waiting | State::Running => None,
        State::Done => Some(
            serde_json::from_str(j.answer.as_deref().unwrap_or_default())
                .map_err(|_| "its answer was lost; push again to see".to_string()),
        ),
        State::Dead | State::Cancelled => Some(Err(j.reason.clone().unwrap_or_default())),
    }
}

/// Starts the threads that do this module's jobs.
pub fn workers(d: Arc<DataDir>, db: Arc<Db>, mut l: Limits, n: usize) -> Result<Workers, DbError> {
    l.longest_runs.push((PUSH, LONGEST_PUSH));
    let (limits, its) = (l.clone(), db.clone());
    let work = move |j: &Job, h: &Handle| match j.kind.as_str() {
        PUSH => push(&d, &its, &limits, j, h),
        CLEAN => clean(&d, &limits, j),
        _ => End::Never("this version has no such work".into()).into(),
    };
    Workers::start(db, l, n, Box::new(work))
}
