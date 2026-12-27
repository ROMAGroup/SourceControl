//! Work that outlives a request: kept in the database, done by a few worker
//! threads, tried again when it fails.
//!
//! A job is promised to run at least once, and its result is taken exactly
//! once: only who holds it can end it. So a job must be safe to run again
//! from the start, and whatever it changes in the database belongs into the
//! write that ends it ([`End::Done`]). Nothing here decides what reaches a
//! repository's `main`; that is the landing queue's work (`sc land`).

use crate::clock::steady_ms;
use crate::db::{Db, Tx, View};
use crate::error::DbError;
use crate::record::words;
use crate::uploads;
use rusqlite::Row;
use serde::Serialize;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

words! {
    /// Where a job stands.
    State {
        /// To be done.
        Waiting = "waiting",
        /// Somebody holds it.
        Running = "running",
        /// Done.
        Done = "done",
        /// Given up, with a reason. Can be put back by hand.
        Dead = "dead",
        /// Not wanted any more.
        Cancelled = "cancelled",
    }
}

/// How soon a job is wanted. A more urgent one passes the others in its own
/// repository by one minute a step, so nothing waits for ever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    /// Someone waits for it.
    Now,
    /// The usual.
    Soon,
    /// Clean-up.
    Sometime,
}

/// A job to be done.
#[derive(Debug, Clone)]
pub struct NewJob {
    /// The same key again is the same job, as long as it is remembered.
    pub key: String,
    /// Which work.
    pub kind: &'static str,
    /// The repository's number; 0 for the host's own work.
    pub lane: i64,
    /// Whose work it counts as.
    pub person: Option<i64>,
    /// Whether it changes the repository.
    pub writes: bool,
    /// How soon.
    pub urgency: Urgency,
    /// What the worker needs to know.
    pub payload: String,
    /// Tries before it is given up.
    pub max_tries: u32,
    /// Given up if it has not begun by then.
    pub within: Option<Duration>,
}

impl NewJob {
    /// A job with the usual settings.
    pub fn new(key: impl Into<String>, kind: &'static str, lane: i64) -> NewJob {
        NewJob {
            key: key.into(),
            kind,
            lane,
            person: None,
            writes: false,
            urgency: Urgency::Soon,
            payload: String::new(),
            max_tries: 5,
            within: None,
        }
    }
}

/// A job as stored.
#[derive(Debug, Clone, Serialize)]
pub struct Job {
    /// Its number.
    pub id: i64,
    /// The key it was asked for with.
    pub key: String,
    /// Which work.
    pub kind: String,
    /// The repository's number, or 0.
    pub lane: i64,
    /// Whose.
    pub person: Option<i64>,
    /// Whether it changes the repository.
    pub writes: bool,
    /// What the worker needs to know.
    #[serde(skip)]
    pub payload: String,
    /// Where it stands.
    pub state: State,
    /// Tries begun so far.
    pub tries: u32,
    /// Tries it gets.
    pub max_tries: u32,
    /// Asked for, in ms since 1970.
    pub created: i64,
    /// Ended.
    pub ended: Option<i64>,
    /// Why it failed last, or was given up.
    pub reason: Option<String>,
    /// What it answered.
    pub answer: Option<String>,
}

const COLUMNS: &str = "id, key, kind, lane, person, writes, payload, state, tries, max_tries, created, ended, reason, answer";

fn job(r: &Row<'_>) -> rusqlite::Result<Job> {
    Ok(Job {
        id: r.get(0)?,
        key: r.get(1)?,
        kind: r.get(2)?,
        lane: r.get(3)?,
        person: r.get(4)?,
        writes: r.get(5)?,
        payload: r.get(6)?,
        state: r.get(7)?,
        tries: r.get(8)?,
        max_tries: r.get(9)?,
        created: r.get(10)?,
        ended: r.get(11)?,
        reason: r.get(12)?,
        answer: r.get(13)?,
    })
}

/// How much may wait, and how work is held and kept.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Waiting or running at once: in all, in one repository, for one person.
    pub all: u32,
    /// For each repository.
    pub each_lane: u32,
    /// For each person.
    pub each_person: u32,
    /// Running at once in one repository, so that it cannot take every worker.
    pub busy_lane: u32,
    /// How long a worker may be silent before its job is given to another.
    pub lease: Duration,
    /// How long one try may run. Past it the try counts as failed.
    pub longest_run: Duration,
    /// The same for the kinds of job that get another time.
    pub longest_runs: Vec<(&'static str, Duration)>,
    /// How many workers that hang are replaced by new ones.
    pub spare: usize,
    /// First pause after a failure; it doubles with each try, up to `longest`.
    pub pause: Duration,
    /// Longest pause.
    pub longest: Duration,
    /// How long ended jobs are remembered.
    pub keep_done: Duration,
    /// How long those that were given up are.
    pub keep_dead: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        const DAY: u64 = 24 * 3600;
        Limits {
            all: 10_000,
            each_lane: 1000,
            each_person: 500,
            busy_lane: 2,
            lease: Duration::from_secs(60),
            longest_run: Duration::from_secs(600),
            longest_runs: Vec::new(),
            spare: 16,
            pause: Duration::from_secs(2),
            longest: Duration::from_secs(600),
            keep_done: Duration::from_secs(7 * DAY),
            keep_dead: Duration::from_secs(30 * DAY),
        }
    }
}

impl Limits {
    fn longest_run_of(&self, kind: &str) -> Duration {
        let own = self.longest_runs.iter().find(|(k, _)| *k == kind);
        own.map_or(self.longest_run, |(_, d)| *d)
    }
}

/// Why a job was not taken on.
#[derive(Debug, thiserror::Error)]
pub enum JobError {
    /// Database trouble.
    #[error(transparent)]
    Db(#[from] DbError),
    /// Too much waits already.
    #[error("too much work is waiting for {0}: try again later")]
    TooMany(&'static str),
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 4)
}

// ---- the queue itself: every step is part of one write ----

/// Adds a job, or finds the one with the same key. The flag says whether it
/// was there. Done in the caller's write, so a job exists exactly when what
/// it belongs to does.
pub fn submit(tx: &Tx<'_>, l: &Limits, n: &NewJob) -> Result<(i64, bool), JobError> {
    let same = tx.one(
        "SELECT id, kind, lane, payload FROM jobs WHERE key = ?1",
        [&n.key],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                (
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ),
            ))
        },
    )?;
    if let Some((id, (kind, lane, payload))) = same {
        if (kind.as_str(), lane, &payload) != (n.kind, n.lane, &n.payload) {
            return Err(DbError::Reused.into());
        }
        return Ok((id, true));
    }
    let count = |sql: &str, p: i64| -> Result<u32, DbError> {
        Ok(tx.one(sql, [p], |r| r.get(0))?.unwrap_or(0))
    };
    if count(
        "SELECT coalesce(sum(live), 0) FROM lanes WHERE lane >= ?1",
        0,
    )? >= l.all
    {
        return Err(JobError::TooMany("this host"));
    }
    if count("SELECT live FROM lanes WHERE lane = ?1", n.lane)? >= l.each_lane {
        return Err(JobError::TooMany("this repository"));
    }
    if let Some(p) = n.person
        && count(
            "SELECT count(*) FROM jobs WHERE person = ?1 AND ended IS NULL",
            p,
        )? >= l.each_person
    {
        return Err(JobError::TooMany("you"));
    }
    let now = steady_ms();
    let later = match n.urgency {
        Urgency::Now => 0,
        Urgency::Soon => 60_000,
        Urgency::Sometime => 120_000,
    };
    tx.run(
        "INSERT INTO jobs (key, kind, lane, person, writes, payload, state, rank, max_tries, deadline, created)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'waiting', ?7, ?8, ?9, ?10)",
        rusqlite::params![
            n.key, n.kind, n.lane, n.person, n.writes, n.payload, now + later,
            n.max_tries.max(1), n.within.map(|w| now + ms(w)), now
        ],
    )?;
    Ok((tx.last_id(), false))
}

/// Takes the next job for `holder`. Repositories take turns; within one, the
/// longest waiting goes first, urgent ones a little earlier.
pub fn claim(tx: &Tx<'_>, l: &Limits, holder: &[u8]) -> Result<Option<Job>, DbError> {
    claim_beside(tx, l, holder, &[])
}

/// A job that was taken from a worker whose code has not returned yet.
struct Hung {
    holder: Vec<u8>,
    job: i64,
    /// The repository it may still change.
    writes: Option<i64>,
}

/// [`claim`], beside code that hangs: neither its job nor another one that
/// changes its repository.
fn claim_beside(
    tx: &Tx<'_>,
    l: &Limits,
    holder: &[u8],
    hung: &[Hung],
) -> Result<Option<Job>, DbError> {
    let ids: Vec<i64> = hung.iter().map(|h| h.job).collect();
    let ids = serde_json::to_string(&ids).map_err(|_| DbError::Crashed("claiming a job"))?;
    let now = steady_ms();
    let lanes = tx.all(
        "SELECT lane FROM lanes WHERE live > busy AND busy < ?1 ORDER BY turn, lane",
        [l.busy_lane.max(1)],
        |r| r.get::<_, i64>(0),
    )?;
    for lane in lanes {
        let next = tx.one(
            "SELECT id FROM jobs AS j WHERE lane = ?1 AND state = 'waiting' AND not_before <= ?2
               AND (deadline IS NULL OR deadline > ?2)
               AND NOT (writes = 1 AND lane > 0 AND (?3 OR EXISTS
                   (SELECT 1 FROM jobs WHERE lane = ?1 AND state = 'running' AND writes = 1)))
               AND id NOT IN (SELECT value FROM json_each(?4))
             ORDER BY rank, id LIMIT 1",
            (lane, now, hung.iter().any(|h| h.writes == Some(lane)), &ids),
            |r| r.get::<_, i64>(0),
        )?;
        let Some(id) = next else { continue };
        tx.run(
            "UPDATE jobs SET state = 'running', holder = ?2, lease = ?3, tries = tries + 1, stop = 0 WHERE id = ?1",
            (id, holder, now + ms(l.lease)),
        )?;
        tx.run(
            "UPDATE lanes SET turn = (SELECT max(turn) + 1 FROM lanes) WHERE lane = ?1",
            [lane],
        )?;
        return get(tx, id);
    }
    Ok(None)
}

/// A job by its number.
pub fn get(v: &View<'_>, id: i64) -> Result<Option<Job>, DbError> {
    v.one(
        &format!("SELECT {COLUMNS} FROM jobs WHERE id = ?1"),
        [id],
        job,
    )
}

/// A job by its key.
pub fn by_key(v: &View<'_>, key: &str) -> Result<Option<Job>, DbError> {
    v.one(
        &format!("SELECT {COLUMNS} FROM jobs WHERE key = ?1"),
        [key],
        job,
    )
}

/// Says that `holder` still works on job `id`. `false`: stop. It was
/// cancelled, or given to another because this came too late. A cancelled one
/// is held on to until its code returns, or a second job would change the
/// repository beside it.
pub fn beat(tx: &Tx<'_>, l: &Limits, id: i64, holder: &[u8]) -> Result<bool, DbError> {
    tx.run(
        "UPDATE jobs SET lease = ?3 WHERE id = ?1 AND holder = ?2",
        (id, holder, steady_ms() + ms(l.lease)),
    )?;
    let stop = tx.one(
        "SELECT stop FROM jobs WHERE id = ?1 AND holder = ?2",
        (id, holder),
        |r| r.get::<_, bool>(0),
    )?;
    Ok(stop == Some(false))
}

/// How a try ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Done, with an answer to keep.
    Done(String),
    /// Failed; try again after a pause that grows, or give up.
    Again(String),
    /// Could not run for a reason outside it (the disk is full, the
    /// repository is locked): again after this pause, and the try does not count.
    NotNow(String, Duration),
    /// Trying again cannot help.
    Never(String),
}

/// Ends the try `holder` made at job `id`. `false`: somebody else holds it
/// now, so nothing was changed and what this one did must not count.
pub fn end(tx: &Tx<'_>, l: &Limits, id: i64, holder: &[u8], how: End) -> Result<bool, DbError> {
    let mine = tx.one(
        "SELECT tries, max_tries, stop FROM jobs WHERE id = ?1 AND holder = ?2",
        (id, holder),
        |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, bool>(2)?,
            ))
        },
    )?;
    let Some((tries, max, stop)) = mine else {
        return Ok(false);
    };
    let now = steady_ms();
    let short = |s: String| s.chars().take(500).collect::<String>();
    let over = |state: State, reason: Option<String>, answer: Option<String>| {
        tx.run(
            "UPDATE jobs SET state = ?2, ended = ?3, reason = ?4, answer = ?5, holder = NULL, lease = NULL WHERE id = ?1",
            rusqlite::params![id, state, now, reason, answer],
        )
    };
    let again = |reason: String, pause: i64, count: bool| {
        tx.run(
            "UPDATE jobs SET state = 'waiting', not_before = ?2, reason = ?3, tries = ?4, holder = NULL, lease = NULL WHERE id = ?1",
            rusqlite::params![id, now.saturating_add(pause), reason, if count { tries } else { tries.saturating_sub(1) }],
        )
    };
    match how {
        End::Done(answer) => over(State::Done, None, Some(answer))?,
        _ if stop => over(State::Cancelled, Some("cancelled".into()), None)?,
        End::Never(why) => over(State::Dead, Some(short(why)), None)?,
        End::Again(why) if tries >= max => over(
            State::Dead,
            Some(short(format!("failed {tries} times, last: {why}"))),
            None,
        )?,
        End::Again(why) => again(short(why), pause(l, tries)?, true)?,
        End::NotNow(why, d) => again(short(why), ms(d), false)?,
    };
    Ok(true)
}

/// [`end`] by others than the job's own code. What was kept for a job that
/// is over goes with it.
fn end_for(tx: &Tx<'_>, l: &Limits, id: i64, holder: &[u8], how: End) -> Result<bool, DbError> {
    let mine = end(tx, l, id, holder, how)?;
    if mine {
        let_go(tx, id)?;
    }
    Ok(mine)
}

fn let_go(tx: &Tx<'_>, id: i64) -> Result<(), DbError> {
    match get(tx, id)? {
        Some(j) if j.ended.is_some() && j.kind == uploads::PUSH => uploads::let_go(tx, &j),
        _ => Ok(()),
    }
}

/// The pause after try number `tries`: doubling, up to the longest, and then
/// anywhere between half and all of it, so that many failures of one cause
/// do not all come back in the same moment.
fn pause(l: &Limits, tries: u32) -> Result<i64, DbError> {
    let full = l
        .pause
        .saturating_mul(1u32 << tries.saturating_sub(1).min(20))
        .min(l.longest);
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).map_err(|_| std::io::Error::other("random failed"))?;
    let full = ms(full).max(1);
    Ok(full / 2 + (u64::from_le_bytes(r) % (full as u64 / 2 + 1)) as i64)
}

/// Regular care: takes jobs back from silent workers, gives up those past
/// their deadline and forgets old ones. Returns how many it touched.
pub fn tend(tx: &Tx<'_>, l: &Limits) -> Result<usize, DbError> {
    let now = steady_ms();
    let silent = tx.all(
        "SELECT id, holder FROM jobs WHERE state = 'running' AND lease <= ?1 LIMIT 500",
        [now],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
    )?;
    let mut n = silent.len();
    for (id, holder) in silent {
        end_for(
            tx,
            l,
            id,
            &holder,
            End::Again("its worker went silent".into()),
        )?;
    }
    n += tx.run(
        "UPDATE jobs SET state = 'dead', ended = ?1, reason = 'not begun within its time'
         WHERE id IN (SELECT id FROM jobs WHERE state = 'waiting' AND deadline IS NOT NULL AND deadline <= ?1 LIMIT 500)",
        [now],
    )?;
    for (state, keep) in [
        (State::Done, l.keep_done),
        (State::Cancelled, l.keep_done),
        (State::Dead, l.keep_dead),
    ] {
        n += tx.run(
            "DELETE FROM jobs WHERE id IN (SELECT id FROM jobs WHERE state = ?1 AND ended IS NOT NULL AND ended <= ?2 LIMIT 500)",
            (state, now.saturating_sub(ms(keep))),
        )?;
    }
    Ok(n)
}

/// When the host starts: whatever runs by the database was cut off with the
/// last host. That try counts, or a job that kills the host would do so for
/// ever. Only for the one host.
pub fn recover(tx: &Tx<'_>, l: &Limits) -> Result<usize, DbError> {
    let cut = tx.all(
        "SELECT id, holder FROM jobs WHERE state = 'running'",
        [],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
    )?;
    for (id, holder) in &cut {
        end_for(
            tx,
            l,
            *id,
            holder,
            End::Again("the host stopped while it ran".into()),
        )?;
    }
    // The clock may have been ahead while the last host ran. What it wrote
    // then must not wait, or be kept, until that time comes.
    let now = steady_ms();
    tx.run(
        "UPDATE jobs SET rank = rank - (created - ?1), deadline = deadline - (created - ?1), created = ?1
         WHERE ended IS NULL AND created > ?1",
        [now],
    )?;
    tx.run("UPDATE jobs SET ended = ?1 WHERE ended > ?1", [now])?;
    let most = now.saturating_add(ms(l.longest));
    tx.run(
        "UPDATE jobs SET not_before = ?1 WHERE state = 'waiting' AND not_before > ?1",
        [most],
    )?;
    Ok(cut.len())
}

/// Puts a job that was given up back in the queue, with all its tries.
pub fn requeue(tx: &Tx<'_>, id: i64) -> Result<bool, DbError> {
    let n = tx.run(
        "UPDATE jobs SET state = 'waiting', tries = 0, not_before = 0, deadline = NULL, ended = NULL, stop = 0
         WHERE id = ?1 AND state = 'dead'",
        [id],
    )?;
    Ok(n == 1)
}

/// Cancels a job: at once if it waits or was given up; a running one is asked
/// to stop, keeps its place until its code returns, and ends as cancelled
/// unless it was done before it noticed.
pub fn cancel(tx: &Tx<'_>, id: i64) -> Result<bool, DbError> {
    let now = steady_ms();
    let n = tx.run(
        "UPDATE jobs SET state = 'cancelled', ended = ?2, reason = 'cancelled' WHERE id = ?1 AND state IN ('waiting', 'dead')",
        (id, now),
    )?;
    if n == 1 {
        let_go(tx, id)?;
        return Ok(true);
    }
    let n = tx.run(
        "UPDATE jobs SET stop = 1 WHERE id = ?1 AND state = 'running'",
        [id],
    )?;
    Ok(n == 1)
}

/// Numbers about the queue.
#[derive(Debug, Clone, Serialize)]
pub struct Counts {
    /// Waiting.
    pub waiting: u64,
    /// Running.
    pub running: u64,
    /// Given up.
    pub dead: u64,
    /// How long the oldest one that could run has waited, in ms.
    pub oldest_ms: i64,
}

/// Anyone may ask for these, so each part has an index that ended jobs do not
/// make longer, except the count of those given up, which reads only them.
const COUNT: &str = "SELECT (SELECT count(*) FROM jobs WHERE state = 'waiting'),
    (SELECT count(*) FROM jobs WHERE state = 'running'),
    (SELECT count(*) FROM jobs WHERE state = 'dead' AND ended IS NOT NULL),
    (SELECT min(max(created, not_before)) FROM jobs WHERE state = 'waiting' AND not_before <= ?1)";

/// Counts jobs.
pub fn counts(v: &View<'_>) -> Result<Counts, DbError> {
    let now = steady_ms();
    let c = v.one(COUNT, [now], |r| {
        Ok(Counts {
            waiting: r.get(0)?,
            running: r.get(1)?,
            dead: r.get(2)?,
            oldest_ms: r.get::<_, Option<i64>>(3)?.map_or(0, |t| (now - t).max(0)),
        })
    })?;
    c.ok_or(DbError::Crashed("counting jobs"))
}

/// The newest `n` jobs, of one state or all.
pub fn list(v: &View<'_>, state: Option<State>, n: u32) -> Result<Vec<Job>, DbError> {
    v.all(
        &format!(
            "SELECT {COLUMNS} FROM jobs WHERE ?1 IS NULL OR state = ?1 ORDER BY id DESC LIMIT ?2"
        ),
        (state, n),
        job,
    )
}

// ---- the workers ----

/// What a job's code gets to see of its surroundings.
#[derive(Clone)]
pub struct Handle(Arc<AtomicBool>);

impl Handle {
    /// One that says from the start whether to stop.
    pub fn new(stop: bool) -> Handle {
        Handle(Arc::new(AtomicBool::new(stop)))
    }

    /// Whether to stop at the next good moment and return [`End::NotNow`]:
    /// the job was cancelled or taken away, it ran for too long, or the host
    /// is stopping.
    pub fn stop(&self) -> bool {
        self.0.load(SeqCst)
    }

    /// The same, for work that looks by itself.
    pub fn flag(&self) -> Arc<AtomicBool> {
        self.0.clone()
    }
}

/// What a job also changes in the database, in the write that ends it: then
/// it counts exactly once, however often the job ran.
pub type Also = Arc<dyn Fn(&Tx<'_>) -> Result<(), DbError> + Send + Sync>;

/// What a job's code returns.
#[derive(Clone)]
pub struct Did {
    /// How this try ended.
    pub end: End,
    /// What belongs to that end.
    pub also: Option<Also>,
    /// What the thread does once that write is done, before it takes another
    /// job. The host may be killed before it.
    pub then: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl From<End> for Did {
    fn from(end: End) -> Did {
        Did {
            end,
            also: None,
            then: None,
        }
    }
}

/// Runs one job. It may be called again for the same job.
pub type Work = dyn Fn(&Job, &Handle) -> Did + Send + Sync;

struct Desk {
    db: Arc<Db>,
    limits: Limits,
    work: Box<Work>,
    /// How many threads should be free to work.
    n: usize,
    here: Mutex<Here>,
    changed: Condvar,
    /// The id of each job that ended.
    ended: broadcast::Sender<i64>,
    closing: AtomicBool,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

/// What the threads are doing.
#[derive(Default)]
struct Here {
    /// Jobs held here now.
    held: HashMap<i64, Held>,
    /// Jobs taken from threads that still work on them.
    hung: Vec<Hung>,
    /// Threads that do jobs, those that hang included.
    threads: usize,
}

struct Held {
    holder: Vec<u8>,
    handle: Handle,
    writes: Option<i64>,
    /// When it has run for too long; `None` once its code returned.
    until: Option<Instant>,
}

impl Here {
    /// Takes the jobs `which` from their threads. Until their code returns,
    /// nothing else may change what they change.
    fn take(&mut self, which: impl Fn(&Held) -> bool) -> Vec<(i64, Vec<u8>)> {
        let taken: Vec<_> = self.held.extract_if(|_, h| which(h)).collect();
        let mut out = Vec::new();
        for (job, h) in taken {
            h.handle.0.store(true, SeqCst);
            out.push((job, h.holder.clone()));
            self.hung.push(Hung {
                holder: h.holder,
                job,
                writes: h.writes,
            });
        }
        out
    }
}

/// The threads that do jobs.
pub struct Workers {
    desk: Arc<Desk>,
}

const WAIT: Duration = Duration::from_secs(10);
/// How often idle workers look for work nobody told them of (from another
/// program, or after a pause).
const LOOK: Duration = Duration::from_millis(500);
/// So many ends are kept for whoever does not listen for a moment.
const ENDED: usize = 256;

impl Workers {
    /// Takes back what an earlier host left and starts `n` workers.
    pub fn start(
        db: Arc<Db>,
        limits: Limits,
        n: usize,
        work: Box<Work>,
    ) -> Result<Workers, DbError> {
        let l = limits.clone();
        db.write("recover jobs", WAIT, move |tx| recover(tx, &l))?;
        let desk = Arc::new(Desk {
            db,
            limits,
            work,
            n: n.max(1),
            here: Mutex::default(),
            changed: Condvar::new(),
            ended: broadcast::channel(ENDED).0,
            closing: AtomicBool::new(false),
            threads: Mutex::default(),
        });
        let w = Workers { desk };
        w.desk.fill()?;
        w.desk.spawn("jobs-tend", |d| d.tend())?;
        Ok(w)
    }

    /// How many threads hang: they ran for longer than their job may, and
    /// their code has not returned.
    pub fn hung(&self) -> usize {
        self.desk.here().hung.len()
    }

    /// Hears the id of each job that ends from now on: its answer is there.
    pub fn ended(&self) -> broadcast::Receiver<i64> {
        self.desk.ended.subscribe()
    }

    /// Wakes a worker: a job was just added.
    pub fn wake(&self) {
        self.desk.changed.notify_all();
    }

    /// Takes no more jobs and waits for the running ones, for at most
    /// `within`. Those that do not end in time go back to the queue without
    /// losing a try; the next host does them. Returns how many threads still
    /// work: they end with the program.
    pub fn stop(&self, within: Duration) -> usize {
        let d = &self.desk;
        d.closing.store(true, SeqCst);
        let mut here = d.here();
        for h in here.held.values() {
            h.handle.0.store(true, SeqCst);
        }
        d.changed.notify_all();
        here = d
            .changed
            .wait_timeout_while(here, within, |h| !(h.held.is_empty() && h.hung.is_empty()))
            .unwrap_or_else(PoisonError::into_inner)
            .0;
        let left = here.take(|_| true);
        let n = here.hung.len();
        drop(here);
        let l = d.limits.clone();
        let _ = d.db.write("release jobs", WAIT, move |tx| {
            for (id, h) in left {
                let why = "the host stopped before it ended".to_string();
                end_for(tx, &l, id, &h, End::NotNow(why, Duration::ZERO))?;
            }
            Ok::<_, DbError>(())
        });
        if n == 0 {
            let ts = std::mem::take(&mut *d.threads());
            for t in ts {
                let _ = t.join();
            }
        }
        n
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        self.stop(Duration::ZERO);
    }
}

impl Desk {
    fn here(&self) -> MutexGuard<'_, Here> {
        self.here.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn threads(&self) -> MutexGuard<'_, Vec<JoinHandle<()>>> {
        self.threads.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn spawn(
        self: &Arc<Desk>,
        name: &str,
        f: impl FnOnce(&Arc<Desk>) + Send + 'static,
    ) -> std::io::Result<()> {
        let d = self.clone();
        let t = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || f(&d))?;
        let mut all = self.threads();
        all.retain(|t| !t.is_finished());
        all.push(t);
        Ok(())
    }

    /// Starts threads until enough of them are free to work, as far as there
    /// are spare ones. When more than those hang, the queue slows down and at
    /// last stands still, which `ready` notices; only a restart ends threads.
    fn fill(self: &Arc<Desk>) -> std::io::Result<()> {
        while !self.closing.load(SeqCst) {
            let mut here = self.here();
            if here.threads >= self.n + here.hung.len().min(self.limits.spare) {
                break;
            }
            here.threads += 1;
            drop(here);
            self.spawn("jobs", |d| d.serve())
                .inspect_err(|_| self.here().threads -= 1)?;
        }
        Ok(())
    }

    fn rest(&self, d: Duration) {
        let g = self.here();
        if !self.closing.load(SeqCst) {
            drop(self.changed.wait_timeout(g, d));
        }
    }

    fn serve(self: &Arc<Desk>) {
        while !self.closing.load(SeqCst) {
            let mut holder = vec![0u8; 16];
            if getrandom::fill(&mut holder).is_err() {
                self.rest(LOOK);
                continue;
            }
            let (d, h) = (self.clone(), holder.clone());
            // The list of what hangs is read inside the write. Read before it,
            // a job taken from its thread meanwhile would be in neither: not
            // on the list, and no longer running by the database.
            match self.db.write("claim job", WAIT, move |tx| {
                claim_beside(tx, &d.limits, &h, &d.here().hung)
            }) {
                Ok(Some(job)) => {
                    let handle = Handle::new(false);
                    let mut here = self.here();
                    if self.closing.load(SeqCst) {
                        handle.0.store(true, SeqCst);
                    }
                    let longest = self.limits.longest_run_of(&job.kind);
                    let held = Held {
                        holder: holder.clone(),
                        handle: handle.clone(),
                        writes: job.writes.then_some(job.lane),
                        until: Instant::now().checked_add(longest),
                    };
                    here.held.insert(job.id, held);
                    drop(here);
                    self.one(&job, holder, &handle);
                    let mut here = self.here();
                    // It hung, came back, and another took its place.
                    if here.threads > self.n + here.hung.len() {
                        here.threads -= 1;
                        return;
                    }
                }
                Ok(None) => self.rest(LOOK),
                Err(DbError::Closed) => return,
                Err(_) => self.rest(LOOK),
            }
        }
    }

    fn one(&self, job: &Job, holder: Vec<u8>, handle: &Handle) {
        let how = if handle.stop() {
            End::NotNow("the host is stopping".into(), Duration::ZERO).into()
        } else {
            catch_unwind(AssertUnwindSafe(|| (self.work)(job, handle)))
                .unwrap_or_else(|_| End::Again("its code failed inside the host".into()).into())
        };
        // While it is held here the lease is renewed, so this has time.
        if let Some(h) = self.here().held.get_mut(&job.id) {
            h.until = None;
        }
        let mut ended = false;
        for _ in 0..20 {
            let (l, h, how, id) = (self.limits.clone(), holder.clone(), how.clone(), job.id);
            match self.db.write("end job", WAIT, move |tx| match how.also {
                Some(also) if end(tx, &l, id, &h, how.end.clone())? => also(tx).map(|()| true),
                Some(_) => Ok(false),
                None => end_for(tx, &l, id, &h, how.end).map(|_| true),
            }) {
                Ok(done) => {
                    ended = done;
                    break;
                }
                Err(DbError::Closed | DbError::Damaged(_)) => break,
                // An answer too large to keep, or another broken rule.
                Err(DbError::Sql(_)) => {
                    let (l, h) = (self.limits.clone(), holder.clone());
                    let why = End::Never("its answer could not be stored".into());
                    let _ = self
                        .db
                        .write("end job", WAIT, move |tx| end_for(tx, &l, id, &h, why));
                    break;
                }
                Err(_) => std::thread::sleep(LOOK),
            }
        }
        let mut here = self.here();
        here.held.retain(|_, h| h.holder != holder);
        here.hung.retain(|h| h.holder != holder);
        drop(here);
        self.changed.notify_all();
        let _ = self.ended.send(job.id);
        if let Some(then) = how.then.filter(|_| ended) {
            let _ = catch_unwind(AssertUnwindSafe(|| then()));
        }
    }

    /// Keeps leases alive, takes jobs from threads that hang and does
    /// [`tend`], a few times in every lease.
    fn tend(self: &Arc<Desk>) {
        let every =
            (self.limits.lease / 4).clamp(Duration::from_millis(20), Duration::from_secs(10));
        let mut next = Instant::now();
        while !(self.closing.load(SeqCst) && self.here().held.is_empty()) {
            if Instant::now() >= next {
                next = Instant::now() + every;
                let now = Instant::now();
                let mut here = self.here();
                let late = here.take(|h| h.until.is_some_and(|t| t <= now));
                let held: Vec<(i64, Vec<u8>)> = here
                    .held
                    .iter()
                    .map(|(id, h)| (*id, h.holder.clone()))
                    .collect();
                drop(here);
                let l = self.limits.clone();
                let lost = self.db.write("tend jobs", WAIT, move |tx| {
                    let mut lost = Vec::new();
                    for (id, h) in held {
                        if !beat(tx, &l, id, &h)? {
                            lost.push((id, h));
                        }
                    }
                    // If this write fails, their leases end instead.
                    for (id, h) in late {
                        end_for(tx, &l, id, &h, End::Again("it ran for too long".into()))?;
                    }
                    tend(tx, &l)?;
                    Ok::<_, DbError>(lost)
                });
                if matches!(lost, Err(DbError::Closed)) {
                    return;
                }
                // Tried again next time when there is no thread to be had.
                let _ = self.fill();
                let here = self.here();
                for (id, h) in lost.unwrap_or_default() {
                    if let Some(mine) = here.held.get(&id).filter(|m| m.holder == h) {
                        mine.handle.0.store(true, SeqCst);
                    }
                }
            }
            std::thread::sleep(every.min(Duration::from_millis(100)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t339_counting_never_reads_every_job() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("migrations/0002_people.sql"))
            .unwrap();
        db.execute_batch(include_str!("migrations/0003_jobs.sql"))
            .unwrap();
        let mut q = db.prepare(&format!("EXPLAIN QUERY PLAN {COUNT}")).unwrap();
        let plan: Vec<String> = q
            .query_map([0], |r| r.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let jobs: Vec<_> = plan.iter().filter(|p| p.contains(" jobs")).collect();
        assert_eq!(jobs.len(), 4, "{plan:?}");
        assert!(
            jobs.iter()
                .all(|p| ["jobs_next", "jobs_running", "jobs_ended"]
                    .iter()
                    .any(|i| p.contains(i))),
            "{plan:#?}"
        );
    }
}
