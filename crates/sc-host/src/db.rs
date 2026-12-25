//! The host's database: SQLite with one thread that writes and a small pool
//! of connections that only read. Why this shape: docs/host.md.
//!
//! - A write waits in a queue with a fixed length. A full queue answers
//!   [`DbError::Busy`] at once; nothing piles up in memory.
//! - Each write is all or nothing. Writes that wait together share one flush
//!   to disk, each with its own savepoint, and none is answered before that
//!   flush, so an answered write survives a power cut.
//! - Reads see one moment in time and are stopped at their time limit.
//! - Operations are named by a fixed text, never by their values, so what is
//!   logged about them can hold nothing private.
//! - A program beside the host (`sc-host account off ...`) goes first: see
//!   [`Turn`].

use crate::clock::{self, now_ms, ticks};
use crate::dir::{self, DataDir};
use crate::error::DbError;
use crate::log;
use crate::schema::{self, STEPS, Step};
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Params, Row, ffi};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::VecDeque;
use std::fs::{File, TryLockError};
use std::ops::Deref;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, DbError>;

/// Sizes and time limits. The defaults suit the host of a small studio.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Writes that may wait at once.
    pub queue: usize,
    /// Connections that read.
    pub readers: usize,
    /// How long one write may run once it started.
    pub write_limit: Duration,
    /// How long one save may go on taking in the writes that wait.
    pub gather: Duration,
    /// How long one read may take, waiting for a connection included.
    pub read_limit: Duration,
    /// Size of the write-ahead log at which new reads wait a moment so that
    /// it can be emptied. Overlapping reads would let it grow for ever.
    pub wal_max: u64,
    /// Size of the write-ahead log at which writes are refused until it was
    /// emptied: something reads for so long that it only grows.
    pub wal_end: u64,
    /// Largest size of the database, so it can never fill the disk.
    pub max_bytes: u64,
    /// How often the time is written down for the next start.
    pub keep_time: Duration,
    /// Longer operations are remembered in [`Status::slow`].
    pub slow: Duration,
    /// How long an answer to a finished request is kept for a repeat.
    pub answers_for: Duration,
    /// Answers kept for each person or agent.
    pub answers_each: u32,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            queue: 1024,
            readers: 4,
            write_limit: Duration::from_secs(5),
            gather: Duration::from_millis(20),
            read_limit: Duration::from_secs(5),
            wal_max: 64 << 20,
            wal_end: 1 << 30,
            max_bytes: 16 << 30,
            keep_time: Duration::from_secs(60),
            slow: Duration::from_millis(250),
            answers_for: Duration::from_secs(24 * 3600),
            answers_each: 10_000,
        }
    }
}

/// Writes saved together at most.
const BATCH: usize = 64;
/// How long a write waits for another program's (`sc-host account ...`).
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// An answer this young is never dropped to make room: its request may come
/// back at any moment.
const ANSWER_SAFE: Duration = Duration::from_secs(3600);
const SLOW_KEPT: usize = 50;
/// How long the host stands back for one program beside it, and how long it
/// then goes on without looking, if that one never ends.
const STANDS_BACK: Duration = Duration::from_secs(2);
const UNHEEDED: Duration = Duration::from_secs(30);
/// Why nothing is written after a save that failed on its way to the disk.
const DISK_FAILED: &str = "the disk failed while saving";
/// A clock further behind the latest time seen is not corrected in silence.
const BEHIND: i64 = 3_600_000;

/// A panic in one operation is caught before it can leave shared state half
/// changed, so a poisoned lock holds good data.
fn hold<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- what an operation gets ----

/// Read access within one operation.
pub struct View<'a> {
    c: &'a Connection,
    broken: &'a Broken,
}

impl View<'_> {
    fn check<T>(&self, r: rusqlite::Result<T>) -> Result<T> {
        r.map_err(|e| self.broken.note(e))
    }

    /// The first row, if there is one.
    pub fn one<T, P: Params>(
        &self,
        sql: &str,
        p: P,
        f: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>> {
        self.check((|| self.c.prepare_cached(sql)?.query_row(p, f).optional())())
    }

    /// Every row. Put a `LIMIT` in `sql` wherever a table can grow.
    pub fn all<T, P: Params>(
        &self,
        sql: &str,
        p: P,
        f: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>> {
        self.check((|| {
            let mut s = self.c.prepare_cached(sql)?;
            s.query_map(p, f)?.collect()
        })())
    }
}

/// Write access within one operation. Everything it did is dropped if the
/// operation returns an error or panics.
pub struct Tx<'a>(View<'a>);

impl<'a> Deref for Tx<'a> {
    type Target = View<'a>;
    fn deref(&self) -> &View<'a> {
        &self.0
    }
}

impl Tx<'_> {
    /// Runs one statement; returns how many rows it changed.
    pub fn run<P: Params>(&self, sql: &str, p: P) -> Result<usize> {
        self.check((|| self.c.prepare_cached(sql)?.execute(p))())
    }

    /// The id the last insert gave.
    pub fn last_id(&self) -> i64 {
        self.c.last_insert_rowid()
    }
}

/// Set once the database can no longer be trusted, with why. Nothing is
/// written after that: a restart checks the file and drops what is not whole.
#[derive(Default)]
struct Broken(OnceLock<&'static str>);

impl Broken {
    fn note(&self, e: rusqlite::Error) -> DbError {
        // A flush inside a statement (a large write reaches the log early)
        // counts like one at the end.
        let flush = e.sqlite_error().is_some_and(|e| {
            [ffi::SQLITE_IOERR_FSYNC, ffi::SQLITE_IOERR_DIR_FSYNC].contains(&e.extended_code.get())
        });
        let e = DbError::from(e);
        if flush {
            let _ = self.0.set(DISK_FAILED);
        } else if matches!(e, DbError::Damaged(_)) {
            let _ = self.0.set("SQLite reports corruption");
        }
        e
    }

    /// [`Broken::note`] for the end of a save. After a failed flush nobody
    /// knows what reached the disk, and going on could put saved changes
    /// behind a gap.
    fn note_save(&self, e: rusqlite::Error) -> DbError {
        match self.note(e) {
            DbError::NotSaved(_) => {
                let _ = self.0.set(DISK_FAILED);
                DbError::Unsure
            }
            e => e,
        }
    }

    fn check(&self) -> Result<()> {
        match self.0.get() {
            Some(why) => Err(DbError::Damaged((*why).into())),
            None => Ok(()),
        }
    }
}

/// Runs `f`, turning a panic into an error.
fn guarded<T, E: From<DbError>>(
    name: &'static str,
    f: impl FnOnce() -> std::result::Result<T, E>,
) -> std::result::Result<T, E> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(DbError::Crashed(name).into()))
}

// ---- time limits ----

/// Stops a connection's statements at a moment in [`ticks`].
#[derive(Clone)]
struct Stopper(Arc<AtomicU64>);

impl Stopper {
    fn on(conn: &mut Connection) -> Result<Stopper> {
        let at = Arc::new(AtomicU64::new(u64::MAX));
        let seen = at.clone();
        conn.progress_handler(1000, Some(move || ticks() > seen.load(SeqCst)))?;
        Ok(Stopper(at))
    }

    fn within(&self, d: Duration) {
        let d = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        self.0.store(ticks().saturating_add(d), SeqCst);
    }

    fn off(&self) {
        self.0.store(u64::MAX, SeqCst);
    }
}

// ---- whose turn it is ----

/// Who runs the host changes the database from programs of their own. SQLite
/// lets one program write at a time and keeps no line: whoever looks at the
/// right moment is next. A host with work without end takes the lock again as
/// soon as it lets go, and `account off`, which would end that work, never
/// got it.
///
/// So such a program locks a file first, and lets go once its change is
/// saved. The host looks at that file before each save, holding nothing
/// itself, and stands back while it is locked. The system lets go of the lock
/// of a program that was killed, and one that hangs is not waited for again
/// and again.
struct Turn {
    file: File,
    /// This program is the one beside the host.
    beside: bool,
    /// Until then, the host does not look.
    unheeded: Option<Instant>,
}

impl Turn {
    /// Waits for this program's turn. A program beside the host has it until
    /// [`Turn::over`].
    fn wait(&mut self) {
        let long = if self.beside {
            BUSY_TIMEOUT
        } else {
            STANDS_BACK
        };
        if self.unheeded.is_some_and(|t| Instant::now() < t) {
            return;
        }
        let until = Instant::now() + long;
        loop {
            let got = if self.beside {
                self.file.try_lock()
            } else {
                self.file.try_lock_shared()
            };
            match got {
                Ok(()) => break,
                // The lock only says who goes first; what keeps two writers
                // apart is SQLite's own.
                Err(TryLockError::Error(_)) => return,
                Err(TryLockError::WouldBlock) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(TryLockError::WouldBlock) => {
                    self.unheeded = Some(Instant::now() + UNHEEDED);
                    return;
                }
            }
        }
        self.unheeded = None;
        if !self.beside {
            self.over();
        }
    }

    fn over(&self) {
        let _ = self.file.unlock();
    }
}

// ---- the queue ----

const WAITING: u8 = 0;
const RUNNING: u8 = 1;
const ABANDONED: u8 = 2;

/// One write in the queue, with its types hidden.
trait Work: Send {
    /// Runs it; `true` if its changes are to be kept.
    fn run(&mut self, tx: &Tx<'_>) -> bool;
    /// Answers the caller: its own result, or why nothing was saved.
    fn answer(self: Box<Self>, lost: Option<DbError>);
}

struct Item {
    name: &'static str,
    state: Arc<AtomicU8>,
    until: Instant,
    work: Box<dyn Work>,
}

struct Typed<T, E, F> {
    name: &'static str,
    f: Option<F>,
    out: Option<std::result::Result<T, E>>,
    to: SyncSender<std::result::Result<T, E>>,
}

impl<T, E, F> Work for Typed<T, E, F>
where
    T: Send,
    E: From<DbError> + Send,
    F: FnOnce(&Tx<'_>) -> std::result::Result<T, E> + Send,
{
    fn run(&mut self, tx: &Tx<'_>) -> bool {
        let out = self.f.take().map(|f| guarded(self.name, || f(tx)));
        let keep = matches!(out, Some(Ok(_)));
        self.out = out;
        keep
    }

    fn answer(self: Box<Self>, lost: Option<DbError>) {
        let out = match (self.out, lost) {
            // Its own refusal is the better answer.
            (Some(Err(e)), _) => Err(e),
            (_, Some(e)) => Err(e.into()),
            (Some(ok), None) => ok,
            (None, None) => Err(DbError::Closed.into()),
        };
        // Nobody waits any more: fine, the caller was told `Unsure`.
        let _ = self.to.try_send(out);
    }
}

// ---- the database ----

/// Something slow that happened.
#[derive(Debug, Clone, Serialize)]
pub struct Slow {
    /// Which operation.
    pub name: &'static str,
    /// `read` or `write`.
    pub what: &'static str,
    /// How long it ran.
    pub ms: u64,
    /// When it ended, in ms since 1970.
    pub at: i64,
}

/// Numbers about the running database.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    /// Writes waiting now.
    pub waiting: usize,
    /// Writes saved since the start.
    pub writes: u64,
    /// Flushes to disk they took.
    pub saves: u64,
    /// Reads since the start.
    pub reads: u64,
    /// Calls turned away because too much was waiting.
    pub busy: u64,
    /// Bytes in the write-ahead log.
    pub wal_bytes: u64,
    /// The latest slow operations.
    pub slow: Vec<Slow>,
}

#[derive(Default)]
struct Pool {
    /// `None`: a connection that failed; the next one to need it makes it anew.
    idle: Vec<Option<Reader>>,
    out: usize,
    paused: bool,
    closed: bool,
}

struct Reader {
    conn: Connection,
    stop: Stopper,
}

struct Shared {
    path: PathBuf,
    set: Settings,
    pool: Mutex<Pool>,
    pool_changed: Condvar,
    waiting: AtomicUsize,
    /// Average time of one write, in microseconds, for the retry hint.
    pace_us: AtomicU64,
    writes: AtomicU64,
    saves: AtomicU64,
    reads: AtomicU64,
    busy: AtomicU64,
    slow: Mutex<VecDeque<Slow>>,
    broken: Broken,
    /// The tests' failing disk: the next save reaches the log and is then
    /// answered like a flush that failed.
    #[cfg(test)]
    fail_flush: std::sync::atomic::AtomicBool,
}

/// An open database. Dropping it finishes the writes that wait and closes it.
pub struct Db {
    shared: Arc<Shared>,
    queue: Mutex<Option<SyncSender<Item>>>,
    writer: Mutex<Option<JoinHandle<Result<()>>>>,
}

fn flags(write: bool) -> OpenFlags {
    // No CREATE and no URI: only the file that was checked. NOFOLLOW: not
    // through a link put there since.
    let base = OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_EXRESCODE;
    base | if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    }
}

/// Opens a connection with everything that protects against a hostile or
/// damaged file: no code in the schema runs with more rights, SQL cannot edit
/// the file's inner tables, and sizes inside pages are checked.
pub(crate) fn connect(path: &Path, write: bool) -> Result<Connection> {
    let c = Connection::open_with_flags(path, flags(write))?;
    c.busy_timeout(BUSY_TIMEOUT)?;
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    // A start that is refused leaves the log as it was; only [`Writer::work`]
    // empties and removes it, when all went well.
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    c.pragma_update(None, "cell_size_check", true)?;
    c.pragma_update(None, "foreign_keys", true)?;
    c.set_prepared_statement_cache_capacity(128);
    if !write {
        c.pragma_update(None, "query_only", true)?;
    }
    Ok(c)
}

/// One write on a connection that nobody else uses, outside the queue.
pub(crate) fn alone<T>(c: &Connection, f: impl FnOnce(&Tx<'_>) -> Result<T>) -> Result<T> {
    c.execute_batch("BEGIN IMMEDIATE")?;
    let broken = Broken::default();
    let out = f(&Tx(View { c, broken: &broken }));
    c.execute_batch(if out.is_ok() { "COMMIT" } else { "ROLLBACK" })?;
    out
}

/// The latest time the database has seen, if it has seen any.
fn time_seen(c: &Connection) -> Result<Option<i64>> {
    Ok(c.query_row("SELECT seen FROM clock", [], |r| r.get(0))
        .optional()?)
}

fn keep_time(c: &Connection) -> rusqlite::Result<usize> {
    c.prepare_cached(
        "INSERT INTO clock (id, seen) VALUES (1, ?1)
         ON CONFLICT (id) DO UPDATE SET seen = max(seen, excluded.seen)",
    )?
    .execute([now_ms()])
}

/// Goes on from the latest time seen, or says that the clock cannot be right.
fn check_clock(c: &Connection) -> Result<()> {
    let Some(seen) = time_seen(c)? else {
        return Ok(());
    };
    let now = clock::wall_ms();
    if seen.saturating_sub(now) > BEHIND {
        return Err(DbError::Unsafe(format!(
            "this machine's clock says {}, but the database has already seen {}: set the clock right. If it was wrong then and is right now, run `sc-host db accept-clock`",
            clock::stamp(now),
            clock::stamp(seen)
        )));
    }
    clock::not_before(seen);
    Ok(())
}

/// The settings that keep a saved write saved. Each is read back: SQLite
/// ignores one it cannot do without a word.
fn durable(c: &Connection, max_bytes: u64) -> Result<()> {
    let mode: String = c.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    c.pragma_update(None, "synchronous", "FULL")?;
    c.pragma_update(None, "journal_size_limit", 16 << 20)?;
    let sync: i64 = c.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
    let keys: i64 = c.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
    if mode != "wal" || sync != 2 || keys != 1 {
        return Err(DbError::Unsafe(
            "this disk or this build of SQLite cannot keep the database safe (no write-ahead log)"
                .into(),
        ));
    }
    let page: u64 = c.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    c.query_row(
        &format!(
            "PRAGMA max_page_count = {}",
            (max_bytes / page.max(1)).max(1)
        ),
        [],
        |_| Ok(()),
    )?;
    Ok(())
}

/// The first few problems SQLite finds in a file, none if it is sound.
pub(crate) fn problems(c: &Connection, quick: bool) -> Result<Vec<String>> {
    let how = if quick {
        "quick_check"
    } else {
        "integrity_check"
    };
    let mut s = c.prepare(&format!("PRAGMA {how}(5)"))?;
    let mut out: Vec<String> = s
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    out.retain(|l| l != "ok");
    if !quick {
        let mut s = c.prepare("PRAGMA foreign_key_check")?;
        let rows = s.query_map([], |r| r.get::<_, String>(0))?;
        for table in rows.take(5) {
            out.push(format!("{} points at a missing row", table?));
        }
    }
    Ok(out)
}

impl Db {
    /// Opens the database in `dir`, creating or updating it as needed.
    pub fn open(dir: &DataDir, set: Settings) -> Result<Db> {
        Db::open_with(dir, set, STEPS, true)
    }

    /// `timed`: not before the latest time it has seen. Only the rehearsal of
    /// a backup, which nobody signs in to, goes without.
    pub(crate) fn open_with(
        dir: &DataDir,
        set: Settings,
        steps: &[Step],
        timed: bool,
    ) -> Result<Db> {
        let new = dir.check_db_files()?;
        let path = dir.db();
        // A log with something in it: the last run did not close cleanly.
        // Beside a running host it always has.
        let unclean = !dir.shared()
            && std::fs::metadata(dir::beside(&path, "-wal")).is_ok_and(|m| m.len() > 0);
        if !dir.shared() {
            log::check(&path)?;
        }
        let mut conn = connect(&path, true)?;
        let from = schema::version(&conn, steps)?;
        durable(&conn, set.max_bytes)?;
        if unclean && let Some(p) = problems(&conn, true)?.into_iter().next() {
            return Err(DbError::Damaged(p));
        }
        if timed && from > 0 {
            check_clock(&conn)?;
        }
        if (from as usize) < steps.len() {
            if dir.shared() {
                return Err(DbError::Unsafe(
                    "the running host is an older version: stop it before using this one".into(),
                ));
            }
            if !new && from > 0 {
                crate::backup::before_update(dir, &conn, from, steps)?;
            }
            schema::migrate(&mut conn, from, steps)?;
        }
        if !dir.shared() {
            conn.pragma_update(None, "user_version", log::IN_USE)?;
            // In the file itself, where it is seen without the log.
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }
        let shared = Arc::new(Shared {
            path: path.clone(),
            pool: Mutex::default(),
            pool_changed: Condvar::new(),
            waiting: AtomicUsize::new(0),
            pace_us: AtomicU64::new(1000),
            writes: AtomicU64::new(0),
            saves: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            busy: AtomicU64::new(0),
            slow: Mutex::default(),
            broken: Broken::default(),
            #[cfg(test)]
            fail_flush: Default::default(),
            set,
        });
        for _ in 0..shared.set.readers.max(1) {
            let r = shared.new_reader()?;
            hold(&shared.pool).idle.push(Some(r));
        }
        let stop = Stopper::on(&mut conn)?;
        let (tx, rx) = sync_channel(shared.set.queue.max(1));
        let s = shared.clone();
        let host = !dir.shared();
        let turn = Turn {
            file: dir.turn()?,
            beside: !host,
            unheeded: None,
        };
        let writer = std::thread::Builder::new()
            .name("db-writer".into())
            .spawn(move || {
                Writer {
                    s,
                    conn,
                    stop,
                    again: None,
                    host,
                    turn,
                    time_kept: Instant::now(),
                }
                .work(&rx)
            })?;
        Ok(Db {
            shared,
            queue: Mutex::new(Some(tx)),
            writer: Mutex::new(Some(writer)),
        })
    }

    /// Changes the database in `f`, or not at all. Waits its turn and for the
    /// disk, for at most `within`. `f` must only use its `Tx`: it runs on the
    /// one thread that writes, so a pause in it stops everyone.
    pub fn write<T, E>(
        &self,
        name: &'static str,
        within: Duration,
        f: impl FnOnce(&Tx<'_>) -> std::result::Result<T, E> + Send + 'static,
    ) -> std::result::Result<T, E>
    where
        T: Send + 'static,
        E: From<DbError> + Send + 'static,
    {
        let s = &self.shared;
        if let Err(e) = s.broken.check() {
            return Err(e.into());
        }
        let (to, answer) = sync_channel(1);
        let state = Arc::new(AtomicU8::new(WAITING));
        let item = Item {
            name,
            state: state.clone(),
            until: Instant::now() + within,
            work: Box::new(Typed {
                name,
                f: Some(f),
                out: None,
                to,
            }),
        };
        // Counted before it is sent, so the writer never counts below zero.
        let sent = {
            let queue = hold(&self.queue);
            s.waiting.fetch_add(1, SeqCst);
            match &*queue {
                Some(q) => q.try_send(item),
                None => Err(TrySendError::Disconnected(item)),
            }
        };
        if let Err(e) = sent {
            let ahead = s.waiting.fetch_sub(1, SeqCst) as u64;
            return Err(match e {
                TrySendError::Full(_) => {
                    s.busy.fetch_add(1, SeqCst);
                    let us = s.pace_us.load(SeqCst).saturating_mul(ahead);
                    let retry_after = Duration::from_micros(us)
                        .clamp(Duration::from_millis(20), Duration::from_secs(5));
                    DbError::Busy { retry_after }
                }
                TrySendError::Disconnected(_) => DbError::Closed,
            }
            .into());
        }
        let gone = |state: &AtomicU8| {
            if state.load(SeqCst) == RUNNING {
                DbError::Unsure
            } else {
                DbError::Closed
            }
        };
        match answer.recv_timeout(within) {
            Ok(r) => return r,
            Err(RecvTimeoutError::Disconnected) => return Err(gone(&state).into()),
            Err(RecvTimeoutError::Timeout) => {}
        }
        if state
            .compare_exchange(WAITING, ABANDONED, SeqCst, SeqCst)
            .is_ok()
        {
            return Err(DbError::TooLate.into());
        }
        // It is running. It ends soon, one way or the other.
        let grace = s.set.write_limit + BUSY_TIMEOUT + Duration::from_secs(1);
        answer
            .recv_timeout(grace)
            .unwrap_or_else(|_| Err(DbError::Unsure.into()))
    }

    /// [`Db::write`] for a request that may be sent twice: the first one is
    /// done and its answer kept; the same one again gets that answer. `scope`
    /// is who asks, `request` the id they chose, `fingerprint` a hash of what
    /// they asked: another request under a used id is refused. The flag says
    /// whether the answer was one kept from before.
    pub fn write_once<T, E>(
        &self,
        name: &'static str,
        within: Duration,
        (scope, request, fingerprint): (&str, &[u8], [u8; 32]),
        f: impl FnOnce(&Tx<'_>) -> std::result::Result<T, E> + Send + 'static,
    ) -> std::result::Result<(T, bool), E>
    where
        T: Serialize + DeserializeOwned + Send + 'static,
        E: From<DbError> + Send + 'static,
    {
        let (scope, request) = (scope.to_string(), request.to_vec());
        let (keep, each) = (self.shared.set.answers_for, self.shared.set.answers_each);
        self.write(name, within, move |tx| {
            let now = now_ms();
            let ago = |d: Duration| now - i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
            let known = tx.one(
                "SELECT fingerprint, answer FROM answers WHERE scope = ?1 AND request = ?2 AND at > ?3",
                (&scope, &request, ago(keep)),
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?)),
            )?;
            if let Some((print, answer)) = known {
                if print != fingerprint {
                    return Err(DbError::Reused.into());
                }
                let t = serde_json::from_str(&answer)
                    .map_err(|_| DbError::Damaged("a kept answer does not read".into()))?;
                return Ok((t, true));
            }
            // A few old ones go with each new one, so they never pile up.
            tx.run(
                "DELETE FROM answers WHERE (scope, request) IN
                 (SELECT scope, request FROM answers WHERE at <= ?1 ORDER BY at LIMIT 20)",
                [ago(keep)],
            )?;
            let n = tx
                .one("SELECT n FROM answer_counts WHERE scope = ?1", [&scope], |r| r.get::<_, u32>(0))?
                .unwrap_or(0);
            if n >= each {
                let freed = tx.run(
                    "DELETE FROM answers WHERE scope = ?1 AND request =
                     (SELECT request FROM answers WHERE scope = ?1 AND at < ?2 ORDER BY at LIMIT 1)",
                    (&scope, ago(ANSWER_SAFE)),
                )?;
                if freed == 0 {
                    return Err(DbError::Busy { retry_after: Duration::from_secs(60) }.into());
                }
            }
            let t = f(tx)?;
            let answer = serde_json::to_string(&t)
                .map_err(|_| DbError::Crashed("keeping an answer"))?;
            tx.run(
                "INSERT INTO answers (scope, request, fingerprint, answer, at) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (scope, request) DO UPDATE
                 SET fingerprint = excluded.fingerprint, answer = excluded.answer, at = excluded.at",
                (&scope, &request, &fingerprint[..], &answer, now),
            )?;
            Ok((t, false))
        })
    }

    /// Reads in `f`, which sees one moment in time, within the time limit for
    /// reads. Runs on the caller's thread.
    pub fn read<T, E: From<DbError>>(
        &self,
        name: &'static str,
        f: impl FnOnce(&View<'_>) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let s = &self.shared;
        let began = Instant::now();
        let mut r = s.take_reader(s.set.read_limit)?;
        let got = Instant::now();
        let left = s.set.read_limit.saturating_sub(got - began);
        let out = r.snapshot(name, left, f);
        s.reads.fetch_add(1, SeqCst);
        s.note_slow(name, "read", got.elapsed());
        out
    }

    /// Numbers about the running database.
    pub fn status(&self) -> Status {
        let s = &self.shared;
        // Under the queue's lock, what is counted is also in it.
        let waiting = {
            let _queue = hold(&self.queue);
            s.waiting.load(SeqCst)
        };
        Status {
            waiting,
            writes: s.writes.load(SeqCst),
            saves: s.saves.load(SeqCst),
            reads: s.reads.load(SeqCst),
            busy: s.busy.load(SeqCst),
            wal_bytes: s.wal_bytes(),
            slow: hold(&s.slow).iter().cloned().collect(),
        }
    }

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.shared.path
    }

    /// Takes no new writes, finishes those that wait, empties the log into
    /// the database and closes it.
    pub fn close(&self) -> Result<()> {
        // The writer ends when the queue is empty and has no sender left.
        drop(hold(&self.queue).take());
        let writer = hold(&self.writer).take();
        match writer.map(JoinHandle::join) {
            None => Ok(()),
            Some(Ok(r)) => r,
            Some(Err(_)) => Err(DbError::Crashed("the writer")),
        }
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl Shared {
    fn new_reader(&self) -> Result<Reader> {
        let mut conn = connect(&self.path, false)?;
        let stop = Stopper::on(&mut conn)?;
        Ok(Reader { conn, stop })
    }

    fn wal_bytes(&self) -> u64 {
        std::fs::metadata(dir::beside(&self.path, "-wal")).map_or(0, |m| m.len())
    }

    fn note_slow(&self, name: &'static str, what: &'static str, took: Duration) {
        if took < self.set.slow {
            return;
        }
        let mut l = hold(&self.slow);
        if l.len() == SLOW_KEPT {
            l.pop_front();
        }
        l.push_back(Slow {
            name,
            what,
            ms: u64::try_from(took.as_millis()).unwrap_or(u64::MAX),
            at: now_ms(),
        });
    }

    fn take_reader(&self, within: Duration) -> Result<Lent<'_>> {
        let (mut pool, _) = self
            .pool_changed
            .wait_timeout_while(hold(&self.pool), within, |p| {
                !p.closed && (p.paused || p.idle.is_empty())
            })
            .unwrap_or_else(PoisonError::into_inner);
        if pool.closed {
            return Err(DbError::Closed);
        }
        if !pool.paused
            && let Some(r) = pool.idle.pop()
        {
            pool.out += 1;
            drop(pool);
            // Lent first: if a new one cannot be made, its place goes back.
            let mut lent = Lent { s: self, r };
            if lent.r.is_none() {
                lent.r = Some(self.new_reader()?);
            }
            return Ok(lent);
        }
        self.busy.fetch_add(1, SeqCst);
        Err(DbError::Busy {
            retry_after: Duration::from_millis(500),
        })
    }
}

/// A reader taken from the pool; goes back when dropped.
struct Lent<'a> {
    s: &'a Shared,
    r: Option<Reader>,
}

impl Lent<'_> {
    fn snapshot<T, E: From<DbError>>(
        &mut self,
        name: &'static str,
        within: Duration,
        f: impl FnOnce(&View<'_>) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let Some(r) = &self.r else {
            return Err(DbError::Closed.into());
        };
        r.stop.within(within);
        r.conn.execute_batch("BEGIN").map_err(DbError::from)?;
        guarded(name, || {
            f(&View {
                c: &r.conn,
                broken: &self.s.broken,
            })
        })
    }
}

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        let back = self.r.take().filter(|r| {
            r.stop.off();
            // An open snapshot would keep the log from ever being emptied.
            r.conn.is_autocommit() || r.conn.execute_batch("ROLLBACK").is_ok()
        });
        let mut pool = hold(&self.s.pool);
        pool.out -= 1;
        if !pool.closed {
            pool.idle.push(back);
        }
        drop(pool);
        self.s.pool_changed.notify_all();
    }
}

struct Writer {
    s: Arc<Shared>,
    conn: Connection,
    stop: Stopper,
    /// When to try again to empty a log that something still reads.
    again: Option<Instant>,
    /// Not beside a running host, whose log is still in use.
    host: bool,
    turn: Turn,
    /// When the time was last written down.
    time_kept: Instant,
}

impl Writer {
    fn work(mut self, rx: &Receiver<Item>) -> Result<()> {
        loop {
            match rx.recv_timeout(self.s.set.keep_time) {
                Ok(first) => {
                    self.save(first, rx);
                    self.empty_log(false);
                }
                // The time goes on when nobody writes, too.
                Err(RecvTimeoutError::Timeout) => self.keep_time(),
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        self.keep_time();
        if self.host
            && self.s.broken.check().is_ok()
            && let Err(e) = self.conn.pragma_update(None, "user_version", 0)
        {
            self.s.broken.note_save(e);
        }
        self.empty_log(true);
        // What came of the last flush is for the next start to find out.
        if self.s.broken.check().is_ok() {
            self.conn
                .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
        }
        // Readers first: the last connection to close removes the log.
        {
            let mut pool = hold(&self.s.pool);
            pool.closed = true;
            pool.idle.clear();
        }
        self.s.pool_changed.notify_all();
        self.conn.close().map_err(|(_, e)| e.into())
    }

    /// Whether the log has reached its end and cannot be emptied now.
    fn log_full(&mut self) -> bool {
        let full = |w: &Writer| w.s.wal_bytes() >= w.s.set.wal_end;
        if full(self) {
            self.empty_log(false);
        }
        full(self)
    }

    fn keep_time(&mut self) {
        self.turn.wait();
        if self.s.broken.check().is_ok()
            && let Err(e) = keep_time(&self.conn)
        {
            self.s.broken.note_save(e);
        }
        self.turn.over();
        self.time_kept = Instant::now();
    }

    fn commit(&mut self) -> rusqlite::Result<()> {
        if self.time_kept.elapsed() >= self.s.set.keep_time {
            keep_time(&self.conn)?;
            self.time_kept = Instant::now();
        }
        self.conn.execute_batch("COMMIT")?;
        #[cfg(test)]
        if self.s.fail_flush.swap(false, SeqCst) {
            let e = ffi::Error::new(ffi::SQLITE_IOERR_FSYNC);
            return Err(rusqlite::Error::SqliteFailure(e, None));
        }
        Ok(())
    }

    /// Runs `first` and what waits behind it, saves them together, answers.
    fn save(&mut self, first: Item, rx: &Receiver<Item>) {
        self.turn.wait();
        self.save_now(first, rx);
        self.turn.over();
    }

    fn save_now(&mut self, first: Item, rx: &Receiver<Item>) {
        let log_full = self.log_full();
        let began = Instant::now();
        let mut ran: Vec<Box<dyn Work>> = Vec::new();
        let mut kept = 0u64;
        let mut lost = None;
        let mut next = Some(first);
        while let Some(item) = next.take() {
            self.s.waiting.fetch_sub(1, SeqCst);
            let claimed = item
                .state
                .compare_exchange(WAITING, RUNNING, SeqCst, SeqCst)
                .is_ok();
            if claimed && item.until <= Instant::now() {
                item.work.answer(Some(DbError::TooLate));
            } else if claimed && let Err(e) = self.s.broken.check() {
                // It waited here when an earlier save failed.
                item.work.answer(Some(e));
            } else if claimed && log_full {
                self.s.busy.fetch_add(1, SeqCst);
                item.work.answer(Some(DbError::Busy {
                    retry_after: Duration::from_secs(5),
                }));
            } else if claimed {
                let (work, keep, end) = self.one(item, ran.is_empty());
                ran.push(work);
                kept += u64::from(keep);
                if let Some(e) = end {
                    lost = Some(e);
                    break;
                }
            }
            if ran.len() < BATCH && began.elapsed() < self.s.set.gather {
                next = rx.try_recv().ok();
            }
        }
        if ran.is_empty() {
            return;
        }
        if lost.is_none() {
            // One of them may have met damage: then none is saved.
            lost = self.s.broken.check().err();
        }
        if lost.is_none()
            && let Err(e) = self.commit()
        {
            lost = Some(self.s.broken.note_save(e));
        }
        self.stop.off();
        if lost.is_some() {
            if !self.conn.is_autocommit() {
                let _ = self.conn.execute_batch("ROLLBACK");
            }
        } else {
            self.s.writes.fetch_add(kept, SeqCst);
            self.s.saves.fetch_add(1, SeqCst);
        }
        let us = began.elapsed().as_micros() / ran.len() as u128;
        let old = self.s.pace_us.load(SeqCst);
        let new = (old * 7 + u64::try_from(us).unwrap_or(u64::MAX / 8)) / 8;
        self.s.pace_us.store(new, SeqCst);
        for w in ran {
            w.answer(lost.as_ref().map(DbError::for_another));
        }
    }

    /// Runs one item in its own savepoint, opening the transaction if it is
    /// the first. The error, if any, means the whole transaction is gone.
    fn one(&mut self, item: Item, first: bool) -> (Box<dyn Work>, bool, Option<DbError>) {
        let Item { name, mut work, .. } = item;
        let began = Instant::now();
        self.stop.within(self.s.set.write_limit);
        let open = if first {
            "BEGIN IMMEDIATE; SAVEPOINT one"
        } else {
            "SAVEPOINT one"
        };
        if let Err(e) = self.conn.execute_batch(open) {
            return (work, false, Some(e.into()));
        }
        let keep = work.run(&Tx(View {
            c: &self.conn,
            broken: &self.s.broken,
        }));
        let end = if keep {
            "RELEASE one"
        } else {
            "ROLLBACK TO one; RELEASE one"
        };
        // The time limit was for the operation, not for undoing it.
        self.stop.off();
        // Fails when the whole transaction is gone: SQLite drops it by itself
        // when the disk is full or a statement was stopped half way.
        let end = self.conn.execute_batch(end).err().map(DbError::from);
        self.s.note_slow(name, "write", began.elapsed());
        (work, keep, end)
    }

    /// Empties the write-ahead log into the database when it is large, or
    /// `now`. SQLite does it by itself only when nobody reads; with reads
    /// that overlap that moment never comes. So new reads wait until the
    /// running ones, which have a time limit, are done.
    fn empty_log(&mut self, now: bool) {
        if self.s.broken.check().is_err() {
            return;
        }
        if !now {
            let small = self.s.wal_bytes() < self.s.set.wal_max;
            if small || self.again.is_some_and(|t| Instant::now() < t) {
                return;
            }
        }
        let limit = self.s.set.read_limit + Duration::from_secs(1);
        let mut pool = hold(&self.s.pool);
        pool.paused = true;
        let (pool, _) = self
            .s
            .pool_changed
            .wait_timeout_while(pool, limit, |p| p.out > 0)
            .unwrap_or_else(PoisonError::into_inner);
        drop(pool);
        // Another program may read too (a backup): then try again later.
        let _ = self.conn.busy_timeout(Duration::from_millis(100));
        let done = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            });
        let _ = self.conn.busy_timeout(BUSY_TIMEOUT);
        let ok = matches!(done, Ok(0));
        self.again = (!ok).then(|| Instant::now() + self.s.set.read_limit);
        if let Err(e) = done {
            self.s.broken.note(e);
        }
        hold(&self.s.pool).paused = false;
        self.s.pool_changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir::Use;
    use crate::dir::tests::data;
    use std::sync::mpsc::channel;

    const LONG: Duration = Duration::from_secs(30);

    fn place() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let p = std::fs::canonicalize(t.path()).unwrap().join("data");
        (t, p)
    }

    fn open(p: &Path, set: Settings) -> (DataDir, Arc<Db>) {
        let d = data(p, Use::Host);
        let db = Db::open(&d, set).unwrap();
        db.write("table", LONG, |tx| {
            tx.run("CREATE TABLE IF NOT EXISTS t (x INTEGER) STRICT", [])
        })
        .unwrap();
        (d, Arc::new(db))
    }

    fn put(db: &Db, x: i64) -> Result<usize> {
        db.write("put", LONG, move |tx| {
            tx.run("INSERT INTO t VALUES (?1)", [x])
        })
    }

    fn all(db: &Db) -> Vec<i64> {
        db.read("all", |v| {
            v.all("SELECT x FROM t ORDER BY x", [], |r| r.get(0))
        })
        .unwrap_or_else(|e: DbError| panic!("{e}"))
    }

    #[test]
    fn t321_a_failed_flush_is_never_answered_nothing_changed_and_is_the_last_write() {
        let (_t, p) = place();
        // No gathering: each write is a save of its own.
        let (d, db) = open(
            &p,
            Settings {
                gather: Duration::ZERO,
                ..Settings::default()
            },
        );
        put(&db, 1).unwrap();
        let (go, wait) = channel::<()>();
        let (began, running) = channel();
        let first = {
            let db = db.clone();
            std::thread::spawn(move || {
                db.write("fails to flush", LONG, move |tx| {
                    began.send(()).unwrap();
                    let _ = wait.recv();
                    tx.run("INSERT INTO t VALUES (2)", [])
                })
            })
        };
        running.recv().unwrap();
        let waiting = {
            let db = db.clone();
            std::thread::spawn(move || put(&db, 3))
        };
        while db.status().waiting == 0 {
            std::thread::yield_now();
        }
        db.shared.fail_flush.store(true, SeqCst);
        go.send(()).unwrap();
        let told = first.join().unwrap().unwrap_err();
        assert!(matches!(told, DbError::Unsure), "{told}");
        // The one that already waited, and any later one.
        for told in [waiting.join().unwrap(), put(&db, 4)] {
            assert!(matches!(told, Err(DbError::Damaged(_))), "{told:?}");
        }
        let file = || std::fs::read(p.join(dir::DB_FILE)).unwrap();
        let before = file();
        db.close().unwrap();
        assert!(file() == before, "closing wrote to the database");
        drop((db, d));
        let (_d, db) = open(&p, Settings::default());
        assert_eq!(all(&db), [1, 2], "2 was in the log, 3 and 4 never written");
        put(&db, 5).unwrap();
    }

    #[test]
    fn t331_a_clock_set_back_over_a_restart_does_not_take_the_time_back() {
        let (_t, p) = place();
        let (d, db) = open(&p, Settings::default());
        db.close().unwrap();
        drop((db, d));
        let seen_after = |ms: i64| {
            let c = Connection::open(p.join(dir::DB_FILE)).unwrap();
            let kept = time_seen(&c).unwrap().unwrap();
            assert!((kept - clock::wall_ms()).abs() < BEHIND, "kept at the end");
            let seen = clock::wall_ms() + ms;
            c.execute("UPDATE clock SET seen = ?1", [seen]).unwrap();
            seen
        };
        let seen = seen_after(BEHIND / 2);
        let (d, db) = open(&p, Settings::default());
        assert!(now_ms() >= seen);
        db.close().unwrap();
        drop((db, d));

        seen_after(48 * 3_600_000);
        let d = data(&p, Use::Host);
        let e = Db::open(&d, Settings::default()).map(|_| ()).unwrap_err();
        assert!(e.to_string().contains("accept-clock"), "{e}");
        drop(d);
        let d = data(&p, Use::Alone);
        crate::backup::accept_clock(&d).unwrap();
        drop(d);
        open(&p, Settings::default());
    }

    #[test]
    fn t320_an_update_is_copied_once_first_and_never_made_beside_a_host() {
        const MORE: [Step; 2] = [
            STEPS[0],
            Step {
                name: "more",
                sql: "CREATE TABLE more (x INTEGER) STRICT; INSERT INTO more VALUES (1);",
            },
        ];
        // `t` is there already, so this one cannot work.
        const FAILS: [Step; 2] = [
            STEPS[0],
            Step {
                name: "fails",
                sql: "CREATE TABLE t (x INTEGER) STRICT;",
            },
        ];
        let (_t, p) = place();
        let start = |how, steps: &[Step]| {
            let d = data(&p, how);
            Db::open_with(&d, Settings::default(), steps, true).map(|db| (d, db))
        };
        let copies = || crate::backup::list(&data(&p, Use::Beside)).unwrap();
        let fill = |x: i64| {
            let (_d, db) = start(Use::Host, &STEPS[..1]).unwrap();
            db.write("fill", LONG, move |tx| {
                tx.run("CREATE TABLE IF NOT EXISTS t (x INTEGER) STRICT", [])?;
                tx.run("INSERT INTO t VALUES (?1)", [x])
            })
            .unwrap();
        };
        fill(1);
        assert!(copies().is_empty());
        for _ in 0..4 {
            assert!(start(Use::Host, &FAILS).is_err());
            assert_eq!(copies().len(), 1, "one copy of the same rows");
        }
        for x in 2..7 {
            fill(x);
            assert!(start(Use::Host, &FAILS).is_err());
        }
        assert_eq!(copies().len(), 3, "old ones go");
        // A copy that is damaged is not taken for one.
        let bad = copies();
        std::fs::write(&bad[0], b"x").unwrap();
        bad[1..]
            .iter()
            .for_each(|b| std::fs::remove_file(b).unwrap());

        let (d, db) = start(Use::Host, &STEPS[..1]).unwrap();
        let e = start(Use::Beside, &MORE).map(|_| ()).unwrap_err();
        assert!(e.to_string().contains("older version"), "{e}");
        db.close().unwrap();
        drop((db, d));

        drop(start(Use::Host, &MORE).unwrap());
        let new = copies().into_iter().find(|b| *b != bad[0]);
        let c = Connection::open(new.expect("a new one was made")).unwrap();
        assert_eq!(schema::version(&c, &MORE).unwrap(), 1, "from before");
        let rows: i64 = c
            .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 6);
    }

    #[test]
    fn t322_a_write_whose_time_ran_out_in_the_queue_is_not_started() {
        let (_t, p) = place();
        let (_d, db) = open(&p, Settings::default());
        // Its caller has not noticed yet: only the time tells.
        let (to, answer) = sync_channel(1);
        let item = Item {
            name: "late",
            state: Arc::new(AtomicU8::new(WAITING)),
            until: Instant::now(),
            work: Box::new(Typed {
                name: "late",
                f: Some(|tx: &Tx<'_>| tx.run("INSERT INTO t VALUES (1)", [])),
                out: None,
                to,
            }),
        };
        db.shared.waiting.fetch_add(1, SeqCst);
        hold(&db.queue).as_ref().unwrap().try_send(item).unwrap();
        let told: Result<usize> = answer.recv_timeout(LONG).unwrap();
        assert!(matches!(told, Err(DbError::TooLate)), "{told:?}");
        assert_eq!(all(&db), [0i64; 0]);
    }
}
