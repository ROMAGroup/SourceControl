//! Copies of the database that are known to be good, and putting one back.
//!
//! A backup is made while the host runs, from one moment in time. It gets its
//! name only after it was read back and every table compared with the
//! original, so a file with a backup's name is a backup. Beside it lies a
//! note (`.json`) with a hash of the file, which shows later damage.

use crate::clock::{now_ms, stamp, wall_ms};
use crate::db::{self, Db, Settings, connect, problems};
use crate::dir::{self, DataDir, RESTORING, Use, beside, free_space, sync_dir};
use crate::error::DbError;
use crate::log;
use crate::schema::{self, STEPS, Step};
use crate::whole::FILLING;
use crate::{accounts, record};
use rusqlite::Connection;
use rusqlite::backup::{Backup, StepResult};
use rusqlite::types::ValueRef;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

type Result<T> = std::result::Result<T, DbError>;

/// Where backups go, inside the data directory.
pub const BACKUPS: &str = "backups";
pub(crate) const PARTIAL: &str = ".partial-";
const REHEARSAL: &str = ".rehearsal-";
/// Left free on the disk when a copy is made.
const SPARE: u64 = 64 << 20;
/// What a backup's note may be at most.
const MAX_NOTE: u64 = 1 << 20;

/// How many backups stay. Mistakes are often seen late, so old ones thin out
/// instead of ending: the newest 8 cover today, one a day covers two weeks and
/// one a week eight weeks. At one an hour that is at most 30 files.
#[derive(Debug, Clone, Copy)]
pub struct Keep {
    /// The newest ones, whatever their age.
    pub last: usize,
    /// Days of which the newest one stays.
    pub days: usize,
    /// Weeks of which the newest one stays.
    pub weeks: usize,
}

impl Default for Keep {
    fn default() -> Keep {
        Keep {
            last: 8,
            days: 14,
            weeks: 8,
        }
    }
}

/// What a backup held when it was made.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Note {
    /// Form of this note.
    pub format: u32,
    /// When, in ms since 1970.
    pub at: i64,
    /// Schema of the database.
    pub schema: u32,
    /// Size of the file.
    pub bytes: u64,
    /// BLAKE3 of the file.
    pub blake3: String,
    /// Rows and a hash of them, for each table.
    pub tables: BTreeMap<String, Table>,
}

/// One table's rows, summed up.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Table {
    /// How many.
    pub rows: u64,
    /// BLAKE3 over every value, in the table's own order.
    pub hash: String,
}

/// Rows and hashes of every table, as `conn` sees them now.
pub(crate) fn sum_up(conn: &Connection) -> Result<BTreeMap<String, Table>> {
    let mut names = conn.prepare(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
    )?;
    let names: Vec<String> = names
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = BTreeMap::new();
    for name in names {
        // NOT INDEXED: always the table's own order, whatever the planner likes.
        let q = format!(
            "SELECT * FROM \"{}\" NOT INDEXED",
            name.replace('"', "\"\"")
        );
        let mut s = conn.prepare(&q)?;
        let columns = s.column_count();
        let mut rows = s.query([])?;
        let (mut h, mut n) = (blake3::Hasher::new(), 0u64);
        while let Some(r) = rows.next()? {
            n += 1;
            for i in 0..columns {
                // Kind and length first, so no two rows read the same.
                let (kind, bytes) = match r.get_ref(i)? {
                    ValueRef::Null => (0u8, Vec::new()),
                    ValueRef::Integer(v) => (1, v.to_le_bytes().to_vec()),
                    ValueRef::Real(v) => (2, v.to_bits().to_le_bytes().to_vec()),
                    ValueRef::Text(v) => (3, v.to_vec()),
                    ValueRef::Blob(v) => (4, v.to_vec()),
                };
                h.update(&[kind]);
                h.update(&(bytes.len() as u64).to_le_bytes());
                h.update(&bytes);
            }
        }
        out.insert(
            name,
            Table {
                rows: n,
                hash: h.finalize().to_hex().to_string(),
            },
        );
    }
    Ok(out)
}

fn hash_file(p: &Path) -> io::Result<(u64, String)> {
    let mut f = File::open(p)?;
    let (mut h, mut n) = (blake3::Hasher::new(), 0);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let got = f.read(&mut buf)?;
        if got == 0 {
            return Ok((n, h.finalize().to_hex().to_string()));
        }
        n += got as u64;
        h.update(&buf[..got]);
    }
}

fn json<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(v).map_err(|e| io::Error::other(e).into())
}

/// Writes a new file, flushed, readable by its owner only.
fn write_new(p: &Path, data: &[u8]) -> Result<()> {
    let mut f = dir::new_private_file(p)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

pub(crate) fn note_of(backup: &Path) -> PathBuf {
    beside(backup, ".json")
}

fn room_for(dir: &Path, bytes: u64) -> Result<()> {
    if free_space(dir)? < bytes.saturating_add(SPARE) {
        return Err(DbError::Full);
    }
    Ok(())
}

/// Held while a backup is written to the directory it is in.
pub(crate) const LOCK: &str = "backup.lock";

/// Backups run one at a time, also from two programs; holding this means any
/// partial file is left over from a run that was killed. Waits for another one
/// like every other lock (`SC_LOCK_WAIT`): one that is about to end, or was
/// killed when its host stopped, must not cost the next host its first backup,
/// which it would try again only after an hour.
pub(crate) fn only_one(dir: &Path) -> Result<sc::lockfile::Held> {
    let p = dir.join(LOCK);
    match dir::new_private_file(&p) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    sc::lockfile::lock(&p, sc::lockfile::wait()?)?
        .ok_or_else(|| DbError::InUse("another backup is being made: try again later".into()))
}

fn sweep(dir: &Path) -> Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let name = name.to_string_lossy();
        // A note whose backup never got its name is left over too.
        let orphan = name
            .strip_suffix(".json")
            .is_some_and(|b| taken_at(b).is_some() && !dir.join(b).exists());
        if (name.starts_with(PARTIAL) || orphan) && e.file_type()?.is_file() {
            fs::remove_file(e.path())?;
        }
        // Its lock is free: the rehearsal it was for was killed.
        if name.starts_with(REHEARSAL) && DataDir::open(&e.path(), Use::Alone).is_ok() {
            fs::remove_dir_all(e.path())?;
        }
    }
    Ok(())
}

/// When a backup of ours was made, from its name (`<kind>-<time>-<random>.db`).
/// `None` for every other file, which is never touched.
fn taken_at(name: &str) -> Option<(&str, &str)> {
    let body = name.strip_suffix(".db")?;
    let mut parts = body.split('-');
    let (kind, at, rnd) = (parts.next()?, parts.next()?, parts.next()?);
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let time = at.len() == 16
        && at.is_ascii()
        && digits(&at[..8])
        && &at[8..9] == "T"
        && digits(&at[9..15])
        && at.ends_with('Z');
    let ok = parts.next().is_none()
        && matches!(kind, "host" | "update")
        && time
        && rnd.len() == 8
        && rnd.bytes().all(|b| b.is_ascii_hexdigit());
    ok.then_some((kind, at))
}

/// Whether a backup of ours could have this name.
pub(crate) fn is_ours(name: &str) -> bool {
    taken_at(name).is_some()
}

/// Copies what `from` sees at one moment to a new file in `dir`, checks the
/// copy against it and gives it its name.
fn copy(from: &Connection, dir: &Path, kind: &str, steps: &[Step]) -> Result<PathBuf> {
    let _one = only_one(dir)?;
    sweep(dir)?;
    // One snapshot for the sums and the copy: the copy uses the open one.
    from.execute_batch("BEGIN")?;
    let made = copy_snapshot(from, dir, kind, steps);
    let _ = from.execute_batch("ROLLBACK");
    if made.is_err() {
        let _ = sweep(dir);
    }
    made
}

fn copy_snapshot(from: &Connection, dir: &Path, kind: &str, steps: &[Step]) -> Result<PathBuf> {
    let schema = schema::version(from, steps)?;
    let (pages, size): (u64, u64) = (
        from.query_row("PRAGMA page_count", [], |r| r.get(0))?,
        from.query_row("PRAGMA page_size", [], |r| r.get(0))?,
    );
    room_for(dir, pages * size)?;
    let tables = sum_up(from)?;
    let mut rnd = [0u8; 4];
    getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
    let at = now_ms();
    let name = format!("{kind}-{}-{}.db", stamp(at), sc::crypto::hex(&rnd));
    let partial = dir.join(format!("{PARTIAL}{name}"));
    dir::new_private_file(&partial)?;
    {
        let mut to = connect(&partial, true)?;
        let b = Backup::new(from, &mut to)?;
        match b.step(-1)? {
            StepResult::Done => {}
            _ => {
                return Err(DbError::Busy {
                    retry_after: Duration::from_secs(5),
                });
            }
        }
        drop(b);
        // One file that needs nothing beside it.
        to.pragma_update(None, "user_version", 0)?;
        to.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
        to.close().map_err(|(_, e)| DbError::from(e))?;
    }
    File::options().write(true).open(&partial)?.sync_all()?;
    let (bytes, blake3) = hash_file(&partial)?;
    let note = Note {
        format: 1,
        at,
        schema,
        bytes,
        blake3,
        tables,
    };
    step("written", &partial);
    check_against(&partial, &note, steps)?;
    let done = dir.join(&name);
    write_new(&note_of(&done), &json(&note)?)?;
    fs::rename(&partial, &done)?;
    sync_dir(dir)?;
    Ok(done)
}

/// Everything a backup must be: the bytes and rows its note names, a sound
/// database, and one this build can open.
fn check_against(file: &Path, note: &Note, steps: &[Step]) -> Result<()> {
    let wrong = |why: String| DbError::Damaged(format!("{}: {why}", file.display()));
    let (bytes, blake3) = hash_file(file)?;
    if (bytes, &blake3) != (note.bytes, &note.blake3) {
        return Err(wrong("the file is not the one that was made".into()));
    }
    let c = connect(file, false)?;
    let schema = schema::version(&c, steps)?;
    if let Some(p) = problems(&c, false)?.into_iter().next() {
        return Err(wrong(p));
    }
    if schema != note.schema || sum_up(&c)? != note.tables {
        return Err(wrong("its rows are not those of the original".into()));
    }
    Ok(())
}

/// Reads a backup's note.
pub fn read_note(backup: &Path) -> Result<Note> {
    let p = note_of(backup);
    let mut raw = Vec::new();
    match File::open(&p) {
        Ok(f) => f.take(MAX_NOTE + 1).read_to_end(&mut raw)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(DbError::Unsafe(format!(
                "{} is missing: without it nobody can tell whether the backup is whole",
                p.display()
            )));
        }
        Err(e) => return Err(e.into()),
    };
    if raw.len() as u64 > MAX_NOTE {
        return Err(DbError::Unsafe(format!("{} is too large", p.display())));
    }
    serde_json::from_slice::<Note>(&raw)
        .ok()
        .filter(|n| n.format == 1)
        .ok_or_else(|| DbError::Unsafe(format!("{} is not a backup's note", p.display())))
}

/// Checks a backup and rehearses putting it back: a scratch copy is opened,
/// and updated, exactly as the host would do it.
pub fn check(backup: &Path) -> Result<Note> {
    dir::plain_file(backup)?
        .ok_or_else(|| DbError::Unsafe(format!("{} is not there", backup.display())))?;
    let note = read_note(backup)?;
    check_against(backup, &note, STEPS)?;
    let scratch = Scratch::beside(backup)?;
    room_for(scratch.0.parent().unwrap_or(Path::new(".")), note.bytes)?;
    {
        let d = DataDir::open(&scratch.0, Use::Host)?;
        copy_file(backup, &d.db())?;
        Db::open_with(&d, Settings::default(), STEPS, false)?.close()?;
    }
    Ok(note)
}

/// A directory of its own that goes away again.
struct Scratch(PathBuf);

impl Scratch {
    fn beside(p: &Path) -> Result<Scratch> {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
        let parent = fs::canonicalize(p)?;
        let parent = parent.parent().unwrap_or(Path::new("."));
        Ok(Scratch(
            parent.join(format!("{REHEARSAL}{}", sc::crypto::hex(&rnd))),
        ))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_file(from: &Path, to: &Path) -> Result<()> {
    let mut dst = dir::new_private_file(to)?;
    io::copy(&mut File::open(from)?, &mut dst)?;
    dst.sync_all()?;
    Ok(())
}

/// Makes a backup of the database in `d`, beside a running host or not, then
/// removes the ones [`Keep`] does not name.
pub fn backup(d: &DataDir, keep: Keep) -> Result<PathBuf> {
    let dir = d.sub(BACKUPS)?;
    if !d.db().exists() {
        return Err(DbError::Unsafe("there is no database yet".into()));
    }
    d.check_db_files()?;
    let from = connect(&d.db(), false)?;
    let made = copy(&from, &dir, "host", STEPS)?;
    // Only after the new one is known to be good.
    thin_out(&dir, &made, &[("host", keep), UPDATES])?;
    Ok(made)
}

/// The copy made before the tables change. An update that fails is tried
/// again at every start, so a good copy of the same rows is not made again.
pub(crate) fn before_update(d: &DataDir, c: &Connection, from: u32, steps: &[Step]) -> Result<()> {
    let steps = &steps[..from as usize];
    let dir = d.sub(BACKUPS)?;
    let rows = sum_up(c)?;
    for b in list(d)? {
        let name = b.file_name().unwrap_or_default().to_string_lossy();
        if taken_at(&name).is_some_and(|t| t.0 == UPDATES.0)
            && read_note(&b).is_ok_and(|n| {
                n.schema == from && n.tables == rows && check_against(&b, &n, steps).is_ok()
            })
        {
            return Ok(());
        }
    }
    let made = copy(c, &dir, UPDATES.0, steps)?;
    thin_out(&dir, &made, &[UPDATES])
}

/// Copies made before an update are few; the last three stay.
const UPDATES: (&str, Keep) = (
    "update",
    Keep {
        last: 3,
        days: 0,
        weeks: 0,
    },
);

/// Every backup in `d`, newest first.
pub fn list(d: &DataDir) -> Result<Vec<PathBuf>> {
    let dir = d.sub(BACKUPS)?;
    let mut names = Vec::new();
    for e in fs::read_dir(&dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some((_, at)) = taken_at(&name)
            && e.file_type()?.is_file()
        {
            names.push((at.to_string(), name.clone()));
        }
    }
    names.sort_by(|a, b| b.cmp(a));
    Ok(names.into_iter().map(|(_, n)| dir.join(n)).collect())
}

/// Which of `names` (newest first) stay. Weeks are counted in days since 1970.
pub(crate) fn staying<'a>(names: &[(&'a str, &str)], keep: Keep) -> BTreeSet<&'a str> {
    let mut stay: BTreeSet<&str> = names.iter().take(keep.last.max(1)).map(|n| n.0).collect();
    let mut newest_of = |group: &dyn Fn(&str) -> String, many: usize| {
        let mut seen = BTreeSet::new();
        for (name, at) in names {
            if seen.len() == many {
                break;
            }
            if seen.insert(group(at)) {
                stay.insert(name);
            }
        }
    };
    newest_of(&|at| at[..8].to_string(), keep.days);
    newest_of(&|at| week(at).to_string(), keep.weeks);
    stay
}

/// The week a stamp's day is in, counted from year 0 (Monday first).
fn week(at: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| at[r].parse::<i64>().unwrap_or(0);
    let (y, m, d) = (n(0..4), n(4..6), n(6..8));
    // Days from the calendar (days-from-civil).
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1;
    (days + 2).div_euclid(7)
}

/// Removes what `kinds` do not keep. `made`, the one from just now, counts as
/// the newest, whatever its name says: the clock may have been ahead when
/// others were made, or it is the same second.
fn thin_out(dir: &Path, made: &Path, kinds: &[(&str, Keep)]) -> Result<()> {
    let _one = only_one(dir)?;
    let mut names: Vec<String> = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        if e.file_type()?.is_file() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    for &(kind, keep) in kinds {
        let mut ours: Vec<(&str, &str)> = names
            .iter()
            .filter_map(|n| Some((n.as_str(), taken_at(n).filter(|t| t.0 == kind)?.1)))
            .collect();
        let new = |n: &str| dir.join(n) == made;
        ours.sort_by(|a, b| (new(b.0), b.1, b.0).cmp(&(new(a.0), a.1, a.0)));
        let stay = staying(&ours, keep);
        let goes = |n: &str| !stay.contains(n) && !new(n);
        for (name, _) in ours.iter().filter(|(n, _)| goes(n)) {
            // The file before its note: a note alone is swept, a backup
            // without its note could not be checked any more.
            fs::remove_file(dir.join(name))?;
            let _ = fs::remove_file(note_of(&dir.join(name)));
        }
    }
    Ok(())
}

/// The database file and what SQLite keeps beside it, in the order in which
/// they are put aside: a database without its log is only older, a log beside
/// another database would be mixed into it.
const PARTS: [&str; 4] = ["-shm", "-wal", "-journal", ""];

/// How the name of a directory with files that were put aside begins.
const ASIDE: &str = "replaced-";

/// A new directory for files that are put aside.
fn new_aside(d: &DataDir) -> Result<PathBuf> {
    let mut rnd = [0u8; 4];
    getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
    d.sub(&format!(
        "{ASIDE}{}-{}",
        stamp(now_ms()),
        sc::crypto::hex(&rnd)
    ))
}

/// What a restore did.
#[derive(Debug, Clone, Serialize)]
pub struct Restored {
    /// Where the database that was there is now.
    pub replaced: PathBuf,
    /// Tokens that still work.
    pub tokens: u64,
    /// Whether the replaced database could tell which rights were taken away.
    pub known: bool,
}

/// Puts `backup` in place of the database in `d` (opened [`Use::Alone`]).
/// Rights taken away since the backup stay taken away; without the present
/// database nobody can tell which those are, so nobody has any right left
/// unless `keep_tokens`.
pub fn restore(d: &DataDir, backup: &Path, keep_tokens: bool) -> Result<Restored> {
    // Sure that it can be used before anything is moved.
    let note = check(backup)?;
    // First as it was before a restore that was cut off: what that one put
    // aside is the present database, and tells which rights were taken away.
    put_back(d)?;
    room_for(d.root(), note.bytes)?;
    let incoming = d.root().join(INCOMING);
    let made = prepare(d, &incoming, backup, &note, keep_tokens).and_then(|(tokens, known)| {
        let aside = new_aside(d)?;
        let replaced = replace(d, &incoming, &aside);
        if replaced.is_err() {
            put_back(d)?;
            let _ = fs::remove_dir(&aside);
        }
        replaced.map(|()| Restored {
            replaced: aside,
            tokens,
            known,
        })
    });
    if made.is_err() {
        let _ = remove_database(&incoming);
    }
    made
}

/// Puts `backup` into a data directory that has no database yet and is
/// marked as being filled; then takes the mark away. Returns how many tokens
/// work.
pub(crate) fn first_database(d: &DataDir, backup: &Path, keep_tokens: bool) -> Result<u64> {
    let note = check(backup)?;
    // From a try that was stopped just before the mark went.
    remove_database(&d.db())?;
    let incoming = d.root().join(INCOMING);
    let (tokens, _) = prepare(d, &incoming, backup, &note, keep_tokens)?;
    fs::rename(&incoming, d.db())?;
    sync_dir(d.root())?;
    step("in place", &d.db());
    fs::remove_file(d.root().join(RESTORING))?;
    sync_dir(d.root())?;
    Ok(tokens)
}

/// The restored database until it takes its place.
pub(crate) const INCOMING: &str = ".restore.db";
/// In front of the name of the directory in the marker of a restore.
const ASIDE_IS: &str = "put aside in: ";
/// In the marker of a restore that found no database.
const WAS_NONE: &str = "there was no database";

/// Removes a database of our own and what a killed program left beside it,
/// which SQLite would mix into the next one of that name.
fn remove_database(p: &Path) -> Result<()> {
    for part in PARTS {
        match fs::remove_file(beside(p, part)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    Ok(())
}

/// Makes the database that will take the place of the present one.
fn prepare(
    d: &DataDir,
    incoming: &Path,
    backup: &Path,
    note: &Note,
    keep_tokens: bool,
) -> Result<(u64, bool)> {
    remove_database(incoming)?;
    copy_file(backup, incoming)?;
    step("copied", incoming);
    if hash_file(incoming)? != (note.bytes, note.blake3.clone()) {
        return Err(DbError::NotSaved("the copy differs from the backup".into()));
    }
    let rights = make_current(d, incoming, backup, keep_tokens)?;
    step("made current", incoming);
    let c = connect(incoming, false)?;
    schema::version(&c, STEPS)?;
    if let Some(p) = problems(&c, false)?.into_iter().next() {
        return Err(DbError::Damaged(format!("the restored copy: {p}")));
    }
    Ok(rights)
}

/// Puts the present database into `aside` and `incoming` in its place. The
/// marker is there meanwhile and says where to look.
fn replace(d: &DataDir, incoming: &Path, aside: &Path) -> Result<()> {
    let marker = d.root().join(RESTORING);
    let name = aside.file_name().unwrap_or_default().to_string_lossy();
    let none = if dir::plain_file(&d.db())?.is_none() {
        WAS_NONE
    } else {
        ""
    };
    write_new(
        &marker,
        format!(
            "A restore moves files here. If it stopped, run it again.\n{ASIDE_IS}{name}\n{none}\n"
        )
        .as_bytes(),
    )?;
    sync_dir(d.root())?;
    step("marked", &marker);
    for part in PARTS {
        let p = beside(&d.db(), part);
        if dir::plain_file(&p)?.is_some() {
            fs::rename(&p, beside(&aside.join(dir::DB_FILE), part))?;
            step("put aside", &p);
        }
    }
    sync_dir(aside)?;
    sync_dir(d.root())?;
    fs::rename(incoming, d.db())?;
    step("in place", &marker);
    sync_dir(d.root())?;
    fs::remove_file(&marker)?;
    step("done", &marker);
    sync_dir(d.root())?;
    Ok(())
}

/// Undoes a restore that did not finish. Cut off itself, it goes on where it
/// was: every file is either still aside or back.
fn put_back(d: &DataDir) -> Result<()> {
    let marker = d.root().join(RESTORING);
    if dir::plain_file(&marker)?.is_none() {
        return Ok(());
    }
    let said = fs::read_to_string(&marker)?;
    if said.starts_with(FILLING) {
        return Err(DbError::Unsafe(
            "a whole backup was not put back to its end: run `sc-host restore` again".into(),
        ));
    }
    // Written before anything was moved; one that was cut short says nothing.
    let aside = said
        .lines()
        .find_map(|l| l.strip_prefix(ASIDE_IS))
        .filter(|n| n.starts_with(ASIDE) && !n.contains(['/', '\\']))
        .map(|n| d.root().join(n));
    if let Some(aside) = aside.filter(|a| a.is_dir()) {
        if said.lines().any(|l| l == WAS_NONE) {
            // What is there now is from that restore.
            remove_database(&d.db())?;
        }
        for part in PARTS.iter().rev() {
            let p = beside(&aside.join(dir::DB_FILE), part);
            if dir::plain_file(&p)?.is_some() {
                fs::rename(&p, beside(&d.db(), part))?;
                step("put back", &p);
            }
        }
        sync_dir(d.root())?;
        sync_dir(&aside)?;
        let _ = fs::remove_dir(&aside);
    }
    fs::remove_file(&marker)?;
    sync_dir(d.root())?;
    Ok(())
}

/// A place in a backup or restore at which the tests stop the program or
/// harm a file.
#[cfg(not(test))]
fn step(_name: &str, _file: &Path) {}
#[cfg(test)]
use tests::step;

/// Updates the incoming database to today's tables and rights, before it
/// takes its place, and writes the restore into its record.
fn make_current(
    d: &DataDir,
    incoming: &Path,
    backup: &Path,
    keep_tokens: bool,
) -> Result<(u64, bool)> {
    let mut new = connect(incoming, true)?;
    let from = schema::version(&new, STEPS)?;
    schema::migrate(&mut new, from, STEPS)?;
    let present = d.db();
    let known = dir::plain_file(&present)?.is_some() && tells_rights(&present);
    let was = known.then_some(&*present);
    go_on_from(d, &new, was)?;
    let tokens = accounts::carry_over(&new, was, keep_tokens)?;
    let name = backup.file_name().unwrap_or_default().to_string_lossy();
    db::alone(&new, |tx| {
        let l = record::Line {
            what: "database.restore",
            who: accounts::OPERATOR.into(),
            note: Some(format!("from {name}")),
            ..Default::default()
        };
        record::add(tx, &l, record::Outcome::Done, None, 1)
    })?;
    new.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
    new.close().map_err(|(_, e)| DbError::from(e))?;
    File::options().write(true).open(incoming)?.sync_all()?;
    Ok((tokens, known))
}

/// Whether the database `p` can be asked which rights were taken away: it is
/// sound, holds all that was saved, and is not of a newer version.
fn tells_rights(p: &Path) -> bool {
    matches!(log::lost(p), Ok(None))
        && connect(p, true).is_ok_and(|c| {
            schema::version(&c, STEPS).is_ok()
                && problems(&c, true).is_ok_and(|p| p.is_empty())
                && c.table_exists(None, "accounts").unwrap_or(false)
        })
}

/// Makes `new` give out no number again that was given since the backup, and
/// not go back in time. A number names a repository's directory, which stays,
/// and a token or job in the record. `was`: the database it replaces.
fn go_on_from(d: &DataDir, new: &Connection, was: Option<&Path>) -> Result<()> {
    let mut given: Vec<(String, i64)> = Vec::new();
    if let Some(p) = was {
        new.execute("ATTACH DATABASE ?1 AS was", [p.to_string_lossy()])?;
        new.execute_batch(
            "INSERT INTO main.clock (id, seen) SELECT id, seen FROM was.clock WHERE true
             ON CONFLICT (id) DO UPDATE SET seen = max(seen, excluded.seen)",
        )?;
        given = new
            .prepare("SELECT name, seq FROM was.sqlite_sequence")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        new.execute_batch("DETACH DATABASE was")?;
    }
    // Directories also tell of repositories that no database knows any more.
    for table in ["repositories", "uploads"] {
        let highest = match fs::read_dir(d.root().join(table)) {
            Ok(l) => l
                .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i64>().ok())
                .max(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        given.extend(highest.map(|n| (table.to_string(), n)));
    }
    for (table, n) in given {
        let raised = new.execute(
            "UPDATE sqlite_sequence SET seq = max(seq, ?2) WHERE name = ?1",
            (&table, n),
        )?;
        if raised == 0 {
            new.execute(
                "INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)",
                (&table, n),
            )?;
        }
    }
    Ok(())
}

/// Goes on with a database whose log no longer holds every saved change (see
/// [`Db::open`]), without the changes that are gone. `d` is opened
/// [`Use::Alone`]. The files as they were are put aside; returns where.
pub fn accept_loss(d: &DataDir) -> Result<PathBuf> {
    if d.root().join(RESTORING).exists() {
        return Err(DbError::Unsafe(
            "a restore did not finish: run `sc-host db restore` again".into(),
        ));
    }
    d.check_db_files()?;
    if log::lost(&d.db())?.is_none() {
        return Err(DbError::Unsafe(
            "nothing is missing from this database's log: nothing was done".into(),
        ));
    }
    let size = |p: &Path| fs::metadata(p).map_or(0, |m| m.len());
    let all: u64 = PARTS.iter().map(|p| size(&beside(&d.db(), p))).sum();
    room_for(d.root(), all)?;
    let aside = new_aside(d)?;
    for part in PARTS {
        let p = beside(&d.db(), part);
        if p.exists() {
            copy_file(&p, &beside(&aside.join(dir::DB_FILE), part))?;
        }
    }
    sync_dir(&aside)?;
    sync_dir(d.root())?;
    let c = connect(&d.db(), true)?;
    schema::version(&c, STEPS)?;
    if let Some(p) = problems(&c, false)?.into_iter().next() {
        return Err(DbError::Damaged(p));
    }
    c.pragma_update(None, "user_version", 0)?;
    // Also empties the log into the database and removes it.
    c.query_row("PRAGMA journal_mode = DELETE", [], |_| Ok(()))?;
    c.close().map_err(|(_, e)| DbError::from(e))?;
    Ok(aside)
}

/// Takes the machine's clock as right although the database has seen a later
/// time: that clock was wrong. `d` is opened [`Use::Alone`].
pub fn accept_clock(d: &DataDir) -> Result<()> {
    d.check_db_files()?;
    log::check(&d.db())?;
    let c = connect(&d.db(), true)?;
    schema::version(&c, STEPS)?;
    c.execute("UPDATE clock SET seen = ?1", [wall_ms()])?;
    Ok(())
}

/// Everything wrong with the database in `d`, live or not; none if it is sound.
pub fn check_database(d: &DataDir) -> Result<Vec<String>> {
    d.check_db_files()?;
    if !d.shared()
        && let Some(what) = log::lost(&d.db())?
    {
        return Ok(vec![what.into()]);
    }
    let c = db::connect(&d.db(), false)?;
    schema::version(&c, STEPS)?;
    problems(&c, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir::tests::{data, patient};
    use std::cell::RefCell;
    use std::process::Command;

    type Hook = Box<dyn FnMut(&str, &Path)>;
    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(super) fn step(name: &str, file: &Path) {
        HOOK.with_borrow_mut(|h| {
            if let Some(h) = h {
                h(name, file);
            }
        });
    }

    /// Does `f` while `hook` is told of every step.
    fn with<T>(hook: impl FnMut(&str, &Path) + 'static, f: impl FnOnce() -> T) -> T {
        HOOK.set(Some(Box::new(hook)));
        let out = f();
        HOOK.set(None);
        out
    }

    /// Changes the text of a row, so that only a comparison can tell.
    fn harm(file: &Path) {
        let mut raw = fs::read(file).unwrap();
        let i = raw.windows(8).position(|w| w == b"some row").unwrap();
        raw[i] = b'S';
        fs::write(file, raw).unwrap();
    }

    fn place() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let p = fs::canonicalize(t.path()).unwrap().join("data");
        (t, p)
    }

    fn rows(file: &Path) -> Vec<i64> {
        let c = Connection::open(file).unwrap();
        let mut s = c.prepare("SELECT x FROM t ORDER BY x").unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    /// A database with row 1, a backup of it, and row 2 that is only in the
    /// log. Returns the backup.
    fn two_rows(p: &Path) -> PathBuf {
        let d = data(p, Use::Host);
        let db = Db::open(&d, Settings::default()).unwrap();
        db.write("rows", Duration::from_secs(30), |tx| {
            tx.run("CREATE TABLE t (x INTEGER, y TEXT) STRICT", [])?;
            tx.run("INSERT INTO t VALUES (1, 'some row')", [])
        })
        .unwrap();
        db.close().unwrap();
        let b = backup(&d, Keep::default()).unwrap();
        let c = connect(&d.db(), true).unwrap();
        c.execute("INSERT INTO t VALUES (2, 'later')", []).unwrap();
        drop(c);
        assert!(fs::metadata(beside(&d.db(), "-wal")).unwrap().len() > 0);
        b
    }

    fn restore_in(p: &Path, b: &Path) -> Result<Restored> {
        restore(&data(p, Use::Alone), b, true)
    }

    fn names(p: &Path) -> Vec<String> {
        let mut n: Vec<String> = fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        n.sort();
        n
    }

    /// Not a test: the program the next one ends at a step of a restore.
    #[test]
    #[ignore = "started by t329_*"]
    fn victim() {
        let Some(root) = std::env::var_os("SC_HOST_VICTIM") else {
            return;
        };
        let b = std::env::var_os("SC_HOST_BACKUP").unwrap();
        let mut left: u32 = std::env::var("SC_HOST_STEPS").unwrap().parse().unwrap();
        let stop = move |step: &str, _: &Path| {
            if left == 0 {
                println!("ends at: {step}");
                // Nothing is tidied up, as after a kill.
                std::process::exit(9);
            }
            left -= 1;
        };
        with(stop, || restore_in(Path::new(&root), Path::new(&b))).unwrap();
    }

    /// Runs [`victim`] for `steps` steps. `None` if it got to its end.
    fn ended_after(p: &Path, b: &Path, steps: u32) -> Option<String> {
        let o = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "backup::tests::victim"])
            .args(["--ignored", "--nocapture"])
            .env("SC_HOST_VICTIM", p)
            .env("SC_HOST_BACKUP", b)
            .env("SC_HOST_STEPS", steps.to_string())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&o.stdout).into_owned();
        if o.status.success() {
            return None;
        }
        assert_eq!(o.status.code(), Some(9), "{o:?}");
        said.lines()
            .find_map(|l| l.split("ends at: ").nth(1))
            .map(str::to_string)
    }

    /// The restore is done, and what it replaced is whole, with its log.
    fn is_restored(p: &Path, what: &str) {
        let aside: Vec<String> = names(p)
            .into_iter()
            .filter(|n| n.starts_with(ASIDE) && !names(&p.join(n)).is_empty())
            .collect();
        assert_eq!(aside.len(), 1, "{what}: {:?}", names(p));
        assert_eq!(rows(&p.join(&aside[0]).join("host.db")), [1, 2], "{what}");
        for n in names(p) {
            assert!(!n.starts_with(INCOMING) && n != RESTORING, "{what}: {n}");
            assert!(!n.starts_with("host.db-"), "{what}: {n}");
        }
        assert_eq!(rows(&p.join("host.db")), [1], "{what}");
        let d = data(p, Use::Host);
        Db::open(&d, Settings::default()).unwrap();
    }

    #[test]
    fn t329_a_restore_cut_off_at_any_step_starts_again_from_what_was_there() {
        let mut cut = Vec::new();
        for steps in 0.. {
            let (_t, p) = place();
            let b = two_rows(&p);
            let Some(step) = ended_after(&p, &b, steps) else {
                break;
            };
            let moved = names(&p).contains(&RESTORING.to_string());
            let starts = patient(&p, Use::Host);
            assert_eq!(starts.is_err(), moved, "{step}: {starts:?}");
            drop(starts);
            if !moved && step != "done" {
                let c = connect(&p.join("host.db"), false).unwrap();
                let n: i64 = c
                    .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(n, 2, "{step}: nothing was moved");
            }
            if step != "done" {
                // A second one is cut off while it puts things back.
                let again = ended_after(&p, &b, steps % 3).unwrap();
                restore_in(&p, &b).unwrap();
                is_restored(&p, &format!("{step}, then {again}"));
            }
            cut.push(step);
        }
        for step in ["copied", "marked", "put aside", "in place", "done"] {
            assert!(cut.iter().any(|c| c == step), "never at {step}: {cut:?}");
        }
    }

    #[test]
    fn t329_what_a_killed_restore_left_beside_its_copy_is_not_mixed_in() {
        let (_t, p) = place();
        let b = two_rows(&p);
        // A journal of another database of that name, as a kill leaves it.
        let old = p.join(INCOMING);
        copy_file(&b, &old).unwrap();
        let c = Connection::open(&old).unwrap();
        c.execute_batch(
            "INSERT INTO t VALUES (77, 'of the restore before');
             PRAGMA cache_size = 1; BEGIN;
             INSERT INTO t WITH RECURSIVE n(i) AS (SELECT 10 UNION ALL SELECT i + 1 FROM n WHERE i < 9000)
             SELECT i, 'of the restore before' FROM n;",
        )
        .unwrap();
        let journal = fs::read(beside(&old, "-journal")).unwrap();
        drop(c);
        assert!(journal.len() > 4096);
        fs::remove_file(&old).unwrap();
        fs::write(beside(&old, "-journal"), &journal).unwrap();
        restore_in(&p, &b).unwrap();
        is_restored(&p, "a journal was there");
    }

    #[test]
    fn t329_a_copy_that_is_not_what_was_copied_is_never_used() {
        let (_t, p) = place();
        let b = two_rows(&p);
        let before = names(&p);
        let harm_at = |at: &'static str| {
            move |step: &str, file: &Path| {
                if step == at {
                    harm(file);
                }
            }
        };
        assert!(with(harm_at("copied"), || restore_in(&p, &b)).is_err());
        let wipe = |step: &str, file: &Path| {
            if step == "made current" {
                let mut raw = fs::read(file).unwrap();
                let last = raw.len() - 4096;
                raw[last..].fill(0xA5);
                fs::write(file, raw).unwrap();
            }
        };
        assert!(with(wipe, || restore_in(&p, &b)).is_err());
        assert_eq!(names(&p), before, "nothing moved, nothing left over");
        let d = data(&p, Use::Host);
        let kept = list(&d).unwrap();
        let made = with(harm_at("written"), || backup(&d, Keep::default()));
        assert!(matches!(made, Err(DbError::Damaged(_))), "{made:?}");
        assert_eq!(list(&d).unwrap(), kept);
        Db::open(&d, Settings::default()).unwrap();
        assert_eq!(rows(&d.db()), [1, 2]);
    }

    #[test]
    fn t329_a_restore_that_fails_before_anything_moved_leaves_the_host_usable() {
        let (_t, p) = place();
        let b = two_rows(&p);
        fs::create_dir(p.join(INCOMING)).unwrap();
        assert!(restore_in(&p, &b).is_err());
        fs::remove_dir(p.join(INCOMING)).unwrap();
        // One that fails while it moves puts everything back.
        let block = |step: &str, marker: &Path| {
            if step == "marked" {
                fs::remove_file(marker.with_file_name(INCOMING)).unwrap();
            }
        };
        assert!(with(block, || restore_in(&p, &b)).is_err());
        let d = data(&p, Use::Host);
        Db::open(&d, Settings::default()).unwrap();
        assert_eq!(rows(&d.db()), [1, 2]);
        assert!(names(&p).iter().all(|n| !n.starts_with(ASIDE)));
    }

    #[test]
    fn t330_no_copy_is_begun_on_a_disk_without_room() {
        let (_t, p) = place();
        let b = two_rows(&p);
        dir::tests::FREE.set(Some(SPARE));
        let d = data(&p, Use::Host);
        assert!(matches!(backup(&d, Keep::default()), Err(DbError::Full)));
        drop(d);
        assert!(matches!(restore_in(&p, &b), Err(DbError::Full)));
        dir::tests::FREE.set(None);
        let d = data(&p, Use::Host);
        assert_eq!(list(&d).unwrap(), [b]);
    }

    #[test]
    fn only_our_own_names_are_backups() {
        assert!(taken_at("host-20261222T042647Z-0a1b2c3d.db").is_some());
        assert!(taken_at("update-20261222T042647Z-0a1b2c3d.db").is_some());
        for other in [
            "host.db",
            "host-20261222T042647Z-0a1b2c3d.db.json",
            "host-20261222T042647Z-0a1b2c3d-mine.db",
            "host-2026122éT42647Z-0a1b2c3d.db",
            "mine-20261222T042647Z-0a1b2c3d.db",
            "host-20261222T042647Z-before.db",
            "host-20261222-042647.db",
        ] {
            assert!(taken_at(other).is_none(), "{other}");
        }
    }

    /// The clock was ahead, or two are made in one second: the names of
    /// others say that they are newer.
    #[test]
    fn t330_the_backup_just_made_stays_whatever_its_name_says() {
        let (_t, p) = place();
        two_rows(&p);
        let keep = Keep {
            last: 1,
            days: 0,
            weeks: 0,
        };
        let d = data(&p, Use::Host);
        let ahead = d
            .sub(BACKUPS)
            .unwrap()
            .join("host-20991231T235959Z-0123abcd.db");
        let first = backup(&d, keep).unwrap();
        fs::copy(&first, &ahead).unwrap();
        fs::copy(note_of(&first), note_of(&ahead)).unwrap();
        for _ in 0..3 {
            let made = backup(&d, keep).unwrap();
            assert!(made.is_file() && note_of(&made).is_file());
            assert_eq!(list(&d).unwrap(), [made], "one, as asked");
        }
    }

    #[test]
    fn old_backups_thin_out_and_the_newest_always_stays() {
        // One an hour for 100 days.
        let all: Vec<(String, String)> = (0..2400i64)
            .rev()
            .map(|h| {
                let at = stamp((1_798_000_000 + h * 3600) * 1000);
                (format!("host-{at}-00000000.db"), at)
            })
            .collect();
        let all: Vec<(&str, &str)> = all.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let stay = staying(&all, Keep::default());
        assert!(stay.len() <= 30 && stay.len() >= 25, "{}", stay.len());
        assert!(all[..8].iter().all(|n| stay.contains(n.0)));
        let oldest = all.iter().rposition(|n| stay.contains(n.0)).unwrap();
        assert!((42 * 24..=56 * 24).contains(&oldest), "{oldest} hours back");
        assert_eq!(
            staying(
                &all,
                Keep {
                    last: 0,
                    days: 0,
                    weeks: 0
                }
            )
            .len(),
            1
        );
        assert_eq!(
            week("20261221T000000Z"),
            week("20261227T235959Z"),
            "Monday to Sunday"
        );
        assert_ne!(week("20261220T000000Z"), week("20261221T000000Z"));
    }
}
