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
const PARTIAL: &str = ".partial-";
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

fn note_of(backup: &Path) -> PathBuf {
    beside(backup, ".json")
}

fn room_for(dir: &Path, bytes: u64) -> Result<()> {
    if free_space(dir)? < bytes.saturating_add(SPARE) {
        return Err(DbError::Full);
    }
    Ok(())
}

/// Backups run one at a time, also from two programs; holding this means any
/// partial file is left over from a run that was killed.
fn only_one(dir: &Path) -> Result<sc::lockfile::Held> {
    let p = dir.join("backup.lock");
    match dir::new_private_file(&p) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
        _ => {}
    }
    sc::lockfile::lock(&p, Duration::ZERO)?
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
    thin_out(&dir, keep)?;
    Ok(made)
}

/// The copy made before the tables change.
pub(crate) fn before_update(d: &DataDir, c: &Connection, from: u32, steps: &[Step]) -> Result<()> {
    copy(c, &d.sub(BACKUPS)?, "update", &steps[..from as usize])?;
    Ok(())
}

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
fn staying<'a>(names: &[(&'a str, &str)], keep: Keep) -> BTreeSet<&'a str> {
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

fn thin_out(dir: &Path, keep: Keep) -> Result<()> {
    let _one = only_one(dir)?;
    let mut names: Vec<String> = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        if e.file_type()?.is_file() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    for kind in ["host", "update"] {
        let mut ours: Vec<(&str, &str)> = names
            .iter()
            .filter_map(|n| Some((n.as_str(), taken_at(n).filter(|t| t.0 == kind)?.1)))
            .collect();
        ours.sort_by(|a, b| (b.1, b.0).cmp(&(a.1, a.0)));
        // Copies made before an update are few; the last three stay.
        let keep = if kind == "update" {
            Keep {
                last: 3,
                days: 0,
                weeks: 0,
            }
        } else {
            keep
        };
        let stay = staying(&ours, keep);
        for (name, _) in ours.iter().filter(|(n, _)| !stay.contains(n)) {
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

/// A new directory for files that are put aside.
fn new_aside(d: &DataDir) -> Result<PathBuf> {
    let mut rnd = [0u8; 4];
    getrandom::fill(&mut rnd).map_err(|_| io::Error::other("random failed"))?;
    d.sub(&format!(
        "replaced-{}-{}",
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
}

/// Puts `backup` in place of the database in `d` (opened [`Use::Alone`]).
/// Rights taken away since the backup stay taken away; without the present
/// database nobody can tell which those are, so all tokens end unless
/// `keep_tokens`.
pub fn restore(d: &DataDir, backup: &Path, keep_tokens: bool) -> Result<Restored> {
    // Sure that it can be used before anything is moved.
    let note = check(backup)?;
    room_for(d.root(), note.bytes)?;
    let marker = d.root().join(RESTORING);
    if dir::plain_file(&marker)?.is_none() {
        write_new(
            &marker,
            b"A restore moves files here. If it stopped, run it again.\n",
        )?;
        sync_dir(d.root())?;
    }
    let incoming = d.root().join(".restore.db");
    let _ = fs::remove_file(&incoming);
    copy_file(backup, &incoming)?;
    if hash_file(&incoming)? != (note.bytes, note.blake3.clone()) {
        return Err(DbError::NotSaved("the copy differs from the backup".into()));
    }
    let tokens = make_current(d, &incoming, backup, keep_tokens)?;
    let aside = new_aside(d)?;
    for part in PARTS {
        let p = beside(&d.db(), part);
        if dir::plain_file(&p)?.is_some() {
            fs::rename(&p, beside(&aside.join(dir::DB_FILE), part))?;
        }
    }
    sync_dir(&aside)?;
    sync_dir(d.root())?;
    fs::rename(&incoming, d.db())?;
    sync_dir(d.root())?;
    fs::remove_file(&marker)?;
    sync_dir(d.root())?;
    Ok(Restored {
        replaced: aside,
        tokens,
    })
}

/// Updates the incoming database to today's tables and rights, before it
/// takes its place, and writes the restore into its record.
fn make_current(d: &DataDir, incoming: &Path, backup: &Path, keep_tokens: bool) -> Result<u64> {
    let mut new = connect(incoming, true)?;
    let from = schema::version(&new, STEPS)?;
    schema::migrate(&mut new, from, STEPS)?;
    let present = d.db();
    let readable = dir::plain_file(&present)?.is_some()
        && connect(&present, true).is_ok_and(|c| {
            schema::version(&c, STEPS).is_ok_and(|v| v as usize == STEPS.len())
                && problems(&c, true).is_ok_and(|p| p.is_empty())
        });
    let tokens = accounts::carry_over(&new, readable.then_some(&*present), keep_tokens)?;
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
    Ok(tokens)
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
