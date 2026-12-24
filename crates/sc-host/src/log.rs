//! Whether the write-ahead log still holds every change that was answered.
//!
//! SQLite reads a log up to the first place that does not fit and takes the
//! rest for a save the power cut off. That is right for the last save, which
//! nobody was told about, and silent loss for any before it. So the log is
//! looked at before SQLite opens it. The format: sqlite.org/walformat.html.

use crate::dir::beside;
use crate::error::DbError;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

/// `PRAGMA user_version` while a host may have changes in the log only. It is
/// in the database file itself, so the file tells when its log is missing.
pub(crate) const IN_USE: i32 = 1;

const HEADER: usize = 32;
const FRAME: usize = 24;

fn be(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Goes on with a checksum of the log over `data`, whose length is a
/// multiple of 8.
fn sum((mut a, mut b): (u32, u32), data: &[u8], word: fn([u8; 4]) -> u32) -> (u32, u32) {
    for w in data.as_chunks::<8>().0 {
        a = a
            .wrapping_add(word([w[0], w[1], w[2], w[3]]))
            .wrapping_add(b);
        b = b
            .wrapping_add(word([w[4], w[5], w[6], w[7]]))
            .wrapping_add(a);
    }
    (a, b)
}

/// Fills `buf`, or says that the file ends before.
fn fill(f: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    match f.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

fn open(p: &Path) -> io::Result<Option<File>> {
    match File::open(p) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// How many pages of the log with this `salt` were saved, by the index beside
/// it. The index names them only after they were flushed, so they must be
/// there. `None` if it is of another log or not whole, as after a power cut.
fn promised(db: &Path, salt: &[u8]) -> io::Result<Option<u32>> {
    let mut b = [0u8; 96];
    let Some(mut f) = open(&beside(db, "-shm"))? else {
        return Ok(None);
    };
    if !fill(&mut f, &mut b)? {
        return Ok(None);
    }
    // In this machine's byte order.
    let at = |i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let whole = b[..48] == b[48..]
        && b[12] == 1
        && &b[32..40] == salt
        && sum((0, 0), &b[..40], u32::from_ne_bytes) == (at(40), at(44));
    Ok(whole.then(|| at(16)))
}

/// Refuses the database `db`, which nobody has open, if its log lost changes.
pub(crate) fn check(db: &Path) -> Result<(), DbError> {
    match lost(db)? {
        None => Ok(()),
        Some(what) => Err(DbError::Damaged(format!(
            "{what}; `sc-host db accept-loss` goes on without them"
        ))),
    }
}

/// What is missing from the log of the database `db`, which nobody has open.
/// `None`: every change that was answered is there.
pub(crate) fn lost(db: &Path) -> io::Result<Option<&'static str>> {
    let Some(f) = open(&beside(db, "-wal"))? else {
        let mut b = [0u8; 100];
        let in_use = match open(db)? {
            Some(mut f) => fill(&mut f, &mut b)? && be(&b, 60) == IN_USE as u32,
            None => false,
        };
        return Ok(in_use.then_some("the log with its last changes, host.db-wal, is gone"));
    };
    let damaged = Some("the log with its last changes, host.db-wal, is damaged");
    let long = f.metadata()?.len() > HEADER as u64;
    let mut f = BufReader::with_capacity(1 << 20, f);
    let mut h = [0u8; HEADER];
    if !fill(&mut f, &mut h)? {
        return Ok(None);
    }
    let word = if h[3] & 1 == 1 {
        u32::from_be_bytes
    } else {
        u32::from_le_bytes
    };
    let page = be(&h, 8) as usize;
    let mut before = (be(&h, 24), be(&h, 28));
    if be(&h, 0) & !1 != 0x377f_0682
        || !(512..=65536).contains(&page)
        || !page.is_power_of_two()
        || sum((0, 0), &h[..24], word) != before
    {
        // It is flushed before anything is put behind it.
        return Ok(damaged.filter(|_| long));
    }
    let salt = &h[16..24];
    let mut frame = vec![0u8; FRAME + page];
    let (mut n, mut saved, mut fits, mut ended) = (0u32, 0u32, true, false);
    while fill(&mut f, &mut frame)? {
        n += 1;
        let ours = &frame[8..16] == salt;
        let have = (be(&frame, 16), be(&frame, 20));
        let follows = ours && sum(sum(before, &frame[..8], word), &frame[FRAME..], word) == have;
        if !fits && follows && ended {
            // A save began right after the end of one that no longer fits.
            // It could only begin once that one was on the disk.
            return Ok(damaged);
        }
        fits &= follows;
        ended = ours && be(&frame, 4) != 0;
        if fits && ended {
            saved = n;
        }
        before = have;
    }
    Ok(damaged.filter(|_| matches!(promised(db, salt), Ok(Some(p)) if p > saved)))
}
