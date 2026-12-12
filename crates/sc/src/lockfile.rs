//! The one way SourceControl locks shared state: an OS lock on a file that
//! is never deleted. Used by the repository (`.sc/lock`) and the vault
//! (`index.lock`). Design: docs/design.md ("Lock").
//!
//! - The OS drops the lock when its holder exits or crashes, so a stopped
//!   command can never leave anything locked.
//! - The file is never deleted: deleting it would let two commands lock two
//!   different files under one name.
//! - The file is opened read-only: a lock needs no write access, so people
//!   sharing a directory can all lock it whoever created the file.
//! - A second command waits, polling with a growing jittered pause (1 to
//!   25 ms) so many waiters do not wake in lockstep, for up to
//!   `SC_LOCK_WAIT` seconds (default 60).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Seconds to wait when `SC_LOCK_WAIT` is unset or unreadable.
pub const DEFAULT_WAIT_SECS: u64 = 60;

/// How long to wait for a lock: `SC_LOCK_WAIT` seconds, else 60.
pub fn wait() -> Duration {
    let secs = std::env::var("SC_LOCK_WAIT")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_WAIT_SECS);
    Duration::from_secs(secs)
}

/// A held lock. Dropping it releases the lock; the file stays.
#[derive(Debug)]
pub struct Held(File);

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Opens `path` for locking, creating it if missing.
fn open(path: &Path) -> io::Result<File> {
    match File::open(path) {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)?;
            File::open(path)
        }
        Err(e) => Err(e),
    }
}

/// Locks `path`, waiting up to `max`. `Ok(None)` means another holder kept
/// it for the whole wait. A wait too long to represent waits without limit.
pub fn lock(path: &Path, max: Duration) -> io::Result<Option<Held>> {
    let f = open(path)?;
    let deadline = Instant::now().checked_add(max);
    let mut pause_us: u64 = 1_000;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(Some(Held(f))),
            Err(fs::TryLockError::WouldBlock) => {}
            Err(fs::TryLockError::Error(e)) => return Err(e),
        }
        let now = Instant::now();
        if deadline.is_some_and(|d| now >= d) {
            return Ok(None);
        }
        // Jitter from the clock and this thread's stack is enough: it only
        // spreads wake-ups, it guards nothing.
        let clock = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let here = &pause_us as *const u64 as usize as u64;
        let jitter = (u64::from(clock) ^ here ^ u64::from(std::process::id())) % pause_us;
        let mut nap = Duration::from_micros(pause_us / 2 + jitter / 2);
        if let Some(d) = deadline {
            nap = nap.min(d - now);
        }
        std::thread::sleep(nap);
        pause_us = (pause_us * 2).min(25_000);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_holder_waits_then_gets_it() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock");
        let first = lock(&p, Duration::from_secs(5)).unwrap().unwrap();
        assert!(lock(&p, Duration::ZERO).unwrap().is_none(), "held");
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            drop(first);
        });
        let t0 = Instant::now();
        assert!(lock(&p, Duration::from_secs(5)).unwrap().is_some());
        assert!(t0.elapsed() >= Duration::from_millis(100));
        t.join().unwrap();
        assert!(p.exists(), "the file stays");
    }

    #[test]
    fn a_wait_too_long_to_represent_does_not_panic() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock");
        assert!(lock(&p, Duration::MAX).unwrap().is_some());
    }
}
