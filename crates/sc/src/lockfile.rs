//! The one way SourceControl locks shared state: an OS lock on a file that
//! is never deleted. Used by the repository (`.sc/lock`), the vault
//! (`<vault>.lock`, next to the vault) and a pull from GitHub
//! (`.sc/local/github.lock`). Design: docs/design.md ("Lock").
//!
//! - The OS drops the lock when its holder exits or crashes, so a stopped
//!   command can never leave anything locked.
//! - The file is never deleted: deleting it would let two commands lock two
//!   different files under one name.
//! - The file is opened read-only: a lock needs no write access, so people
//!   sharing a directory can all lock it whoever created the file.
//! - A second command waits, polling with a growing jittered pause (1 to
//!   25 ms) so many waiters do not wake in lockstep, for up to
//!   `SC_LOCK_WAIT` seconds (default 60). A value that is not whole seconds
//!   is an error, never a silent default (RV-11).
//! - The lock path must be a plain file: a symlink, directory or FIFO
//!   there is refused, and the file is created with `create_new`, which
//!   never follows a dangling symlink (RV-6 to RV-8). On Unix, after
//!   locking, the file is checked to still be the one at the path, so a
//!   lock file deleted while held cannot give a second holder (RV-9).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Seconds to wait when `SC_LOCK_WAIT` is unset or unreadable.
pub const DEFAULT_WAIT_SECS: u64 = 60;

/// How long to wait for a lock: `SC_LOCK_WAIT` seconds, else 60. A value
/// that is not a whole number of seconds is an error.
pub fn wait() -> io::Result<Duration> {
    match std::env::var("SC_LOCK_WAIT") {
        Err(_) => Ok(Duration::from_secs(DEFAULT_WAIT_SECS)),
        Ok(s) => s
            .trim()
            .parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("SC_LOCK_WAIT must be whole seconds (like 60), not {s:?}"),
                )
            }),
    }
}

/// A held lock. Dropping it releases the lock; the file stays.
#[derive(Debug)]
pub struct Held(File);

impl Held {
    /// Has the programs that are started from now on hold it too, so when this
    /// one is killed it is locked until the last of them ended. Dropping it
    /// releases it for all of them. On Windows a lock is not passed on: there a
    /// job object ends them ([`crate::running::hold`]).
    pub fn with_children(self) -> io::Result<Held> {
        #[cfg(unix)]
        rustix::io::fcntl_setfd(&self.0, rustix::io::FdFlags::empty())?;
        Ok(self)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Opens `path` for locking, creating it if missing. Anything but a plain
/// file at the path is refused before it is opened (a FIFO would block the
/// open forever; a symlink could point anywhere).
fn open(path: &Path) -> io::Result<File> {
    let not_plain = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} must be a plain file; something else is there (a link, directory or pipe). Remove it if no sc command is running",
                path.display()
            ),
        )
    };
    match fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => return Err(not_plain()),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match OpenOptions::new().write(true).create_new(true).open(path) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            if !fs::symlink_metadata(path)?.file_type().is_file() {
                return Err(not_plain());
            }
        }
        Err(e) => return Err(e),
    }
    File::open(path)
}

/// Whether the locked file is still the one at `path` (not deleted or
/// replaced meanwhile). Only Unix can tell; elsewhere it is assumed.
fn still_there(f: &File, path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let held = f.metadata()?;
        Ok(match fs::symlink_metadata(path) {
            Ok(now) => {
                now.file_type().is_file() && now.dev() == held.dev() && now.ino() == held.ino()
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (f, path);
        Ok(true)
    }
}

/// Locks `path`, waiting up to `max`. `Ok(None)` means another holder kept
/// it for the whole wait. A wait too long to represent waits without limit.
pub fn lock(path: &Path, max: Duration) -> io::Result<Option<Held>> {
    let mut f = open(path)?;
    let deadline = Instant::now().checked_add(max);
    let mut pause_us: u64 = 1_000;
    loop {
        match f.try_lock() {
            Ok(()) if still_there(&f, path)? => return Ok(Some(Held(f))),
            Ok(()) => {
                // Locked a file that was deleted or replaced: let it go
                // and lock whatever is at the path now.
                let _ = f.unlock();
                f = open(path)?;
                continue;
            }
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

    /// A waiter that opened the lock file before it was deleted must not
    /// end up holding that deleted file while someone else locks the new
    /// one at the path (RV-9). (A holder whose file is deleted under it
    /// cannot notice; deleting a held lock is like editing `.sc` by hand.)
    #[cfg(unix)]
    #[test]
    fn a_waiter_never_locks_a_deleted_lock_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock");
        let first = lock(&p, Duration::ZERO).unwrap().unwrap();
        let p2 = p.clone();
        let waiter =
            std::thread::spawn(move || lock(&p2, Duration::from_secs(5)).unwrap().unwrap());
        std::thread::sleep(Duration::from_millis(100)); // the waiter has the old file open
        fs::remove_file(&p).unwrap();
        drop(first);
        let held = waiter.join().unwrap();
        assert!(
            still_there(&held.0, &p).unwrap(),
            "waiter holds a deleted file"
        );
        assert!(
            lock(&p, Duration::ZERO).unwrap().is_none(),
            "and it excludes others"
        );
    }

    #[cfg(unix)]
    #[test]
    fn links_directories_and_pipes_at_the_lock_path_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(d.path().join("elsewhere"), &link).unwrap();
        assert!(lock(&link, Duration::ZERO).is_err());
        assert!(!d.path().join("elsewhere").exists(), "followed the link");
        let dir = d.path().join("dir");
        fs::create_dir(&dir).unwrap();
        assert!(lock(&dir, Duration::ZERO).is_err());
    }

    #[test]
    fn a_wait_too_long_to_represent_does_not_panic() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock");
        assert!(lock(&p, Duration::MAX).unwrap().is_some());
    }
}
