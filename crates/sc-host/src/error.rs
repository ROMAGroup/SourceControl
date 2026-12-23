//! What can go wrong with the host's database, in words a person can act on.
//! No message holds a value from a query: only what was being done.

use rusqlite::ErrorCode;
use std::io;
use std::time::Duration;

/// A database or data directory problem.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// Too much is waiting. Nothing was done; try again after the pause.
    #[error("the host is busy; try again in {} ms", retry_after.as_millis())]
    Busy {
        /// How long to wait before the next try.
        retry_after: Duration,
    },
    /// The time limit passed while it still waited its turn. Nothing was done.
    #[error("no answer within the time limit; nothing was changed")]
    TooLate,
    /// It had started when the caller stopped waiting, or the disk failed
    /// while it was saved: a restart shows whether it is there.
    #[error("nobody knows yet whether the change was saved: ask again with the same request id")]
    Unsure,
    /// One statement ran longer than allowed and was stopped.
    #[error("{0} took too long and was stopped; nothing was changed")]
    TooSlow(&'static str),
    /// The disk, or the size set for the database, is full. Nothing was saved.
    #[error("no room left to save this; nothing was changed")]
    Full,
    /// The change could not be saved for a passing reason. Safe to repeat.
    #[error("not saved ({0}); nothing was changed, try again")]
    NotSaved(String),
    /// The database is closing or closed.
    #[error("the host is stopping")]
    Closed,
    /// The code of one operation failed; its change was dropped.
    #[error("{0} failed inside the host; nothing was changed")]
    Crashed(&'static str),
    /// A request id came back with a different request.
    #[error("this request id was already used for a different request")]
    Reused,
    /// The database is damaged, or a save failed half way. Nothing more is
    /// written to it.
    #[error(
        "the database is damaged ({0}): stop the host, and restore a backup if it does not start again"
    )]
    Damaged(String),
    /// A repository, or a file of a backup, is damaged or missing.
    #[error("{0}")]
    Broken(String),
    /// Written by a newer version.
    #[error(
        "the database has schema {found}, newer than this sc-host knows ({known}): update sc-host"
    )]
    Newer {
        /// Schema found.
        found: u32,
        /// Newest schema this build knows.
        known: u32,
    },
    /// Another host, or a restore, uses the data directory.
    #[error("{0}")]
    InUse(String),
    /// The data directory, a file in it or a setting is not safe to use.
    #[error("{0}")]
    Unsafe(String),
    /// Any other SQLite error: a mistake in our own SQL, or a broken rule
    /// (a value the tables do not allow).
    #[error("database: {0}")]
    Sql(rusqlite::Error),
    /// File error.
    #[error("{0}")]
    Io(#[from] io::Error),
}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> DbError {
        match e.sqlite_error_code() {
            Some(ErrorCode::DiskFull) => DbError::Full,
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => DbError::Busy {
                retry_after: Duration::from_millis(250),
            },
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => {
                DbError::Damaged("SQLite reports corruption".into())
            }
            Some(ErrorCode::SystemIoFailure) => DbError::NotSaved("the disk gave an error".into()),
            Some(ErrorCode::OperationInterrupted) => DbError::TooSlow("a statement"),
            _ => DbError::Sql(e),
        }
    }
}

impl DbError {
    /// The same reason for each of several operations dropped together.
    pub(crate) fn for_another(&self) -> DbError {
        match self {
            DbError::Full => DbError::Full,
            DbError::Closed => DbError::Closed,
            DbError::Unsure => DbError::Unsure,
            DbError::Damaged(w) => DbError::Damaged(w.clone()),
            DbError::Busy { retry_after } => DbError::Busy {
                retry_after: *retry_after,
            },
            _ => DbError::NotSaved("another change in the same save failed".into()),
        }
    }

    /// Whether the same call may work later without anything being repaired.
    pub fn passing(&self) -> bool {
        matches!(
            self,
            DbError::Busy { .. } | DbError::TooLate | DbError::NotSaved(_) | DbError::Closed
        )
    }
}
