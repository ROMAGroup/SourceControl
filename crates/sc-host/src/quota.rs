//! Room on the disk: how much each repository and person may use, and how
//! much always stays free so that the database can be saved.

use crate::clock::now_ms;
use crate::db::Tx;
use crate::error::DbError;
use std::time::Duration;

/// Why there is no room.
#[derive(Debug, thiserror::Error)]
pub enum NoRoom {
    /// Database trouble.
    #[error(transparent)]
    Db(#[from] DbError),
    /// The repository is at its limit.
    #[error(
        "this repository has {left} bytes left and this needs {need}: ask who runs the host for more"
    )]
    Repository {
        /// Bytes left.
        left: u64,
        /// Bytes asked for.
        need: u64,
    },
    /// The person is.
    #[error(
        "you have {left} bytes left on this host and this needs {need}: ask who runs it for more"
    )]
    Person {
        /// Bytes left.
        left: u64,
        /// Bytes asked for.
        need: u64,
    },
    /// The disk is nearly full.
    #[error("the host's disk is nearly full, so it takes no new files: tell who runs it")]
    Disk,
}

/// The longest a promise stands. One that ends later than that was made while
/// the machine's clock was ahead, and is over.
pub const LONGEST: Duration = Duration::from_secs(24 * 3600);

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX / 2)
}

/// Promises `bytes` of room for `life` ([`LONGEST`] at most). `free` is what the disk has now and
/// `floor` what must stay free. All promises that still stand count, so many
/// uploads at once cannot together take what each alone could.
pub fn hold(
    tx: &Tx<'_>,
    (repository, person): (i64, i64),
    bytes: u64,
    (free, floor): (u64, u64),
    life: Duration,
) -> Result<i64, NoRoom> {
    let now = now_ms();
    tx.run(
        "DELETE FROM holds WHERE until <= ?1 OR until > ?2",
        [now, now + ms(LONGEST)],
    )?;
    let sum = |sql: &str, id: i64| -> Result<(u64, u64), DbError> {
        tx.one(sql, [id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .ok_or(DbError::Crashed("a limit of something that is gone"))
    };
    let (max, used) = sum(
        "SELECT max_bytes, used_bytes + (SELECT coalesce(sum(bytes), 0) FROM holds WHERE repository = r.id)
         FROM repositories AS r WHERE id = ?1",
        repository,
    )?;
    let left = max.saturating_sub(used);
    if bytes > left {
        return Err(NoRoom::Repository { left, need: bytes });
    }
    let (max, used) = sum(
        "SELECT max_bytes, used_bytes + (SELECT coalesce(sum(bytes), 0) FROM holds WHERE person = a.id)
         FROM accounts AS a WHERE id = ?1",
        person,
    )?;
    let left = max.saturating_sub(used);
    if bytes > left {
        return Err(NoRoom::Person { left, need: bytes });
    }
    let promised: u64 = tx
        .one("SELECT coalesce(sum(bytes), 0) FROM holds", [], |r| {
            r.get(0)
        })?
        .unwrap_or(0);
    if free < floor.saturating_add(promised).saturating_add(bytes) {
        return Err(NoRoom::Disk);
    }
    tx.run(
        "INSERT INTO holds (repository, person, bytes, until) VALUES (?1, ?2, ?3, ?4)",
        (repository, person, bytes, now + ms(life.min(LONGEST))),
    )?;
    Ok(tx.last_id())
}

/// Ends a promise: `used` bytes really stay (0 when nothing does). Counted
/// also when the promise ran out meanwhile, since the bytes are there.
pub fn settle(
    tx: &Tx<'_>,
    hold: i64,
    (repository, person): (i64, i64),
    used: u64,
) -> Result<(), DbError> {
    tx.run("DELETE FROM holds WHERE id = ?1", [hold])?;
    tx.run(
        "UPDATE repositories SET used_bytes = used_bytes + ?2 WHERE id = ?1",
        (repository, used),
    )?;
    tx.run(
        "UPDATE accounts SET used_bytes = used_bytes + ?2 WHERE id = ?1",
        (person, used),
    )?;
    Ok(())
}
