//! The tables, as numbered steps that are applied once and never edited.

use crate::error::DbError;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

/// Marks a file as this host's database ("SCH1"), so that another program's
/// SQLite file is refused, not filled with our tables.
pub(crate) const APPLICATION_ID: i32 = 0x5343_4831;

/// One step. `sql` is a file in `migrations/`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Step {
    pub name: &'static str,
    pub sql: &'static str,
}

/// Every step, oldest first. Add at the end; never change one that shipped:
/// a database that ran the old text refuses to open with another.
pub(crate) const STEPS: &[Step] = &[
    Step {
        name: "base",
        sql: include_str!("migrations/0001_base.sql"),
    },
    Step {
        name: "people",
        sql: include_str!("migrations/0002_people.sql"),
    },
    Step {
        name: "jobs",
        sql: include_str!("migrations/0003_jobs.sql"),
    },
    Step {
        name: "server",
        sql: include_str!("migrations/0004_server.sql"),
    },
    Step {
        name: "uploads",
        sql: include_str!("migrations/0005_uploads.sql"),
    },
    Step {
        name: "invites",
        sql: include_str!("migrations/0006_invites.sql"),
    },
    Step {
        name: "lines",
        sql: include_str!("migrations/0007_lines.sql"),
    },
    Step {
        name: "forget",
        sql: include_str!("migrations/0008_forget.sql"),
    },
    Step {
        name: "runs",
        sql: include_str!("migrations/0009_runs.sql"),
    },
    Step {
        name: "notes",
        sql: include_str!("migrations/0010_notes.sql"),
    },
];

/// What identifies a step's text, whatever line endings a checkout gave it.
fn checksum(sql: &str) -> [u8; 32] {
    *blake3::hash(sql.replace("\r\n", "\n").as_bytes()).as_bytes()
}

/// Which steps a database has had. 0 for a new one. Refuses a database that
/// is not ours, is newer, or was made by steps with another text.
pub(crate) fn version(conn: &Connection, steps: &[Step]) -> Result<u32, DbError> {
    let id: i32 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    let tables: i64 = conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
    if tables == 0 && id == 0 {
        return Ok(0);
    }
    if id != APPLICATION_ID {
        return Err(DbError::Unsafe(
            "this file is another program's database, not sc-host's".into(),
        ));
    }
    let known = u32::try_from(steps.len()).unwrap_or(u32::MAX);
    let found: u32 = conn.query_row(
        "SELECT coalesce(max(version), 0) FROM migrations",
        [],
        |r| r.get(0),
    )?;
    if found > known {
        return Err(DbError::Newer { found, known });
    }
    for (i, s) in steps.iter().take(found as usize).enumerate() {
        let have: Option<Vec<u8>> = conn
            .query_row(
                "SELECT checksum FROM migrations WHERE version = ?1",
                [i + 1],
                |r| r.get(0),
            )
            .optional()?;
        if have.as_deref() != Some(&checksum(s.sql)[..]) {
            return Err(DbError::Unsafe(format!(
                "step {} ({}) of the database was made by another text than this sc-host has: use the build that made it, or restore a backup",
                i + 1,
                s.name
            )));
        }
    }
    Ok(found)
}

/// Applies the steps after `from`, each in a transaction of its own: a crash
/// leaves the database at a whole step.
pub(crate) fn migrate(conn: &mut Connection, from: u32, steps: &[Step]) -> Result<(), DbError> {
    for (i, s) in steps.iter().enumerate().skip(from as usize) {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if i == 0 {
            tx.execute_batch(&format!(
                "PRAGMA application_id = {APPLICATION_ID};
                 CREATE TABLE migrations (
                     version  INTEGER NOT NULL PRIMARY KEY,
                     name     TEXT    NOT NULL,
                     checksum BLOB    NOT NULL,
                     at       INTEGER NOT NULL
                 ) STRICT;"
            ))?;
        }
        tx.execute_batch(s.sql)?;
        let broken: Option<String> = tx
            .query_row("PRAGMA foreign_key_check", [], |r| r.get(0))
            .optional()?;
        if let Some(table) = broken {
            return Err(DbError::Unsafe(format!(
                "step {} ({}) would leave {table} pointing at missing rows; nothing was changed",
                i + 1,
                s.name
            )));
        }
        tx.execute(
            "INSERT INTO migrations (version, name, checksum, at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![i + 1, s.name, &checksum(s.sql)[..], crate::clock::now_ms()],
        )?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &[Step] = &[
        Step {
            name: "a",
            sql: "CREATE TABLE a (x INTEGER PRIMARY KEY) STRICT;",
        },
        Step {
            name: "b",
            sql: "CREATE TABLE b (x INTEGER NOT NULL REFERENCES a (x)) STRICT;",
        },
    ];

    fn at(steps: &[Step]) -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        c.pragma_update(None, "foreign_keys", true).unwrap();
        migrate(&mut c, 0, steps).unwrap();
        c
    }

    #[test]
    fn steps_run_once_and_in_order() {
        let mut c = at(&TWO[..1]);
        assert_eq!(version(&c, TWO).unwrap(), 1);
        migrate(&mut c, 1, TWO).unwrap();
        assert_eq!(version(&c, TWO).unwrap(), 2);
    }

    #[test]
    fn t320_a_newer_changed_or_foreign_database_is_refused() {
        let c = at(TWO);
        assert!(matches!(
            version(&c, &TWO[..1]),
            Err(DbError::Newer { found: 2, known: 1 })
        ));
        let edited = [
            TWO[0],
            Step {
                name: "b",
                sql: "CREATE TABLE b (y INTEGER) STRICT;",
            },
        ];
        assert!(
            version(&c, &edited)
                .unwrap_err()
                .to_string()
                .contains("another text")
        );
        let windows = [Step {
            name: "a",
            sql: "CREATE TABLE a (\r\n x INTEGER) STRICT;",
        }];
        let unix = [Step {
            name: "a",
            sql: "CREATE TABLE a (\n x INTEGER) STRICT;",
        }];
        assert_eq!(version(&at(&windows), &unix).unwrap(), 1, "line endings");

        let other = Connection::open_in_memory().unwrap();
        other.execute_batch("CREATE TABLE notes (x)").unwrap();
        assert!(version(&other, TWO).is_err(), "someone else's file");
    }

    #[test]
    fn t320_a_step_that_fails_changes_nothing() {
        for broken in [
            "CREATE TABLE c (x INTEGER) STRICT; CREATE TABLE a (x INTEGER) STRICT;",
            "CREATE TABLE c (x INTEGER) STRICT; PRAGMA defer_foreign_keys = 1; INSERT INTO b VALUES (7);",
        ] {
            let mut c = at(TWO);
            let three = [
                TWO[0],
                TWO[1],
                Step {
                    name: "c",
                    sql: broken,
                },
            ];
            assert!(migrate(&mut c, 2, &three).is_err());
            assert_eq!(version(&c, TWO).unwrap(), 2);
            let left: i64 = c
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name = 'c'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(left, 0, "half a step stayed");
        }
    }

    /// T366: tokens from before begin a line each, with their own length, and
    /// nothing moves one to another line afterwards.
    #[test]
    fn t366_tokens_from_before_there_were_lines_get_one_each() {
        let mut c = at(&STEPS[..6]);
        c.execute_batch(
            "INSERT INTO accounts (id, kind, name, max_bytes, created) VALUES (1, 'person', 'ada', 0, 1);
             INSERT INTO tokens (id, account, hash, label, limited, created, expires, invite, born) VALUES
                 (3, 1, randomblob(32), '', 0, 100, 900, 1, 0),
                 (4, 1, randomblob(32), '', 0, 100, 700, 0, 0),
                 (9, 1, randomblob(32), '', 0, 500, 900, 0, 100);
             UPDATE tokens SET revoked = 5 WHERE id = 3;",
        )
        .unwrap();
        migrate(&mut c, 6, STEPS).unwrap();
        let mut q = c
            .prepare("SELECT id, line, life, after FROM tokens ORDER BY id")
            .unwrap();
        type Row = (i64, i64, i64, Option<i64>);
        let all: Vec<Row> = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(all, [(3, 3, 0, None), (4, 4, 600, None), (9, 9, 400, None)]);
        for set in ["line = 3", "life = 601", "after = 3"] {
            let sql = format!("UPDATE tokens SET {set} WHERE id = 4");
            assert!(c.execute(&sql, []).is_err(), "{set}");
        }
    }

    /// T366, T395: whatever a bug in our code asks for, no token changes its
    /// line, one that works is not removed, and what says that one was
    /// replaced goes only with the one it names.
    #[test]
    fn t366_the_database_keeps_each_token_in_its_line() {
        let c = at(STEPS);
        c.execute_batch(
            "INSERT INTO accounts (id, kind, name, max_bytes, created) VALUES (1, 'person', 'ada', 0, 1);
             INSERT INTO tokens (id, account, hash, label, limited, created, expires, line, life, after) VALUES
                 (3, 1, randomblob(32), '', 0, 100, 900, 0, 800, NULL),
                 (4, 1, randomblob(32), '', 0, 100, 900, 4, 800, NULL),
                 (5, 1, randomblob(32), '', 0, 100, 900, 5, 800, 4),
                 (6, 1, randomblob(32), '', 0, 100, 900, 4, 800, 4);
             UPDATE tokens SET line = 3 WHERE id = 3;",
        )
        .unwrap();
        for sql in [
            "UPDATE tokens SET line = 3 WHERE id = 4",
            "UPDATE tokens SET line = 0 WHERE id = 4",
            "UPDATE tokens SET life = 801 WHERE id = 4",
            "UPDATE tokens SET after = 3 WHERE id = 4",
            "UPDATE tokens SET after = 3 WHERE id = 5",
            "UPDATE tokens SET after = NULL WHERE id = 5",
            "DELETE FROM tokens WHERE id = 4",
        ] {
            assert!(c.execute(sql, []).is_err(), "{sql}");
        }
        c.execute_batch(
            "UPDATE tokens SET revoked = 200 WHERE id = 4; DELETE FROM tokens WHERE id = 4;",
        )
        .unwrap();
        let mut q = c.prepare("SELECT id, after FROM tokens").unwrap();
        let all: Vec<(i64, Option<i64>)> = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(all, [(3, None), (5, None), (6, None)]);
    }

    /// `COMMIT` inside a step would end its transaction early.
    #[test]
    fn no_step_handles_transactions_itself() {
        for s in STEPS {
            for l in s.sql.lines().map(|l| l.trim().to_uppercase()) {
                assert!(
                    ![
                        "COMMIT",
                        "ROLLBACK",
                        "SAVEPOINT",
                        "BEGIN;",
                        "BEGIN IMMEDIATE",
                        "PRAGMA"
                    ]
                    .iter()
                    .any(|w| l.starts_with(w)),
                    "{}: {l}",
                    s.name
                );
            }
        }
    }
}
