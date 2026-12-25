//! Backups that can be trusted, and putting one back.

use sc_host::DbError;
use sc_host::backup::{self, BACKUPS, Keep};
use sc_host::db::{Db, Settings};
use sc_host::dir::{DataDir, RESTORING, Use};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const LONG: Duration = Duration::from_secs(30);

fn place() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let p = fs::canonicalize(t.path()).unwrap().join("data");
    (t, p)
}

/// [`DataDir::open`], patient: a program that another test starts holds this
/// one's locks for a moment, until it runs.
fn data(root: &Path, how: Use) -> DataDir {
    for _ in 0..10_000 {
        match DataDir::open(root, how) {
            Err(DbError::InUse(_)) => std::thread::sleep(Duration::from_millis(1)),
            other => return other.unwrap(),
        }
    }
    panic!("{} is in use", root.display());
}

fn host(p: &Path) -> (DataDir, Db) {
    let d = data(p, Use::Host);
    let db = Db::open(&d, Settings::default()).unwrap();
    db.write("tables", LONG, |tx| {
        tx.run(
            "CREATE TABLE IF NOT EXISTS t (x INTEGER PRIMARY KEY, y TEXT) STRICT",
            [],
        )
    })
    .unwrap();
    (d, db)
}

/// Two rows that belong together.
fn pair(db: &Db, x: i64) {
    db.write("pair", LONG, move |tx| {
        tx.run("INSERT INTO t VALUES (?1, 'one of two')", [2 * x])?;
        tx.run("INSERT INTO t VALUES (?1, 'two of two')", [2 * x + 1])
    })
    .unwrap();
}

type Row = (i64, Option<String>);

/// Every row, read by SQLite itself, not by the code under test.
fn rows(file: &Path) -> Vec<Row> {
    let c = rusqlite::Connection::open(file).unwrap();
    let mut s = c.prepare("SELECT x, y FROM t ORDER BY x").unwrap();
    s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn sc_host(data: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sc-host"))
        .arg("--data")
        .arg(data)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn t329_a_backup_made_under_load_is_one_moment_and_restores_row_by_row() {
    let (_t, p) = place();
    let (d, db) = host(&p);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let done = std::sync::atomic::AtomicI64::new(0);
    let made = std::thread::scope(|s| {
        s.spawn(|| {
            for x in 0.. {
                pair(&db, x);
                done.store(x, std::sync::atomic::Ordering::SeqCst);
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
            }
        });
        let made: Vec<PathBuf> = (0..4)
            .map(|_| {
                // More than there was at the last one, on a slow disk too.
                let had = done.load(std::sync::atomic::Ordering::SeqCst);
                let until = Instant::now() + LONG;
                while done.load(std::sync::atomic::Ordering::SeqCst) < had + 2 {
                    assert!(Instant::now() < until, "nothing is written");
                    std::thread::sleep(Duration::from_millis(5));
                }
                let beside = data(&p, Use::Beside);
                backup::backup(&beside, Keep::default()).unwrap()
            })
            .collect();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        made
    });
    let mut last = 0;
    for b in &made {
        let r = rows(b);
        assert_eq!(r.len() % 2, 0, "half of a write in {}", b.display());
        assert!(r.iter().enumerate().all(|(i, r)| r.0 == i as i64), "a gap");
        assert!(r.len() > last, "each later one has more");
        last = r.len();
    }
    db.close().unwrap();
    let now = rows(&p.join("host.db"));
    assert!(now.len() >= last);
    drop((db, d));

    let want = rows(&made[2]);
    let alone = data(&p, Use::Alone);
    let aside = backup::restore(&alone, &made[2], false).unwrap().replaced;
    drop(alone);
    assert_eq!(rows(&p.join("host.db")), want);
    assert_eq!(
        rows(&aside.join("host.db")),
        now,
        "the replaced one is kept"
    );
    let (_d, db) = host(&p);
    pair(&db, 1_000_000);
}

#[test]
fn t329_a_changed_backup_is_never_restored() {
    let (_t, p) = place();
    let (d, db) = host(&p);
    (0..50).for_each(|x| pair(&db, x));
    let b = backup::backup(&d, Keep::default()).unwrap();
    drop((db, d));
    backup::check(&b).unwrap();
    let good = fs::read(&b).unwrap();
    let text = good.windows(10).position(|w| w == b"one of two").unwrap();
    let before = rows(&p.join("host.db"));
    let mut edited = good.clone();
    edited[text] = b'O'; // sound for SQLite, but not what was backed up
    let note = PathBuf::from(format!("{}.json", b.display()));
    let good_note = fs::read(&note).unwrap();
    let forged = String::from_utf8(good_note.clone()).unwrap().replace(
        &*blake3::hash(&good).to_hex(),
        &blake3::hash(&edited).to_hex(),
    );
    let mut unseen = good.clone();
    unseen[80] = 1; // SQLite does not look at these bytes
    for (what, file, note_now) in [
        (
            "changed where SQLite is blind",
            unseen,
            Some(good_note.clone()),
        ),
        ("edited", edited.clone(), Some(good_note.clone())),
        (
            "cut short",
            good[..good.len() / 2].to_vec(),
            Some(good_note.clone()),
        ),
        ("without its note", good.clone(), None),
        (
            "edited, and its hash with it",
            edited,
            Some(forged.into_bytes()),
        ),
    ] {
        fs::write(&b, file).unwrap();
        match note_now {
            Some(n) => fs::write(&note, n).unwrap(),
            None => fs::remove_file(&note).unwrap(),
        }
        let alone = data(&p, Use::Alone);
        assert!(backup::restore(&alone, &b, false).is_err(), "{what}");
        drop(alone);
        assert_eq!(rows(&p.join("host.db")), before, "{what}");
    }
    let (_d, _db) = host(&p);
}

#[test]
fn t329_a_restore_that_stopped_half_way_keeps_the_host_from_starting_empty() {
    let (_t, p) = place();
    let (d, db) = host(&p);
    pair(&db, 1);
    let b = backup::backup(&d, Keep::default()).unwrap();
    drop((db, d));
    // As a kill between the two renames leaves it.
    fs::write(p.join(RESTORING), b"").unwrap();
    fs::rename(p.join("host.db"), p.join("moved.db")).unwrap();
    let e = DataDir::open(&p, Use::Host).unwrap_err().to_string();
    assert!(e.contains("restore"), "{e}");
    let alone = data(&p, Use::Alone);
    backup::restore(&alone, &b, false).unwrap();
    drop(alone);
    drop(host(&p));
    assert_eq!(rows(&p.join("host.db")).len(), 2);
}

#[test]
fn t330_leftovers_go_and_other_files_stay() {
    let (_t, p) = place();
    let (d, db) = host(&p);
    pair(&db, 1);
    let dir = p.join(BACKUPS);
    let keep = Keep {
        last: 2,
        days: 0,
        weeks: 0,
    };
    backup::backup(&d, keep).unwrap();
    let killed = [
        ".partial-host-20200101T000000Z-00000000.db",
        ".partial-host-20200101T000000Z-00000000.db-journal",
        "host-20200101T000000Z-00000000.db.json",
    ];
    let theirs = ["notes.txt", "host-before-the-move.db", "copy of host.db"];
    for f in killed.iter().chain(&theirs) {
        fs::write(dir.join(f), b"x").unwrap();
    }
    drop(DataDir::open(&dir.join(".rehearsal-0123"), Use::Host).unwrap());
    for _ in 0..3 {
        backup::backup(&d, keep).unwrap();
    }
    assert!(killed.iter().all(|f| !dir.join(f).exists()));
    assert!(theirs.iter().all(|f| dir.join(f).exists()));
    let left = backup::list(&d).unwrap();
    assert_eq!(left.len(), 2);
    for b in left {
        backup::check(&b).unwrap();
    }
    assert!(
        fs::read_dir(&dir).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".rehearsal")),
        "scratch copies go too"
    );
}

#[test]
fn t330_a_backup_killed_at_any_point_leaves_only_whole_ones() {
    let (_t, p) = place();
    let (d, db) = host(&p);
    db.write("fill", LONG, |tx| {
        tx.run(
            "INSERT INTO t (x, y) WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000)
             SELECT i, 'row ' || i || ' of a database that takes a moment to copy' FROM n",
            [],
        )
    })
    .unwrap();
    for round in 0..8u64 {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sc-host"))
            .arg("--data")
            .arg(&p)
            .args(["db", "backup"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(5 + round * 23));
        let _ = child.kill();
        child.wait().unwrap();
        for b in backup::list(&d).unwrap() {
            assert_eq!(rows(&b).len(), 20000, "round {round}");
            backup::read_note(&b).unwrap();
        }
    }
    backup::backup(&d, Keep::default()).unwrap();
    let partial = fs::read_dir(p.join(BACKUPS))
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".partial")
        })
        .count();
    assert_eq!(partial, 0);
}

#[test]
fn damage_is_found_and_said() {
    let (_t, p) = place();
    let (d, db) = host(&p);
    (0..2000).for_each(|x| pair(&db, x));
    drop((db, d));
    let ok = sc_host(&p, &["db", "check", "--json"]);
    assert_eq!(ok.status.code(), Some(0));
    let mut raw = fs::read(p.join("host.db")).unwrap();
    let page = raw.len() / 4096 - 3;
    raw[page * 4096..(page + 1) * 4096].fill(0xA5);
    fs::write(p.join("host.db"), raw).unwrap();
    let bad = sc_host(&p, &["db", "check"]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&bad.stdout),
        String::from_utf8_lossy(&bad.stderr)
    );
    assert_eq!(bad.status.code(), Some(1), "{said}");
    assert!(said.to_lowercase().contains("damaged"), "{said}");
    // Such a database is not backed up as if it were good.
    assert_eq!(sc_host(&p, &["db", "backup"]).status.code(), Some(1));
    let d = data(&p, Use::Beside);
    assert!(backup::list(&d).unwrap().is_empty());
}

#[test]
fn the_commands_answer_people_and_programs() {
    let (_t, p) = place();
    let gone = sc_host(&p, &["db", "status"]);
    assert_eq!(gone.status.code(), Some(2));
    assert!(!p.exists(), "asking makes nothing");
    let (d, db) = host(&p);
    pair(&db, 1);
    let made = sc_host(&p, &["--json", "db", "backup"]);
    let made: serde_json::Value = serde_json::from_slice(&made.stdout).unwrap();
    let file = made["backup"].as_str().unwrap();
    let live = sc_host(&p, &["db", "restore", file]);
    assert_eq!(live.status.code(), Some(2), "the host runs");
    assert_eq!(rows(&p.join("host.db")).len(), 2);
    let check = sc_host(&p, &["db", "restore", "--check", file]);
    assert_eq!(check.status.code(), Some(0), "also while it runs");
    let status = sc_host(&p, &["--json", "db", "status"]);
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["backups"], 1);
    drop((db, d));
    assert_eq!(sc_host(&p, &["db", "restore", file]).status.code(), Some(0));
}

#[test]
fn t330_never_two_backups_at_once() {
    let (_t, p) = place();
    let (d, _db) = host(&p);
    let dir = d.sub(BACKUPS).unwrap();
    let held = sc::lockfile::lock(&dir.join("backup.lock"), LONG).unwrap();
    let second = |wait: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sc-host"));
        c.arg("--data").arg(&p).args(["db", "backup"]);
        c.env("SC_LOCK_WAIT", wait).stderr(Stdio::piped());
        c.stdout(Stdio::null()).spawn().unwrap()
    };
    let refused = second("0").wait_with_output().unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("another backup"));
    // It waits for one that is about to end. A host that was started again
    // while its last backup was ending gave up, for an hour.
    let mut waits = second("600");
    std::thread::sleep(Duration::from_millis(500));
    assert!(waits.try_wait().unwrap().is_none(), "it waits");
    assert_eq!(backup::list(&d).unwrap().len(), 0, "and made none");
    drop(held);
    assert!(waits.wait().unwrap().success());
    assert_eq!(backup::list(&d).unwrap().len(), 1);
    backup::backup(&d, Keep::default()).unwrap();
}
