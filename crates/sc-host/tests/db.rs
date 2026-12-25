//! The database: nothing half done, nothing lost once answered, nothing
//! without a limit.

use sc_host::db::{Db, Settings, Tx, View};
use sc_host::dir::{DataDir, Use};
use sc_host::{DbError, clock};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

const LONG: Duration = Duration::from_secs(30);

struct Host {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

/// [`DataDir::open`], patient: a program that another test starts holds this
/// one's locks for a moment, until it runs.
fn data(root: &Path, how: Use) -> DataDir {
    let until = Instant::now() + LONG;
    loop {
        match DataDir::open(root, how) {
            Err(DbError::InUse(_)) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(1));
            }
            other => return other.unwrap(),
        }
    }
}

impl Host {
    fn new() -> Host {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap().join("data");
        Host { _tmp: tmp, root }
    }

    fn open(&self, set: Settings) -> (DataDir, Db) {
        let d = data(&self.root, Use::Host);
        let db = Db::open(&d, set).unwrap();
        db.write("make test table", LONG, |tx| {
            tx.run(
                "CREATE TABLE IF NOT EXISTS t (x INTEGER PRIMARY KEY, y BLOB) STRICT",
                [],
            )
        })
        .unwrap();
        (d, db)
    }
}

fn add(db: &Db, x: i64) -> Result<usize, DbError> {
    db.write("add", LONG, move |tx| {
        tx.run("INSERT INTO t (x) VALUES (?1)", [x])
    })
}

fn all(v: &View<'_>) -> Result<Vec<i64>, DbError> {
    v.all("SELECT x FROM t ORDER BY x", [], |r| r.get(0))
}

/// Keeps the writer busy until told to go on.
fn block(db: &Arc<Db>) -> (Sender<()>, std::thread::JoinHandle<()>) {
    let (go, wait): (Sender<()>, Receiver<()>) = channel();
    let (began, running) = channel();
    let db = db.clone();
    let t = std::thread::spawn(move || {
        db.write("block", LONG, move |_| {
            began.send(()).unwrap();
            let _ = wait.recv();
            Ok::<_, DbError>(())
        })
        .unwrap();
    });
    running.recv().unwrap();
    (go, t)
}

fn wait_for(what: &str, f: impl Fn() -> bool) {
    let until = Instant::now() + LONG;
    while !f() {
        assert!(Instant::now() < until, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

const FOREVER: &str =
    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT max(i) FROM n";

#[test]
fn t321_a_write_that_fails_or_panics_leaves_nothing_and_harms_no_other() {
    let h = Host::new();
    let (_d, db) = h.open(Settings {
        gather: LONG,
        ..Settings::default()
    });
    let db = Arc::new(db);
    // All wait behind one, so they are saved together.
    let (go, t) = block(&db);
    let spawn = |f: fn(&Tx<'_>) -> Result<(), DbError>| {
        let db = db.clone();
        std::thread::spawn(move || db.write("one of four", LONG, f))
    };
    let ws = [
        spawn(|tx| tx.run("INSERT INTO t (x) VALUES (1)", []).map(|_| ())),
        spawn(|tx| {
            tx.run("INSERT INTO t (x) VALUES (2)", [])?;
            Err(DbError::Unsafe("no".into()))
        }),
        spawn(|tx| {
            tx.run("INSERT INTO t (x) VALUES (3)", [])?;
            panic!("a bug (this panic is part of the test)")
        }),
        spawn(|tx| tx.run("INSERT INTO t (x) VALUES (4)", []).map(|_| ())),
    ];
    wait_for("four in the queue", || db.status().waiting == 4);
    let before = db.status().saves;
    go.send(()).unwrap();
    t.join().unwrap();
    let got: Vec<_> = ws.into_iter().map(|w| w.join().unwrap()).collect();
    assert!(got[0].is_ok() && got[3].is_ok(), "{got:?}");
    assert!(matches!(got[1], Err(DbError::Unsafe(_))));
    assert!(matches!(got[2], Err(DbError::Crashed("one of four"))));
    assert_eq!(db.read("all", all).unwrap(), [1, 4]);
    assert_eq!(db.status().saves, before + 1, "one flush for all");
}

#[test]
fn t321_a_write_that_ends_the_shared_transaction_loses_it_for_all_and_says_so() {
    let h = Host::new();
    let (_d, db) = h.open(Settings {
        gather: LONG,
        ..Settings::default()
    });
    let db = Arc::new(db);
    let (go, t) = block(&db);
    let a = {
        let db = db.clone();
        std::thread::spawn(move || add(&db, 1))
    };
    wait_for("the first in the queue", || db.status().waiting == 1);
    let b = {
        let db = db.clone();
        std::thread::spawn(move || db.write("rogue", LONG, |tx| tx.run("ROLLBACK", [])))
    };
    wait_for("both in the queue", || db.status().waiting == 2);
    go.send(()).unwrap();
    // The blocker was in the same save, so it is told too.
    assert!(t.join().is_err(), "the blocker's save was lost");
    assert!(matches!(a.join().unwrap(), Err(DbError::NotSaved(_))));
    assert!(b.join().unwrap().is_err());
    assert_eq!(db.read("all", all).unwrap(), [0i64; 0]);
    add(&db, 5).unwrap();
    assert_eq!(db.read("all", all).unwrap(), [5], "and it goes on");
}

#[test]
fn t322_a_full_queue_answers_busy_and_abandoned_work_is_never_done() {
    let h = Host::new();
    let (_d, db) = h.open(Settings {
        queue: 2,
        ..Settings::default()
    });
    let db = Arc::new(db);
    let (go, t) = block(&db);
    let ws: Vec<_> = [1, 2]
        .map(|x| {
            let db = db.clone();
            std::thread::spawn(move || {
                db.write("gives up", Duration::from_millis(300), move |tx| {
                    tx.run("INSERT INTO t (x) VALUES (?1)", [x])
                })
            })
        })
        .into();
    wait_for("a full queue", || db.status().waiting == 2);
    let t0 = Instant::now();
    match add(&db, 3) {
        Err(DbError::Busy { retry_after }) => assert!(retry_after >= Duration::from_millis(20)),
        other => panic!("{other:?}"),
    }
    assert!(t0.elapsed() < Duration::from_secs(5), "answered at once");
    for w in ws {
        assert!(matches!(w.join().unwrap(), Err(DbError::TooLate)));
    }
    go.send(()).unwrap();
    t.join().unwrap();
    wait_for("an empty queue", || db.status().waiting == 0);
    add(&db, 9).unwrap();
    assert_eq!(db.read("all", all).unwrap(), [9], "abandoned work was done");
    assert_eq!(db.status().busy, 1);
    assert_eq!(db.status().waiting, 0);
}

#[test]
fn t322_a_write_that_already_runs_is_waited_for() {
    let h = Host::new();
    let (_d, db) = h.open(Settings::default());
    let got = db.write("outlives its caller", Duration::from_millis(20), |tx| {
        std::thread::sleep(Duration::from_millis(200));
        tx.run("INSERT INTO t (x) VALUES (1)", [])
    });
    assert_eq!(got.unwrap(), 1, "told what really happened");
}

#[test]
fn t323_endless_statements_are_stopped_and_the_rest_goes_on() {
    let h = Host::new();
    let (_d, db) = h.open(Settings {
        read_limit: Duration::from_secs(1),
        write_limit: Duration::from_secs(1),
        readers: 1,
        slow: Duration::from_millis(100),
        ..Settings::default()
    });
    let r = db.read("endless read", |v| {
        v.one(FOREVER, [], |r| r.get::<_, i64>(0))
    });
    assert!(matches!(r, Err(DbError::TooSlow(_))), "{r:?}");
    let w = db.write("endless write", LONG, |tx| {
        tx.run(
            "INSERT INTO t (x) WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT i FROM n",
            [],
        )
    });
    assert!(matches!(w, Err(DbError::TooSlow(_))), "{w:?}");
    add(&db, 1).unwrap();
    assert_eq!(
        db.read("all", all).unwrap(),
        [1],
        "the one reader still works"
    );
    let slow = serde_json::to_string(&db.status().slow).unwrap();
    assert!(slow.contains("endless read"), "{slow}");
}

#[test]
fn t323_a_reader_cannot_write_and_a_panic_gives_its_connection_back() {
    let h = Host::new();
    let (_d, db) = h.open(Settings {
        readers: 1,
        ..Settings::default()
    });
    let r = db.read("sneaky", |v| {
        v.one("INSERT INTO t (x) VALUES (1) RETURNING x", [], |r| {
            r.get::<_, i64>(0)
        })
    });
    assert!(r.is_err());
    let r: Result<(), DbError> = db.read("bug", |_| panic!("part of the test"));
    assert!(matches!(r, Err(DbError::Crashed("bug"))));
    assert_eq!(db.read("all", all).unwrap(), [0i64; 0]);
}

#[test]
fn a_read_sees_one_moment() {
    let h = Host::new();
    let (_d, db) = h.open(Settings::default());
    add(&db, 1).unwrap();
    db.read("twice", |v| {
        let a = all(v)?;
        add(&db, 2)?;
        assert_eq!(all(v)?, a, "changed under the reader");
        Ok::<_, DbError>(())
    })
    .unwrap();
    assert_eq!(db.read("all", all).unwrap(), [1, 2]);
}

#[test]
fn t323_the_log_stays_small_while_reads_overlap() {
    let h = Host::new();
    let max = 1 << 20;
    let (_d, db) = h.open(Settings {
        wal_max: max,
        ..Settings::default()
    });
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut largest = 0;
    std::thread::scope(|s| {
        // Twice as many as there are connections: one is always in use.
        for i in 0..8 {
            let (db, stop) = (&db, &stop);
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(5 * i));
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = db.read("overlaps", |v| {
                        all(v)?;
                        std::thread::sleep(Duration::from_millis(20 + 9 * i));
                        Ok::<_, DbError>(())
                    });
                }
            });
        }
        for x in 0..120 {
            db.write("large", LONG, move |tx| {
                tx.run("INSERT INTO t VALUES (?1, zeroblob(65536))", [x])
            })
            .unwrap();
            largest = largest.max(db.status().wal_bytes);
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    // 8 MB were written.
    assert!(largest < 2 * max, "the log grew to {largest}");
}

#[test]
fn t323_the_log_has_an_end_beside_a_reader_that_never_stops() {
    let h = Host::new();
    let end = 2 << 20;
    let (_d, db) = h.open(Settings {
        wal_max: 1 << 20,
        wal_end: end,
        read_limit: Duration::from_millis(200),
        ..Settings::default()
    });
    let large = |x: i64| {
        db.write("large", LONG, move |tx| {
            tx.run("INSERT INTO t VALUES (?1, zeroblob(262144))", [x])
        })
    };
    // Another program (a backup that hangs) reads one moment and stays there.
    let other = rusqlite::Connection::open(db.path()).unwrap();
    other
        .execute_batch("BEGIN; SELECT count(*) FROM t;")
        .unwrap();
    let told = (0..40).find_map(|x| large(x).err());
    assert!(matches!(told, Some(DbError::Busy { .. })), "{told:?}");
    let grown = db.status().wal_bytes;
    assert!(grown < 2 * end, "the log grew to {grown}");
    // It ends: the log is emptied and writing goes on by itself.
    other.execute_batch("COMMIT").unwrap();
    wait_for("room in the log", || large(1000).is_ok());
    assert!(db.status().wal_bytes < end);
}

#[test]
fn t321_a_save_waits_for_the_disk_and_sql_cannot_edit_the_file_itself() {
    let h = Host::new();
    let (_d, db) = h.open(Settings::default());
    let sync = db.write("sync", LONG, |tx| {
        tx.one("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))
    });
    assert_eq!(sync.unwrap(), Some(2), "FULL: a flush at every save");
    let edit = db.write("edit the schema", LONG, |tx| {
        tx.one("PRAGMA writable_schema = 1", [], |_| Ok(()))?;
        tx.run("UPDATE sqlite_schema SET sql = 'nonsense'", [])
    });
    assert!(edit.is_err(), "the schema can be edited: {edit:?}");
}

#[test]
fn t324_a_full_disk_loses_only_the_write_that_did_not_fit() {
    let h = Host::new();
    let (_d, db) = h.open(Settings {
        max_bytes: 512 << 10,
        ..Settings::default()
    });
    add(&db, 1).unwrap();
    let big = db.write("too much", LONG, |tx| {
        tx.run("INSERT INTO t (x) VALUES (2)", [])?;
        tx.run("INSERT INTO t VALUES (3, zeroblob(1000000))", [])
    });
    assert!(matches!(big, Err(DbError::Full)), "{big:?}");
    assert_eq!(db.read("all", all).unwrap(), [1]);
    add(&db, 4).unwrap();
    db.close().unwrap();
    drop(db);
    drop(_d);
    let (d, db) = h.open(Settings::default());
    assert_eq!(db.read("all", all).unwrap(), [1, 4]);
    assert!(sc_host::backup::check_database(&d).unwrap().is_empty());
}

#[test]
fn t325_a_request_sent_again_is_done_once_and_gets_its_answer() {
    let h = Host::new();
    let (_d, db) = h.open(Settings::default());
    let print = *blake3::hash(b"add one").as_bytes();
    let ask = |who: &'static str, id: &'static [u8], print| {
        db.write_once("count", LONG, (who, id, print), |tx| {
            tx.run(
                "INSERT INTO t (x) SELECT coalesce(max(x), 0) + 1 FROM t",
                [],
            )?;
            tx.one("SELECT max(x) FROM t", [], |r| r.get::<_, i64>(0))
        })
    };
    // The same request from many threads at once.
    let gate = Barrier::new(8);
    let got: Vec<_> = std::thread::scope(|s| {
        let ts: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    gate.wait();
                    ask("ada", b"request-1", print).unwrap()
                })
            })
            .collect();
        ts.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert!(got.iter().all(|g| g.0 == Some(1)), "{got:?}");
    assert_eq!(got.iter().filter(|g| !g.1).count(), 1, "done once");
    assert!(matches!(
        ask("ada", b"request-1", [0; 32]),
        Err(DbError::Reused)
    ));
    assert_eq!(
        ask("bob", b"request-1", print).unwrap(),
        (Some(2), false),
        "ids are each person's own"
    );
    // A refused request leaves no answer: it may be tried again.
    let refused = db.write_once("no", LONG, ("ada", b"request-2", print), |_| {
        Err::<i64, _>(DbError::Unsafe("no".into()))
    });
    assert!(refused.is_err());
    assert_eq!(ask("ada", b"request-2", print).unwrap(), (Some(3), false));
}

#[test]
fn t325_kept_answers_are_bounded_and_expire() {
    let h = Host::new();
    let set = Settings {
        answers_each: 3,
        answers_for: Duration::from_millis(400),
        ..Settings::default()
    };
    let (_d, db) = h.open(set);
    let ask = |who: &'static str, id: u64| {
        db.write_once("n", LONG, (who, &id.to_le_bytes(), [1; 32]), move |_| {
            Ok::<_, DbError>(id)
        })
    };
    let count = || {
        db.read("count", |v| {
            v.one("SELECT (SELECT count(*) FROM answers), (SELECT coalesce(sum(n), 0) FROM answer_counts)", [], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })
        })
        .unwrap()
        .unwrap()
    };
    let t0 = clock::now_ms();
    for id in 0..3 {
        ask("ada", id).unwrap();
    }
    let full = ask("ada", 3);
    if clock::now_ms() - t0 < 350 {
        assert!(matches!(full, Err(DbError::Busy { .. })), "{full:?}");
        ask("bob", 3).unwrap();
    }
    std::thread::sleep(Duration::from_millis(450));
    assert!(!ask("ada", 0).unwrap().1, "too old: done anew");
    let (rows, counted) = count();
    assert_eq!(rows, counted);
    assert!(rows <= 2, "{rows} old answers stayed");
}

#[test]
fn closing_finishes_what_waits_and_leaves_one_file() {
    let h = Host::new();
    let (_d, db) = h.open(Settings::default());
    let db = Arc::new(db);
    let (go, t) = block(&db);
    let ws: Vec<_> = (0..20)
        .map(|x| {
            let db = db.clone();
            std::thread::spawn(move || add(&db, x))
        })
        .collect();
    wait_for("twenty in the queue", || db.status().waiting == 20);
    let closer = {
        let db = db.clone();
        std::thread::spawn(move || db.close())
    };
    go.send(()).unwrap();
    t.join().unwrap();
    assert!(ws.into_iter().all(|w| w.join().unwrap().is_ok()));
    closer.join().unwrap().unwrap();
    assert!(matches!(add(&db, 99), Err(DbError::Closed)));
    assert!(matches!(db.read("all", all), Err(DbError::Closed)));
    assert!(!h.root.join("host.db-wal").exists());
    drop(db);
    drop(_d);
    let (_d, db) = h.open(Settings::default());
    assert_eq!(db.read("all", all).unwrap().len(), 20);
}

// ---- kill -9 ----

/// Not a test: the program the next one kills. Each write adds two rows that
/// belong together and prints the number once it is answered.
#[test]
#[ignore = "started by t326_*"]
fn victim() {
    let Some(root) = std::env::var_os("SC_HOST_VICTIM") else {
        return;
    };
    let d = DataDir::open(Path::new(&root), Use::Host).unwrap();
    let db = Db::open(&d, Settings::default()).unwrap();
    std::thread::scope(|s| {
        for lane in 0..4i64 {
            let db = &db;
            s.spawn(move || {
                let from = db
                    .read("last", |v| {
                        v.one(
                            "SELECT coalesce(max(x), 0) FROM t WHERE x % 8 = ?1",
                            [lane],
                            |r| r.get::<_, i64>(0),
                        )
                    })
                    .unwrap()
                    .unwrap();
                for n in from / 8 + 1..=i64::MAX {
                    let x = n * 8 + lane;
                    db.write("pair", LONG, move |tx| {
                        tx.run("INSERT INTO t (x) VALUES (?1)", [x])?;
                        tx.run("INSERT INTO t (x) VALUES (?1)", [x + 4])
                    })
                    .unwrap();
                    println!("saved {x}");
                }
            });
        }
    });
}

/// Starts [`victim`] on `root` and kills it after `many` answers. Returns all
/// that it gave.
fn killed_after(root: &Path, many: usize) -> Vec<i64> {
    use std::io::{BufRead, BufReader};
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "victim", "--ignored", "--nocapture"])
        .env("SC_HOST_VICTIM", root)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut saved = Vec::new();
    let mut line = String::new();
    while out.read_line(&mut line).unwrap() > 0 {
        // The last one may be cut short; it then lacks its line end.
        let whole = line
            .strip_suffix('\n')
            .and_then(|l| l.split("saved ").nth(1));
        saved.extend(whole.and_then(|x| x.parse::<i64>().ok()));
        line.clear();
        if saved.len() == many {
            child.kill().unwrap();
        }
    }
    child.wait().unwrap();
    saved
}

#[test]
fn t326_a_log_that_lost_answered_writes_is_refused_not_cut_short_in_silence() {
    const PAGE: usize = 24 + 4096;
    type Harm = fn(&mut Vec<u8>);
    const fn middle(len: usize) -> usize {
        32 + PAGE * ((len - 32) / PAGE / 2)
    }
    let cases: [(&str, bool, Option<Harm>); 7] = [
        ("as it was", true, Some(|_| {})),
        // What a power cut leaves of a save that nobody was told about.
        (
            "a torn save at the end",
            true,
            Some(|log| {
                let mut torn = log[log.len() - PAGE..].to_vec();
                torn[..8].copy_from_slice(&[0, 0, 0, 2, 0, 0, 0, 9]);
                for _ in 0..3 {
                    log.extend(&torn);
                }
                log.extend([7; 100]);
            }),
        ),
        (
            "one bit",
            false,
            Some(|log| {
                let at = middle(log.len());
                log[at + 1000] ^= 1;
            }),
        ),
        ("cut", false, Some(|log| log.truncate(middle(log.len())))),
        (
            "the last pages",
            false,
            Some(|log| {
                let n = log.len();
                log[n - 12 * PAGE..].fill(0);
            }),
        ),
        ("its first bytes", false, Some(|log| log[17] ^= 1)),
        ("removed", false, None),
    ];
    for (what, good, harm) in cases {
        let h = Host::new();
        drop(h.open(Settings::default()));
        let saved = killed_after(&h.root, 200);
        let log = h.root.join("host.db-wal");
        match harm {
            Some(harm) => {
                let mut raw = std::fs::read(&log).unwrap();
                harm(&mut raw);
                std::fs::write(&log, raw).unwrap();
            }
            None => std::fs::remove_file(&log).unwrap(),
        }
        let start = || {
            let d = data(&h.root, Use::Host);
            Db::open(&d, Settings::default()).map(|db| (d, db))
        };
        if !good {
            // Asked twice: a refused start leaves everything as it was.
            for _ in 0..2 {
                let e = start().map(|_| what).expect_err("started");
                assert!(matches!(e, DbError::Damaged(_)), "{what}: {e}");
                assert!(e.to_string().contains("accept-loss"), "{what}: {e}");
            }
            let d = data(&h.root, Use::Alone);
            let aside = sc_host::backup::accept_loss(&d).unwrap();
            assert!(aside.join("host.db").exists());
            assert_eq!(aside.join("host.db-wal").exists(), harm.is_some());
            assert!(
                sc_host::backup::accept_loss(&d).is_err(),
                "nothing is missing any more"
            );
        }
        let (_d, db) = start().unwrap_or_else(|e| panic!("{what}: {e}"));
        let have = db.read("all", all).unwrap();
        let lost = saved.iter().filter(|x| !have.contains(x)).count();
        assert_eq!(lost == 0, good, "{what}: {lost} lost");
        add(&db, -1).unwrap();
    }
}

#[test]
fn t326_damage_in_the_database_is_looked_for_after_a_crash() {
    let h = Host::new();
    let (d, db) = h.open(Settings::default());
    for x in 0..200 {
        db.write("fill", LONG, move |tx| {
            tx.run("INSERT INTO t VALUES (?1, zeroblob(2000))", [x])
        })
        .unwrap();
    }
    db.close().unwrap();
    drop((db, d));
    killed_after(&h.root, 1);
    let file = h.root.join("host.db");
    let mut raw = std::fs::read(&file).unwrap();
    let page = raw.len() / 4096 / 2;
    raw[page * 4096..(page + 1) * 4096].fill(0xA5);
    std::fs::write(&file, raw).unwrap();
    let d = data(&h.root, Use::Host);
    let e = Db::open(&d, Settings::default()).map(|_| ()).unwrap_err();
    assert!(matches!(e, DbError::Damaged(_)), "{e}");
}

#[test]
fn t331_the_time_is_written_down_while_the_host_runs() {
    let h = Host::new();
    let (_d, db) = h.open(Settings {
        keep_time: Duration::from_millis(5),
        ..Settings::default()
    });
    let seen = || {
        db.read("seen", |v| {
            v.one("SELECT seen FROM clock", [], |r| r.get::<_, i64>(0))
        })
        .unwrap()
    };
    // Nobody writes: a kill now would not take it back far.
    wait_for("a time", || seen().is_some());
    let first = seen();
    wait_for("a later time", || seen() > first);
}

/// Rounds: a few in CI; `SC_HOST_KILLS=300` for a long run.
#[test]
fn t326_kill_9_loses_no_answered_write_and_leaves_no_half() {
    use std::io::{BufRead, BufReader, Read};
    let h = Host::new();
    drop(h.open(Settings::default()));
    let rounds: u64 = std::env::var("SC_HOST_KILLS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(8);
    let mut saved: Vec<i64> = Vec::new();
    for round in 0.. {
        // A slow computer is still starting up in all of them: then more, that
        // count from its fifth write.
        let more = round >= rounds;
        if more && saved.len() > rounds as usize {
            break;
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "victim", "--ignored", "--nocapture"])
            .env("SC_HOST_VICTIM", &h.root)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut pipe = BufReader::new(child.stdout.take().unwrap());
        let mut out = String::new();
        while more && out.matches("saved ").count() < 5 && pipe.read_line(&mut out).unwrap() > 0 {}
        // Somewhere between starting up and the thick of it.
        std::thread::sleep(Duration::from_millis(40 + (round * 7919) % 160));
        child.kill().unwrap();
        pipe.read_to_string(&mut out).unwrap();
        child.wait().unwrap();
        // The last line may be cut short; it then lacks its line end.
        let before = saved.len();
        saved.extend(out.split_inclusive('\n').filter_map(|l| {
            l.strip_suffix('\n')?
                .split("saved ")
                .nth(1)?
                .parse::<i64>()
                .ok()
        }));
        assert!(!more || saved.len() > before, "the victim does not write");
        let (d, db) = h.open(Settings::default());
        assert!(sc_host::backup::check_database(&d).unwrap().is_empty());
        let have: std::collections::BTreeSet<i64> =
            db.read("all", all).unwrap().into_iter().collect();
        for x in &saved {
            assert!(
                have.contains(x),
                "round {round}: {x} was answered and is gone"
            );
        }
        for x in &have {
            let other = if x % 8 < 4 { x + 4 } else { x - 4 };
            assert!(
                have.contains(&other),
                "round {round}: half of a write at {x}"
            );
        }
    }
}

/// On a disk that is really full, so that the log cannot grow either:
/// `mount -t tmpfs -o size=2m tmpfs /mnt/x`, then
/// `SC_HOST_SMALL_DISK=/mnt/x cargo test -p sc-host --test db -- --ignored small_disk`.
#[test]
#[ignore = "needs a small disk"]
fn t324_small_disk() {
    let Some(at) = std::env::var_os("SC_HOST_SMALL_DISK") else {
        return;
    };
    let h = Host {
        _tmp: tempfile::tempdir().unwrap(),
        root: Path::new(&at).join("data"),
    };
    let (d, db) = h.open(Settings::default());
    let mut saved = Vec::new();
    let mut full = 0;
    for x in 0..400 {
        match db.write("fill", LONG, move |tx| {
            tx.run("INSERT INTO t VALUES (?1, randomblob(20000))", [x])
        }) {
            Ok(_) => saved.push(x),
            Err(e) => {
                full += 1;
                assert!(matches!(e, DbError::Full), "{e:?}");
            }
        }
    }
    assert!(full > 100 && saved.len() > 5, "{full} {}", saved.len());
    assert_eq!(db.read("all", all).unwrap(), saved);
    db.close().unwrap();
    drop((db, d));
    let (d, db) = h.open(Settings::default());
    assert_eq!(db.read("all", all).unwrap(), saved);
    assert!(sc_host::backup::check_database(&d).unwrap().is_empty());
    assert!(matches!(
        sc_host::backup::backup(&d, Default::default()),
        Err(DbError::Full)
    ));
    // Room again: it goes on.
    db.write("free", LONG, |tx| tx.run("DELETE FROM t WHERE x < 40", []))
        .ok();
    std::fs::remove_dir_all(&h.root).ok();
}

/// T396: SQLite keeps no line for the lock with which a program writes. A host
/// that always has something to write took it again at once, and whoever ran a
/// command beside it was told "busy", also by the one that ends such a flood.
#[test]
fn t396_a_command_beside_a_host_that_writes_all_the_time_gets_its_turn() {
    let h = Host::new();
    let (_d, db) = h.open(Settings::default());
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut worst = Duration::ZERO;
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = db.write("flood", LONG, |tx| {
                        std::thread::sleep(Duration::from_millis(4));
                        tx.run("INSERT INTO t (y) VALUES (zeroblob(100))", [])
                    });
                    let _ = db.read("flood", all);
                }
            });
        }
        std::thread::sleep(Duration::from_millis(200));
        let done: Vec<_> = (1..=5)
            .map(|x| {
                let began = Instant::now();
                let d = data(&h.root, Use::Beside);
                let beside = Db::open(&d, Settings::default()).unwrap();
                let done = add(&beside, -x);
                let done = done.and(beside.close());
                worst = worst.max(began.elapsed());
                done
            })
            .collect();
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(done.iter().all(Result::is_ok), "{done:?}");
    });
    assert!(worst < Duration::from_secs(4), "{worst:?}");
    assert_eq!(db.read("all", all).unwrap()[..5], [-5, -4, -3, -2, -1]);
}

/// T396: the turn of a program that hangs, or was stopped with Ctrl-Z, has an
/// end, and that of one that was killed ends with it.
#[test]
fn t396_a_command_that_hangs_holds_the_host_up_once_and_not_for_long() {
    let h = Host::new();
    let (_d, db) = h.open(Settings::default());
    let turn = std::fs::File::open(h.root.join("turn.lock")).unwrap();
    turn.lock().unwrap();
    let began = Instant::now();
    add(&db, 1).unwrap();
    let first = began.elapsed();
    assert!(first >= Duration::from_secs(1), "it stood back: {first:?}");
    for x in 2..30 {
        add(&db, x).unwrap();
    }
    let all_of_them = began.elapsed();
    assert!(all_of_them < Duration::from_secs(8), "{all_of_them:?}");
    // Another command does not wait behind it for ever either.
    let d = data(&h.root, Use::Beside);
    let beside = Db::open(&d, Settings::default()).unwrap();
    add(&beside, 30).unwrap();
    beside.close().unwrap();
    // What a killed program had is free, and heeded again. So is what one had
    // that is done with its change and still open. Each time on a host that
    // was just opened: one that waited in vain would not look again for a
    // while. A slow disk may hold up one of them, and this would each.
    drop(turn);
    let mut open = (db, _d);
    let mut took = Duration::MAX;
    for x in 31..34 {
        open.0.close().unwrap();
        drop(open);
        let (dir, db) = h.open(Settings::default());
        let d = data(&h.root, Use::Beside);
        let beside = Db::open(&d, Settings::default()).unwrap();
        add(&beside, x).unwrap();
        let began = Instant::now();
        add(&db, -x).unwrap();
        took = took.min(began.elapsed());
        beside.close().unwrap();
        open = (db, dir);
    }
    assert!(took < Duration::from_secs(1), "{took:?}");
}
