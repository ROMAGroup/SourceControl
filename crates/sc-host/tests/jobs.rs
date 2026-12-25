//! Jobs: none lost, none done twice, nobody crowded out.

use sc_host::DbError;
use sc_host::accounts::{add_account, add_repository};
use sc_host::db::{Db, Settings, Tx};
use sc_host::dir::{DataDir, Use};
use sc_host::jobs::{self, Did, End, Job, JobError, Limits, NewJob, State, Urgency, Workers};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LONG: Duration = Duration::from_secs(30);

struct Host {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

fn open(root: &Path) -> (DataDir, Arc<Db>) {
    let d = DataDir::open(root, Use::Host).unwrap();
    let db = Db::open(&d, Settings::default()).unwrap();
    db.write("tables", LONG, |tx| {
        tx.run(
            "CREATE TABLE IF NOT EXISTS done (job INTEGER NOT NULL) STRICT",
            [],
        )
    })
    .unwrap();
    (d, Arc::new(db))
}

fn host() -> (Host, DataDir, Arc<Db>) {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap().join("data");
    let (d, db) = open(&root);
    db.write("setup", LONG, |tx| {
        for r in ["one", "two", "three"] {
            add_repository(tx, r, 1)?;
        }
        add_account(tx, "ada", None, false, 1)
    })
    .unwrap();
    (Host { _tmp: tmp, root }, d, db)
}

/// Limits for tests: nothing takes long.
fn quick() -> Limits {
    Limits {
        pause: Duration::from_millis(1),
        longest: Duration::from_millis(4),
        ..Limits::default()
    }
}

fn act<T: Send + 'static>(
    db: &Db,
    f: impl FnOnce(&Tx<'_>) -> Result<T, DbError> + Send + 'static,
) -> T {
    db.write("act", LONG, f).unwrap()
}

fn add(db: &Db, l: &Limits, n: NewJob) -> Result<(i64, bool), JobError> {
    let l = l.clone();
    db.write("add", LONG, move |tx| jobs::submit(tx, &l, &n))
}

fn claim(db: &Db, l: &Limits, holder: &'static [u8]) -> Option<Job> {
    let l = l.clone();
    act(db, move |tx| jobs::claim(tx, &l, holder))
}

fn end(db: &Db, l: &Limits, id: i64, holder: &'static [u8], how: End) -> bool {
    let l = l.clone();
    act(db, move |tx| jobs::end(tx, &l, id, holder, how))
}

fn state(db: &Db, id: i64) -> (State, u32, String) {
    let j = db.read("job", |v| jobs::get(v, id)).unwrap().unwrap();
    (j.state, j.tries, j.reason.unwrap_or_default())
}

fn wait_for(what: &str, f: impl Fn() -> bool) {
    let until = Instant::now() + LONG;
    while !f() {
        assert!(Instant::now() < until, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn done() -> End {
    End::Done(String::new())
}

#[test]
fn t338_the_same_key_is_the_same_job() {
    let (_h, _d, db) = host();
    let l = quick();
    let new = |payload: &str| NewJob {
        payload: payload.into(),
        ..NewJob::new("push-1", "push", 1)
    };
    let got: Vec<_> = std::thread::scope(|s| {
        let ts: Vec<_> = (0..8)
            .map(|_| s.spawn(|| add(&db, &l, new("a")).unwrap()))
            .collect();
        ts.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert!(got.iter().all(|g| g.0 == got[0].0));
    assert_eq!(got.iter().filter(|g| !g.1).count(), 1);
    assert!(matches!(
        add(&db, &l, new("b")),
        Err(JobError::Db(DbError::Reused))
    ));
    let id = claim(&db, &l, b"w").unwrap().id;
    assert!(end(&db, &l, id, b"w", done()));
    assert_eq!(
        add(&db, &l, new("a")).unwrap(),
        (id, true),
        "also when it is done"
    );
}

#[test]
fn t338_a_job_goes_to_one_worker_and_only_that_one_ends_it() {
    let (_h, _d, db) = host();
    let l = Limits {
        busy_lane: 1000,
        lease: Duration::from_millis(80),
        ..quick()
    };
    for i in 0..60 {
        add(&db, &l, NewJob::new(format!("j{i}"), "k", i % 4)).unwrap();
    }
    let all = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                while let Some(j) = claim(&db, &l, b"many") {
                    all.lock().unwrap().push(j.id);
                }
            });
        }
    });
    let mut all = all.into_inner().unwrap();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), 60, "each once");
    let id = all[0];
    assert!(!end(&db, &l, id, b"someone else", done()));
    let l2 = l.clone();
    assert!(act(&db, move |tx| jobs::beat(tx, &l2, id, b"many")));
    // Silent for too long: it goes to another, and the first one is too late.
    std::thread::sleep(Duration::from_millis(120));
    let l2 = l.clone();
    act(&db, move |tx| jobs::tend(tx, &l2));
    assert_eq!(state(&db, id).0, State::Waiting);
    assert!(state(&db, id).2.contains("silent"));
    std::thread::sleep(Duration::from_millis(10));
    while claim(&db, &l, b"second").unwrap().id != id {}
    let l2 = l.clone();
    assert!(!act(&db, move |tx| jobs::beat(tx, &l2, id, b"many")));
    assert!(
        !end(&db, &l, id, b"many", done()),
        "its result does not count"
    );
    assert!(end(&db, &l, id, b"second", done()));
    assert_eq!(state(&db, id).0, State::Done);
}

#[test]
fn t339_what_waits_is_bounded_in_all_for_a_repository_and_for_a_person() {
    let (_h, _d, db) = host();
    let l = Limits {
        all: 10,
        each_lane: 6,
        each_person: 4,
        ..quick()
    };
    let n = AtomicUsize::new(0);
    let new = |lane, person| NewJob {
        person,
        ..NewJob::new(format!("n{}", n.fetch_add(1, SeqCst)), "k", lane)
    };
    let who = |r: Result<_, JobError>| match r {
        Err(JobError::TooMany(w)) => w,
        other => panic!("{other:?}"),
    };
    let first = add(&db, &l, new(1, Some(1))).unwrap().0;
    (0..3).for_each(|_| {
        add(&db, &l, new(1, Some(1))).unwrap();
    });
    assert_eq!(who(add(&db, &l, new(2, Some(1)))), "you");
    (0..2).for_each(|_| {
        add(&db, &l, new(1, None)).unwrap();
    });
    assert_eq!(who(add(&db, &l, new(1, None))), "this repository");
    (0..4).for_each(|_| {
        add(&db, &l, new(2, None)).unwrap();
    });
    assert_eq!(who(add(&db, &l, new(3, None))), "this host");
    // Every way to end makes room.
    act(&db, move |tx| jobs::cancel(tx, first));
    add(&db, &l, new(3, None)).unwrap();
    let j = claim(&db, &l, b"w").unwrap();
    assert!(add(&db, &l, new(3, None)).is_err(), "a running one counts");
    end(&db, &l, j.id, b"w", End::Never("x".into()));
    add(&db, &l, new(3, None)).unwrap();
    let id = j.id;
    act(&db, move |tx| jobs::requeue(tx, id));
    assert!(
        add(&db, &l, new(3, None)).is_err(),
        "one put back counts again"
    );
}

#[test]
fn t339_repositories_take_turns_and_one_writes_at_a_time() {
    let (_h, _d, db) = host();
    let l = Limits {
        busy_lane: 3,
        ..quick()
    };
    for i in 0..30 {
        add(
            &db,
            &l,
            NewJob {
                writes: true,
                ..NewJob::new(format!("flood{i}"), "k", 1)
            },
        )
        .unwrap();
    }
    for r in [2, 3] {
        add(&db, &l, NewJob::new(format!("one{r}"), "k", r)).unwrap();
    }
    let mut order = Vec::new();
    for _ in 0..4 {
        let j = claim(&db, &l, b"w").unwrap();
        order.push(j.lane);
        end(&db, &l, j.id, b"w", done());
    }
    assert_eq!(order, [1, 2, 3, 1], "a flood waits behind single jobs");

    let a = claim(&db, &l, b"w").unwrap();
    assert!(
        claim(&db, &l, b"w").is_none(),
        "two jobs that write, in one repository"
    );
    let read = |i: i32| NewJob {
        urgency: Urgency::Sometime,
        ..NewJob::new(format!("read{i}"), "k", 1)
    };
    (0..3).for_each(|i| {
        add(&db, &l, read(i)).unwrap();
    });
    assert!(
        !claim(&db, &l, b"w").unwrap().writes,
        "one that only reads may"
    );
    assert!(claim(&db, &l, b"w").is_some());
    assert!(
        claim(&db, &l, b"w").is_none(),
        "but not all workers for one repository"
    );
    // Even a bug in the code that picks cannot break the rule.
    let two = db.write("force", LONG, |tx| {
        tx.run("UPDATE jobs SET state = 'running', holder = x'00', lease = 1 WHERE state = 'waiting' AND writes = 1", [])
    });
    assert!(two.is_err());
    end(&db, &l, a.id, b"w", done());
    assert!(claim(&db, &l, b"w").unwrap().writes);
}

/// A cancelled job's code may still be in the middle of a change.
#[test]
fn t339_a_cancelled_job_keeps_its_repository_until_its_code_returns() {
    let (_h, _d, db) = host();
    let l = quick();
    let writer = |k: &str| NewJob {
        writes: true,
        ..NewJob::new(k, "k", 1)
    };
    let a = add(&db, &l, writer("a")).unwrap().0;
    let b = add(&db, &l, writer("b")).unwrap().0;
    assert_eq!(claim(&db, &l, b"w").unwrap().id, a);
    assert!(act(&db, move |tx| jobs::cancel(tx, a)));
    let l2 = l.clone();
    let goes_on = act(&db, move |tx| {
        // Its lease is nearly over; the worker says that it still works.
        tx.run("UPDATE jobs SET lease = 1 WHERE id = ?1", [a])?;
        let goes_on = jobs::beat(tx, &l2, a, b"w")?;
        jobs::tend(tx, &l2)?;
        Ok(goes_on)
    });
    assert!(!goes_on, "it hears that it should stop");
    assert_eq!(state(&db, a).0, State::Running);
    assert!(claim(&db, &l, b"v").is_none(), "two writers at once");
    end(&db, &l, a, b"w", End::NotNow("told".into(), Duration::ZERO));
    assert_eq!(state(&db, a).0, State::Cancelled);
    assert_eq!(claim(&db, &l, b"v").unwrap().id, b);
}

#[test]
fn t339_urgent_work_goes_first_but_never_starves_the_rest() {
    let (_h, _d, db) = host();
    let l = quick();
    let new = |k: &str, urgency| NewJob {
        urgency,
        ..NewJob::new(k, "k", 1)
    };
    let old = add(&db, &l, new("old clean-up", Urgency::Sometime))
        .unwrap()
        .0;
    // As if it had waited for three minutes.
    act(&db, move |tx| {
        tx.run("UPDATE jobs SET rank = rank - 180000 WHERE id = ?1", [old])
    });
    add(&db, &l, new("clean-up", Urgency::Sometime)).unwrap();
    add(&db, &l, new("usual", Urgency::Soon)).unwrap();
    add(&db, &l, new("urgent", Urgency::Now)).unwrap();
    let order: Vec<String> = std::iter::from_fn(|| {
        let j = claim(&db, &l, b"w")?;
        end(&db, &l, j.id, b"w", done());
        Some(j.key)
    })
    .collect();
    assert_eq!(order, ["old clean-up", "urgent", "usual", "clean-up"]);
}

#[test]
fn t340_a_job_that_keeps_failing_is_given_up_with_its_reason() {
    let (_h, _d, db) = host();
    let l = Limits {
        pause: Duration::from_millis(40),
        longest: Duration::from_secs(9),
        ..quick()
    };
    let id = add(
        &db,
        &l,
        NewJob {
            max_tries: 3,
            ..NewJob::new("bad", "k", 1)
        },
    )
    .unwrap()
    .0;
    let mut pauses = Vec::new();
    let mut t = Instant::now();
    for try_ in 1..=3 {
        let mut j = None;
        wait_for("its turn", || {
            claim(&db, &l, b"w").is_some_and(|x| x.id == id)
        });
        pauses.push(t.elapsed());
        assert_eq!(state(&db, id).1, try_);
        if try_ == 2 {
            // Not its fault: this try is given back.
            end(
                &db,
                &l,
                id,
                b"w",
                End::NotNow("disk full".into(), Duration::ZERO),
            );
            assert_eq!(state(&db, id).1, 1);
            j = claim(&db, &l, b"w");
            assert_eq!(j.as_ref().map(|j| j.tries), Some(2));
        }
        drop(j);
        t = Instant::now();
        assert!(end(&db, &l, id, b"w", End::Again("no such object".into())));
    }
    assert!(pauses[1] >= Duration::from_millis(20), "{pauses:?}");
    assert!(
        pauses[2] >= Duration::from_millis(40),
        "it grows: {pauses:?}"
    );
    let (s, _, why) = state(&db, id);
    assert_eq!(s, State::Dead);
    assert!(
        why.contains("failed 3 times") && why.contains("no such object"),
        "{why}"
    );
    assert!(claim(&db, &l, b"w").is_none());
    assert!(act(&db, move |tx| jobs::requeue(tx, id)));
    assert_eq!(
        claim(&db, &l, b"w").unwrap().tries,
        1,
        "all its tries again"
    );
    end(&db, &l, id, b"w", done());
    assert!(
        !act(&db, move |tx| jobs::requeue(tx, id)),
        "a done job is done"
    );
    assert!(!act(&db, move |tx| jobs::cancel(tx, id)));
}

#[test]
fn t340_late_and_old_jobs_go() {
    let (_h, _d, db) = host();
    let l = Limits {
        keep_done: Duration::from_millis(60),
        keep_dead: Duration::from_secs(60),
        ..quick()
    };
    let a = add(&db, &l, NewJob::new("a", "k", 1)).unwrap().0;
    end(&db, &l, claim(&db, &l, b"w").unwrap().id, b"w", done());
    let within = Some(Duration::from_millis(20));
    let b = add(
        &db,
        &l,
        NewJob {
            within,
            ..NewJob::new("b", "k", 1)
        },
    )
    .unwrap()
    .0;
    std::thread::sleep(Duration::from_millis(80));
    assert!(claim(&db, &l, b"w").is_none(), "too late to begin");
    let l2 = l.clone();
    assert_eq!(act(&db, move |tx| jobs::tend(tx, &l2)), 2);
    assert_eq!(state(&db, b).0, State::Dead);
    assert!(
        db.read("a", |v| jobs::get(v, a)).unwrap().is_none(),
        "forgotten"
    );
    let live = act(&db, |tx| {
        tx.one("SELECT sum(live), sum(busy) FROM lanes", [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
    });
    assert_eq!(live, Some((0, 0)));
}

/// The machine's clock was a year ahead for a while, then was put right.
#[test]
fn t340_a_clock_that_was_ahead_leaves_nothing_waiting_for_its_time() {
    let (_h, _d, db) = host();
    let l = quick();
    let ended = add(&db, &l, NewJob::new("ended", "k", 1)).unwrap().0;
    end(&db, &l, claim(&db, &l, b"w").unwrap().id, b"w", done());
    let within = Some(Duration::from_secs(60));
    let late = NewJob {
        within,
        ..NewJob::new("late", "k", 1)
    };
    let late = add(&db, &l, late).unwrap().0;
    let l2 = l.clone();
    let (rank, deadline) = act(&db, move |tx| {
        const YEAR: i64 = 365 * 24 * 3_600_000;
        tx.run(
            "UPDATE jobs SET created = created + ?1, rank = rank + ?1, deadline = deadline + ?1,
             not_before = ?1 * 60, ended = ended + ?1",
            [YEAR],
        )?;
        jobs::recover(tx, &l2)?;
        tx.one(
            "SELECT rank - created, deadline - created FROM jobs WHERE id = ?1",
            [late],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
    })
    .unwrap();
    assert_eq!((rank, deadline), (60_000, 60_000), "its place is the same");
    let now = sc_host::clock::steady_ms();
    let job = |id| db.read("job", |v| jobs::get(v, id)).unwrap().unwrap();
    assert!(job(late).created <= now);
    assert!(job(ended).ended.unwrap() <= now, "kept for a year too long");
    // A newer one is not before it.
    add(&db, &l, NewJob::new("new", "k", 1)).unwrap();
    std::thread::sleep(l.longest);
    assert_eq!(claim(&db, &l, b"w").unwrap().id, late);
}

#[test]
fn t340_a_panic_or_a_silent_answer_never_stops_the_workers() {
    let (_h, _d, db) = host();
    let l = quick();
    let ws = Workers::start(
        db.clone(),
        l.clone(),
        2,
        Box::new(|j, _| match j.kind.as_str() {
            "panics" => panic!("part of the test"),
            "says too much" => End::Done("x".repeat(20_000)).into(),
            _ => End::Done(format!("did {}", j.key)).into(),
        }),
    )
    .unwrap();
    let new = |k: &str, kind| NewJob {
        max_tries: 2,
        ..NewJob::new(k, kind, 1)
    };
    let a = add(&db, &l, new("a", "panics")).unwrap().0;
    let b = add(&db, &l, new("b", "says too much")).unwrap().0;
    let c = add(&db, &l, new("c", "fine")).unwrap().0;
    ws.wake();
    wait_for("all three end", || {
        [a, b, c]
            .iter()
            .all(|i| !matches!(state(&db, *i).0, State::Waiting | State::Running))
    });
    assert_eq!((state(&db, a).0, state(&db, a).1), (State::Dead, 2));
    assert_eq!(state(&db, b).0, State::Dead);
    let c = db.read("c", |v| jobs::get(v, c)).unwrap().unwrap();
    assert_eq!(c.answer.as_deref(), Some("did c"));
    assert_eq!(ws.stop(LONG), 0);
}

#[test]
fn t340_a_long_job_keeps_its_lease_and_a_cancelled_one_hears_of_it() {
    let (_h, _d, db) = host();
    let l = Limits {
        lease: Duration::from_secs(1), // renewed four times in that
        ..quick()
    };
    let longer = l.lease * 5 / 2;
    let ws = Workers::start(
        db.clone(),
        l.clone(),
        1,
        Box::new(move |j, h| {
            let t = Instant::now();
            let long = if j.key == "long" { longer } else { LONG };
            while t.elapsed() < long {
                if h.stop() {
                    return End::NotNow("told to stop".into(), Duration::ZERO).into();
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            End::Done(String::new()).into()
        }),
    )
    .unwrap();
    let a = add(&db, &l, NewJob::new("long", "k", 1)).unwrap().0;
    wait_for("the long one", || state(&db, a).0 == State::Done);
    assert_eq!(state(&db, a).1, 1, "nobody took it away");
    let b = add(&db, &l, NewJob::new("cancelled", "k", 1)).unwrap().0;
    wait_for("it runs", || state(&db, b).0 == State::Running);
    assert!(act(&db, move |tx| jobs::cancel(tx, b)));
    wait_for("it stops", || state(&db, b).0 == State::Cancelled);
    drop(ws);
}

/// Jobs whose code hangs until `free` is dropped, and how many of those that
/// write in repository 1 worked at once at most.
fn hanging(db: &Arc<Db>, l: &Limits, n: usize) -> (Workers, Arc<AtomicUsize>, impl Drop) {
    struct Free(Arc<(Mutex<bool>, std::sync::Condvar)>);
    impl Drop for Free {
        fn drop(&mut self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let (now, most) = (AtomicUsize::new(0), Arc::new(AtomicUsize::new(0)));
    let (g, m) = (gate.clone(), most.clone());
    let work = move |j: &Job, _: &jobs::Handle| {
        let writes = usize::from(j.writes && j.lane == 1);
        m.fetch_max(now.fetch_add(writes, SeqCst) + writes, SeqCst);
        if j.kind == "hangs" {
            let open = g.0.lock().unwrap();
            drop(g.1.wait_while(open, |open| !*open).unwrap());
        }
        now.fetch_sub(writes, SeqCst);
        End::Done(String::new()).into()
    };
    let ws = Workers::start(db.clone(), l.clone(), n, Box::new(work)).unwrap();
    (ws, most, Free(gate))
}

#[test]
fn t340_jobs_that_hang_are_taken_away_and_others_go_on() {
    let (_h, _d, db) = host();
    let l = Limits {
        // Long beside a slow machine's pauses: what ends first here must be the
        // time a job may take, not its lease.
        lease: Duration::from_secs(2),
        longest_run: LONG,
        longest_runs: vec![("hangs", Duration::from_millis(40))],
        ..quick()
    };
    let (ws, most, free) = hanging(&db, &l, 2);
    let new = |k: String, kind, lane| NewJob {
        writes: true,
        ..NewJob::new(k, kind, lane)
    };
    // As many as there are workers: without new ones nothing would go on.
    let hung = [1, 2].map(|r| {
        let n = new(format!("hung{r}"), "hangs", r);
        add(&db, &l, n).unwrap().0
    });
    wait_for("both are taken away", || ws.hung() == 2);
    let next = add(&db, &l, new("next".into(), "fine", 1)).unwrap().0;
    for i in 0..20 {
        let other = add(&db, &l, new(format!("other{i}"), "fine", 3)).unwrap().0;
        ws.wake();
        wait_for("other work goes on", || state(&db, other).0 == State::Done);
    }
    for id in hung {
        let (s, tries, why) = state(&db, id);
        assert_eq!((s, tries), (State::Waiting, 1), "not again beside itself");
        assert!(why.contains("too long"), "{why}");
    }
    assert_eq!(
        state(&db, next).0,
        State::Waiting,
        "its code may still change repository 1"
    );
    drop(free);
    wait_for("repository 1 goes on", || {
        [hung[0], hung[1], next]
            .iter()
            .all(|i| state(&db, *i).0 == State::Done)
    });
    assert_eq!(most.load(SeqCst), 1, "two writers in one repository");
    assert!(state(&db, hung[0]).1 >= 2, "it was tried again");
    assert_eq!((ws.hung(), ws.stop(LONG)), (0, 0));
}

#[test]
fn t340_only_so_many_threads_are_started_for_those_that_hang() {
    let (_h, _d, db) = host();
    let l = Limits {
        lease: Duration::from_secs(2), // as above
        longest_run: Duration::from_millis(40),
        spare: 1,
        ..quick()
    };
    let (ws, _, free) = hanging(&db, &l, 1);
    let ids: Vec<i64> = (0..6)
        .map(|i| {
            let n = NewJob::new(format!("h{i}"), "hangs", 1 + i % 3);
            add(&db, &l, n).unwrap().0
        })
        .collect();
    wait_for("the spare one hangs too", || ws.hung() == 2);
    let begun = || ids.iter().filter(|i| state(&db, **i).1 > 0).count();
    // It looks for hanging ones four times in a lease.
    std::thread::sleep(l.lease);
    assert_eq!((ws.hung(), begun()), (2, 2), "no more threads than that");
    // A stop does not wait for them for ever.
    assert_eq!(ws.stop(Duration::from_millis(20)), 2);
    drop(ws);
    assert!(ids.iter().all(|i| state(&db, *i).0 == State::Waiting));
    drop(free);
}

#[test]
fn t338_stopping_waits_a_while_and_gives_back_the_rest() {
    let (_h, _d, db) = host();
    let l = quick();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let (began, running) = std::sync::mpsc::channel();
    let ws = Workers::start(
        db.clone(),
        l.clone(),
        2,
        Box::new(move |j, h| {
            if j.key == "stubborn" {
                began.send(()).unwrap();
                let _ = wait.lock().unwrap().recv();
                return End::Done("too late".into()).into();
            }
            while !h.stop() {
                std::thread::sleep(Duration::from_millis(2));
            }
            End::NotNow("the host is stopping".into(), Duration::ZERO).into()
        }),
    )
    .unwrap();
    let a = add(&db, &l, NewJob::new("polite", "k", 1)).unwrap().0;
    let b = add(&db, &l, NewJob::new("stubborn", "k", 2)).unwrap().0;
    let c = add(&db, &l, NewJob::new("later", "k", 1)).unwrap().0;
    wait_for("two run", || {
        [a, b].iter().all(|i| state(&db, *i).0 == State::Running)
    });
    running.recv_timeout(LONG).unwrap();
    // `later` may run too: two are allowed at once in one repository.
    // (Longer than a slow machine needs to end `polite`.)
    let left = ws.stop(Duration::from_secs(3));
    assert_eq!(left, 1);
    for id in [a, b, c] {
        assert_eq!(
            (state(&db, id).0, state(&db, id).1),
            (State::Waiting, 0),
            "job {id} lost a try"
        );
    }
    go.send(()).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        state(&db, b).0,
        State::Waiting,
        "its late answer does not count"
    );
}

#[test]
fn t338_a_new_host_takes_back_what_the_last_one_held() {
    let (_h, _d, db) = host();
    let l = quick();
    let id = add(&db, &l, NewJob::new("held", "k", 1)).unwrap().0;
    assert!(claim(&db, &l, b"the last host").is_some());
    let ws = Workers::start(db.clone(), l, 1, Box::new(|_, _| done().into())).unwrap();
    wait_for("it runs again", || state(&db, id).0 == State::Done);
    assert_eq!(state(&db, id).1, 2, "the try the last host died in counts");
    drop(ws);
}

/// What belongs to a job's end is in the same write: both or neither.
#[test]
fn t338_what_a_job_changes_counts_once_or_not_at_all() {
    let (_h, _d, db) = host();
    let ws = Workers::start(
        db.clone(),
        quick(),
        1,
        Box::new(|j, _| Did {
            then: None,
            end: done(),
            also: Some(Arc::new({
                let (id, bad) = (j.id, j.key == "bad" && j.tries == 1);
                move |tx: &Tx<'_>| {
                    tx.run("INSERT INTO done VALUES (?1)", [id])?;
                    if bad {
                        tx.run("INSERT INTO nowhere VALUES (1)", [])?;
                    }
                    Ok(())
                }
            })),
        }),
    )
    .unwrap();
    let a = add(&db, &quick(), NewJob::new("good", "k", 1)).unwrap().0;
    let b = add(&db, &quick(), NewJob::new("bad", "k", 1)).unwrap().0;
    wait_for("both end", || {
        [a, b]
            .iter()
            .all(|i| !matches!(state(&db, *i).0, State::Waiting | State::Running))
    });
    assert_eq!(
        (state(&db, a).0, state(&db, b).0),
        (State::Done, State::Dead)
    );
    let rows = db
        .read("done", |v| {
            v.all("SELECT job FROM done", [], |r| r.get::<_, i64>(0))
        })
        .unwrap();
    assert_eq!(rows, [a]);
    drop(ws);
}

// ---- kill -9 ----

/// Not a test: the host that the next one kills. Each job leaves one row, in
/// the write that ends it.
#[test]
#[ignore = "started by t338_kill_*"]
fn victim() {
    let Some(root) = std::env::var_os("SC_HOST_VICTIM") else {
        return;
    };
    let (_d, db) = open(Path::new(&root));
    let l = quick();
    let l2 = l.clone();
    act(&db, move |tx| jobs::recover(tx, &l2));
    std::thread::scope(|s| {
        let (db, l) = (&db, &l);
        s.spawn(move || {
            for i in 0..=i64::MAX {
                let key = format!("{}-{i}", std::process::id());
                if let Ok((id, _)) = add(
                    db,
                    l,
                    NewJob {
                        max_tries: 1000,
                        writes: i % 2 == 0,
                        ..NewJob::new(key, "k", i % 4)
                    },
                ) {
                    println!("asked {id}");
                }
            }
        });
        for _ in 0..3 {
            s.spawn(move || {
                loop {
                    let l = l.clone();
                    let Some(j) = claim(db, &l, b"victim") else {
                        continue;
                    };
                    let ended = act(db, move |tx| {
                        let mine = jobs::end(tx, &l, j.id, b"victim", End::Done("ok".into()))?;
                        if mine {
                            tx.run("INSERT INTO done VALUES (?1)", [j.id])?;
                        }
                        Ok(mine)
                    });
                    assert!(ended);
                }
            });
        }
    });
}

/// Rounds: a few in CI; `SC_HOST_KILLS=200` for a long run.
#[test]
fn t338_kill_9_loses_no_job_and_doubles_none() {
    use std::io::{BufRead, BufReader, Read};
    let (h, d, db) = host();
    drop((db, d));
    let rounds: u64 = std::env::var("SC_HOST_KILLS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(6);
    let mut asked: Vec<i64> = Vec::new();
    for round in 0..rounds {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "victim", "--ignored", "--nocapture"])
            .env("SC_HOST_VICTIM", &h.root)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut pipe = BufReader::new(child.stdout.take().unwrap());
        let (began, at_work) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut out = String::new();
            while out.matches("asked ").count() < 10 && pipe.read_line(&mut out).unwrap() > 0 {}
            let _ = began.send(());
            pipe.read_to_string(&mut out).unwrap();
            out
        });
        // The time counts from its tenth job, however slow this computer is.
        at_work.recv_timeout(LONG).unwrap();
        std::thread::sleep(Duration::from_millis(60 + (round * 7919) % 170));
        child.kill().unwrap();
        child.wait().unwrap();
        let out = reader.join().unwrap();
        asked.extend(out.split_inclusive('\n').filter_map(|l| {
            l.strip_suffix('\n')?
                .split("asked ")
                .nth(1)?
                .parse::<i64>()
                .ok()
        }));
    }
    let (_d, db) = open(&h.root);
    let l = quick();
    let l2 = l.clone();
    act(&db, move |tx| jobs::recover(tx, &l2));
    // What was left is still done.
    let until = Instant::now() + LONG;
    while db.read("left", jobs::counts).unwrap().waiting > 0 && Instant::now() < until {
        if let Some(j) = claim(&db, &l, b"last") {
            let l = l.clone();
            act(&db, move |tx| {
                tx.run("INSERT INTO done VALUES (?1)", [j.id])?;
                jobs::end(tx, &l, j.id, b"last", done())
            });
        }
    }
    let rows = db
        .read("done", |v| {
            v.all("SELECT job, count(*) FROM done GROUP BY job", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
        })
        .unwrap();
    let times: BTreeMap<i64, i64> = rows.into_iter().collect();
    assert!(
        asked.len() > 50,
        "the victim hardly worked: {}",
        asked.len()
    );
    for id in &asked {
        assert_eq!(times.get(id), Some(&1), "job {id}");
    }
    assert!(times.values().all(|n| *n == 1), "one was done twice");
}
