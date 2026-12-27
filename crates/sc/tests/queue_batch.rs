//! Several changes tested as one, at the same time, and finding the one that
//! breaks it (docs/queue.md). The promise is the same as for one.

mod beside;
mod queue_common;

use beside::side_by_side;
use queue_common::*;
use sc::repo::{CommitOpts, LanderOpts, QueueEntry, QueueState, Repo, Step};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn several(batch: usize, lanes: usize) -> LanderOpts {
    LanderOpts {
        batch,
        lanes,
        ..opts()
    }
}

/// The rules of `rules()`, and a file that counts the runs of the check.
struct Counted {
    q: Q,
    dir: tempfile::TempDir,
}

impl Counted {
    /// `more` runs in each check before the rest of it.
    fn new(more: &str) -> Counted {
        let dir = signals();
        let at = dir.path().display().to_string();
        // One file for each run: appending from several at once would lose some.
        let count = if cfg!(windows) {
            format!("mkdir \"{at}\\%RANDOM%%RANDOM%%RANDOM%\" & {more}")
        } else {
            format!("mktemp -d '{at}/XXXXXXXX' >/dev/null; {more}")
        };
        let rules = rules().replace("check tests ", &format!("check tests {count}"));
        Counted {
            q: Q::new(&rules),
            dir,
        }
    }

    fn runs(&self) -> usize {
        fs::read_dir(self.dir.path()).unwrap().count()
    }
}

fn put_many(q: &mut Q, n: usize, bad: &[usize]) -> Vec<QueueEntry> {
    (0..n)
        .map(|i| {
            let file = format!("f{i}");
            let mut files = vec![(file.as_str(), "x")];
            if bad.contains(&i) {
                files.push(("bad", "x"));
            }
            q.put(&format!("b{i}"), &files)
        })
        .collect()
}

#[test]
fn eight_changes_land_with_one_test() {
    let mut c = Counted::new("");
    let all = put_many(&mut c.q, 8, &[]);
    let mut l = c.q.lander_with(several(8, 1), None).unwrap();
    let step = l.step().unwrap();
    let ids: Vec<u64> = all.iter().map(|e| e.id).collect();
    assert!(
        matches!(&step, Step::Landed { entries, .. } if *entries == ids),
        "{step:?}"
    );
    assert_eq!(c.runs(), 1);
    for i in 0..8 {
        assert!(c.q.has(&format!("f{i}")));
    }
    // One landing, and each change keeps its author.
    let tip = c.q.tip();
    assert!(
        all.iter()
            .all(|e| c.q.entry(e.id).landed_as == Some(tip.clone()))
    );
    let log = c.q.hub().log(&tip, usize::MAX).unwrap();
    assert!(log[0].1.message.starts_with("Land #1 b0, #2 b1"));
    assert!(
        log.iter()
            .any(|(_, c)| c.message == "b3" && c.by == agent("claude"))
    );
    c.q.main_always_worked();
}

/// What is missing is said before anybody tries.
#[test]
fn status_says_why_nothing_can_land_here() {
    let q = Q::new("branch main\n");
    let said = |r: &Repo| r.queue_status("main").unwrap().cannot;
    let why = said(&q.w).unwrap();
    assert!(why.contains("no `check` line"), "{why}");
    // One with files checked out and no shared one behind it.
    let d = signals();
    let alone = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    let opts = CommitOpts {
        message: "first".into(),
        by: person("ann"),
        ..Default::default()
    };
    alone.commit(&opts, None).unwrap();
    let why = said(&alone).unwrap();
    assert!(why.contains("sc init --bare"), "{why}");
    assert_eq!(said(&Q::new(&rules()).w), None);
    // The shared one is gone: its folder is named, by its whole name (on
    // Windows the temporary folder can come with a short one).
    let hub = fs::canonicalize(&q.hub).unwrap();
    fs::rename(&q.hub, q.d.path().join("away")).unwrap();
    let e = q.w.queue_status("main").unwrap_err().to_string();
    assert!(e.contains(&hub.display().to_string()), "{e}");
}

#[test]
fn the_one_that_breaks_a_batch_is_found_and_the_rest_lands() {
    // (Two of them only say why it came back: by itself, and what it started
    // from.)
    for (lanes, most) in [(1, 9), (3, 14)] {
        let mut c = Counted::new("");
        let all = put_many(&mut c.q, 8, &[5]);
        let mut l = c.q.lander_with(several(8, lanes), None).unwrap();
        assert_eq!(drain(&mut l), None);
        for (i, e) in all.iter().enumerate() {
            let e = c.q.entry(e.id);
            let want = match i {
                5 => QueueState::SentBack,
                _ => QueueState::Landed,
            };
            assert_eq!((e.state, i), (want, i), "{:?}", e.why);
        }
        assert!(c.runs() <= most, "{} runs with {lanes} lanes", c.runs());
        c.q.main_always_worked();
    }
}

/// Neither is bad by itself; the later one is the one that does not land,
/// and it is told what it clashes with.
#[test]
fn two_that_clash_in_one_batch_and_with_what() {
    let mut q = Q::new(&rules());
    q.put("a", &[("f0", "x")]);
    let left = q.put("b", &[("left", "x")]);
    q.put("c", &[("f1", "x")]);
    let right = q.put("d", &[("right", "x")]);
    q.put("e", &[("f2", "x")]);
    let mut l = q.lander_with(several(8, 2), None).unwrap();
    assert_eq!(drain(&mut l), None);
    assert_eq!(q.state(left.id), QueueState::Landed);
    let e = q.entry(right.id);
    assert_eq!(e.state, QueueState::SentBack);
    let why = e.why.unwrap();
    let clash = why.clash.unwrap();
    assert!(
        clash.entries.contains(&left.id),
        "{clash:?} {}",
        why.summary
    );
    assert!(why.summary.contains("#2 b"), "{}", why.summary);
    q.main_always_worked();
}

/// Found among several landings, and told apart from one that is bad by
/// itself.
#[test]
fn what_a_change_clashes_with_is_found_among_what_landed() {
    // Those that landed one by one, and as one.
    for batch in [1, 8] {
        let mut q = Q::new(&rules());
        let late = q.branch("late", &[("right", "x")], &agent("claude"));
        assert!(!late.is_empty());
        q.branch("bad", &[("bad", "x")], &agent("claude"));
        let names = ["f0", "left", "f2", "f3", "f4"];
        for n in names {
            q.put(n, &[(n, "x")]);
        }
        let mut l = q.lander_with(several(batch, 1), None).unwrap();
        assert_eq!(drain(&mut l), None);
        let (late, bad) = (
            q.add("late", &agent("claude")),
            q.add("bad", &agent("claude")),
        );
        assert_eq!(drain(&mut l), None);
        let clash = |q: &Q, id| q.entry(id).why.unwrap().clash.unwrap();
        assert_eq!(clash(&q, late.id).entries, [2]);
        assert_eq!(clash(&q, bad.id).landed_as, None);
        // One that has all that landed can only fail by itself.
        let last = q.put("last", &[("bad", "x")]);
        assert_eq!(drain(&mut l), None);
        assert_eq!(clash(&q, last.id).landed_as, None);
    }
}

/// Lanes really run at the same time: no test ends before all four are there.
/// (By time, four of 2 s took 5.6 s together and 9.9 s one by one on a busy
/// Windows, and that says nothing about who ran beside whom.) With one lane
/// each is alone.
#[test]
fn lanes_run_together() {
    let me = std::env::current_exe().unwrap();
    for lanes in [1, 4] {
        let dir = signals();
        let mut q = Q::new(&format!(
            "branch main\ncheck meet echo meet && \"{}\" stand_in_check_that_meets --exact {MEETS}{lanes} \"{}\"\n",
            me.display(),
            dir.path().display()
        ));
        put_many(&mut q, 4, &[]);
        let mut l = q.lander_with(several(1, lanes), None).unwrap();
        assert_eq!(drain(&mut l), None);
        for (i, e) in (0..4).map(|i| (i, q.entry(i + 1))) {
            assert!(q.has(&format!("f{i}")), "{lanes}: {e:?}");
        }
        let there = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(there, 4, "each ran once, with {lanes}");
        q.main_always_worked_on(|_, _| true);
    }
}

const MEETS: &str = "lanes=";

/// Not a test: the check of `lanes_run_together`, which says with how many it
/// is to be and where they meet, as names of tests that there are not.
#[test]
fn stand_in_check_that_meets() {
    let args: Vec<String> = std::env::args().collect();
    let Some(at) = args.iter().position(|a| a.starts_with(MEETS)) else {
        return;
    };
    let lanes: usize = args[at][MEETS.len()..].parse().unwrap();
    let dir = PathBuf::from(&args[at + 1]);
    // (Its own number may be that of another one: a sandbox counts anew.)
    let mine = tempfile::Builder::new().tempfile_in(&dir).unwrap();
    let mine = mine
        .path()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let mine = |what: &str| dir.join(format!("{what}{mine}"));
    let all = |what: &str| {
        let names = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name());
        names
            .filter(|n| n.to_str().unwrap().starts_with(what))
            .count()
    };
    if lanes == 1 {
        // Whoever comes while another one is there finds it.
        assert_eq!(all("in"), 0, "not alone");
        fs::write(mine("in"), "").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(all("in"), 1, "not alone");
        return fs::rename(mine("in"), mine("was")).unwrap();
    }
    fs::write(mine("in"), "").unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    while all("in") < lanes {
        if Instant::now() > until {
            // Or the fourth of those that came one after another would find four.
            fs::remove_file(mine("in")).unwrap();
            panic!("nobody else came");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// T203 for a batch: one of several is taken out or replaced while they are
/// tested. It does not land, and the others do.
#[test]
fn t203_one_of_a_batch_changes_during_the_test() {
    for how in ["remove", "replace"] {
        // It lasts until the change is made; in `cmd`, long enough for that.
        let dir = signals();
        let go = dir.path().join("go");
        let slow = match cfg!(windows) {
            true => sleep(2),
            false => format!("while ! test -e '{}'; do sleep 0.02; done", go.display()),
        };
        let mut q = Q::new(&format!("branch main\ncheck slow {slow}\n"));
        let all = put_many(&mut q, 3, &[]);
        let mut l = q.lander_with(several(8, 1), None).unwrap();
        let t = std::thread::spawn(move || (l.step().unwrap(), l));
        let from = Instant::now();
        while q.w.queue_status("main").unwrap().trying.is_empty() {
            assert!(from.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(10));
        }
        let me = agent("claude");
        match how {
            "remove" => drop(q.w.queue_remove(all[1].id, &me).unwrap()),
            _ => {
                q.more("b1", &[("f1", "newer")], &me);
                q.add("b1", &me);
            }
        }
        // The one taken out: the lander looks at the line while it tests, and
        // stops by itself. The one replaced: the test ends before it looks.
        let from = Instant::now();
        while how == "remove" && !cfg!(windows) && !t.is_finished() {
            assert!(from.elapsed() < Duration::from_secs(20), "it tests on");
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::write(&go, "").unwrap();
        let (step, mut l) = t.join().unwrap();
        assert!(matches!(step, Step::Again { .. }), "{how}: {step:?}");
        assert_eq!(drain(&mut l), None);
        assert!(q.has("f0") && q.has("f2"), "{how}");
        match how {
            "remove" => assert!(!q.has("f1")),
            _ => {
                let now = q.hub().read_file(&q.tip(), "f1", None).unwrap();
                assert_eq!(now, b"newer");
            }
        }
    }
}

/// One that conflicts with another in the same batch waits for its own turn,
/// and is judged against what really landed.
#[test]
fn a_conflict_inside_a_batch_blames_only_the_later_one() {
    let mut q = Q::new(&rules());
    let a = q.put("a", &[("start", "one\n")]);
    let b = q.put("b", &[("start", "two\n")]);
    let c = q.put("c", &[("f", "x")]);
    assert_eq!(
        drain(&mut q.lander_with(several(8, 1), None).unwrap()),
        None
    );
    assert_eq!(q.state(a.id), QueueState::Landed);
    assert_eq!(q.state(c.id), QueueState::Landed);
    assert_eq!(q.entry(b.id).why.unwrap().kind, "conflict");
}

/// Whatever is in line, one by one, in batches or in lanes: the same land and
/// the same come back.
#[test]
fn batches_decide_the_same_as_one_by_one() {
    let ends = side_by_side([(1, 1), (4, 1), (3, 3)], |(batch, lanes)| {
        let mut q = Q::new(&rules());
        // (From a small generator, so that every run is the same.)
        let mut x: u32 = 7;
        for i in 0..14 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let f = format!("f{i}");
            let files: Vec<(&str, &str)> = match (x >> 16) % 7 {
                0 => vec![("bad", "x")],
                1 => vec![("left", "x"), (&f, "x")],
                2 => vec![("right", "x"), (&f, "x")],
                3 => vec![("start", &f)],
                _ => vec![(&f, "x")],
            };
            q.put(&format!("b{i}"), &files);
        }
        let mut l = q.lander_with(several(batch, lanes), None).unwrap();
        assert_eq!(drain(&mut l), None);
        q.main_always_worked();
        let landed: Vec<bool> = (1..=14).map(|i| q.state(i) == QueueState::Landed).collect();
        assert!((1..=14).all(|i| q.state(i) != QueueState::Waiting));
        landed
    });
    assert_eq!(ends[0], ends[1]);
    assert_eq!(ends[0], ends[2]);
}

/// Told to stop with several tests running: all of them end, and nobody is
/// blamed.
#[test]
fn stopping_ends_every_lane() {
    let mut q = Q::new(&format!("branch main\ncheck slow {}\n", sleep(30)));
    let all = put_many(&mut q, 3, &[]);
    let mut l = q.lander_with(several(1, 3), None).unwrap();
    let stop = l.stop_flag();
    let t = std::thread::spawn(move || l.step().is_err());
    let from = Instant::now();
    while q.w.queue_status("main").unwrap().trying.len() < 3 {
        assert!(from.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(10));
    }
    stop();
    assert!(t.join().unwrap());
    assert!(from.elapsed() < Duration::from_secs(20));
    for e in all {
        assert_eq!(
            (q.state(e.id), q.entry(e.id).failed),
            (QueueState::Waiting, 0)
        );
    }
}
