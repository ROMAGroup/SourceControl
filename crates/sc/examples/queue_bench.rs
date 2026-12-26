//! Many changes for one protected branch: by hand, and through the landing
//! queue. `cargo run --release -p sc --example queue_bench [changes] [seconds]
//! [one in how many is broken]` (defaults: 32, 1, 16). The check only waits, so
//! the numbers are about how often it has to run, not about this computer.
//! Two of the changes only break together.

use sc::repo::{By, CommitOpts, Lander, LanderOpts, QueueState, Repo, RepoError, Step};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

fn by(i: usize) -> By {
    By {
        person: Some("bench".into()),
        agent: Some(format!("agent-{i}")),
        model: None,
    }
}

fn commit(r: &Repo, m: &str, by: &By) {
    let opts = CommitOpts {
        message: m.into(),
        by: by.clone(),
        ..Default::default()
    };
    r.commit(&opts, None).expect("commit");
}

/// A shared repository, and a clone for every change with it on a branch.
fn set_up(d: &Path, n: usize, secs: u32, broken: usize) -> (PathBuf, Vec<Repo>) {
    let hub = d.join("hub");
    let first = d.join("first");
    fs::create_dir_all(&first).unwrap();
    let r = Repo::init(&first).unwrap();
    let runs = d.join("runs");
    fs::create_dir(&runs).unwrap();
    let rules = format!(
        "branch main\ncheck tests mktemp -d '{}/XXXXXXXX' >/dev/null; sleep {secs}; ! test -e bad && ! {{ test -e left && test -e right; }}\n",
        runs.display()
    );
    fs::write(first.join(".sc-visibility"), "public **\n").unwrap();
    fs::write(first.join(".sc-governance"), rules).unwrap();
    commit(&r, "start", &by(0));
    Repo::init_bare(&hub, None).unwrap();
    r.push(&hub, "main", &by(0), None, None).unwrap();
    let clones = (0..n).map(|i| {
        let dir = d.join(format!("c{i}"));
        let (c, _) = Repo::clone_from(&hub, &dir, &by(i), None, None).unwrap();
        c.switch("work", None, true, &by(i)).unwrap();
        let name = match i {
            _ if i % broken == broken - 3 => "bad".to_string(),
            1 => "left".into(),
            2 => "right".into(),
            _ => format!("f{i}"),
        };
        fs::write(dir.join(name), "x").unwrap();
        commit(&c, &format!("change {i}"), &by(i));
        c
    });
    let clones = clones.collect();
    (hub, clones)
}

/// What an agent does today on a protected branch: bring in `main`, prove the
/// result, merge, push, and start over when someone was faster.
fn by_hand(clones: &[Repo], hub: &Path) -> usize {
    let landed = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for (i, c) in clones.iter().enumerate() {
            let (landed, by) = (&landed, by(i));
            s.spawn(move || {
                loop {
                    c.switch("main", None, false, &by).unwrap();
                    c.pull(hub, "main", true, &by, None, None).unwrap();
                    c.switch("work", None, false, &by).unwrap();
                    c.merge("main", &by, None).unwrap();
                    let proof = c.verify("work", "main", None, &by, None).unwrap();
                    if !proof.record.passed() {
                        return;
                    }
                    c.switch("main", None, false, &by).unwrap();
                    c.merge("work", &by, None).unwrap();
                    match c.push(hub, "main", &by, None, None) {
                        Ok(_) => {
                            landed.fetch_add(1, SeqCst);
                            return;
                        }
                        Err(RepoError::Behind(_)) => {}
                        Err(e) => panic!("{e}"),
                    }
                }
            });
        }
    });
    landed.into_inner()
}

fn by_queue(clones: &[Repo], hub: &Path, d: &Path, opts: LanderOpts) -> usize {
    for (i, c) in clones.iter().enumerate() {
        let (b, name) = (by(i), format!("work-{i}"));
        c.create_branch(&name, Some("work"), &b).unwrap();
        c.queue_add(&name, "main", "", &b, None, None).unwrap();
    }
    let who = By {
        person: Some("bench".into()),
        ..Default::default()
    };
    let mut l = Lander::start(hub, &d.join("bench"), opts, &who, None, None, None).unwrap();
    while !matches!(l.step().unwrap(), Step::Idle { .. }) {
        // The last ones only say more about what was sent back.
        if clones[0].queue_status("main").unwrap().waiting.is_empty() {
            break;
        }
    }
    let s = clones[0].queue_status("main").unwrap();
    let landed = s.recent.iter().filter(|e| e.state == QueueState::Landed);
    landed.count()
}

fn main() {
    let mut args = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("a number"));
    let n: usize = args.next().unwrap_or(32) as usize;
    let secs: u32 = args.next().unwrap_or(1);
    let broken = args.next().unwrap_or(16).max(4) as usize;
    println!("{n} changes, a check of {secs} s, one in {broken} broken\n");
    println!("{:<34} {:>8} {:>6} {:>7}", "", "seconds", "tests", "landed");
    let opts = |batch, lanes| LanderOpts {
        batch,
        lanes,
        ..Default::default()
    };
    let ways: [(&str, Option<LanderOpts>); 5] = [
        ("by hand, all at once", None),
        ("queue, one by one", Some(opts(1, 1))),
        ("queue, 8 as one", Some(opts(8, 1))),
        ("queue, one by one, 4 lanes", Some(opts(1, 4))),
        ("queue, 8 as one, 4 lanes", Some(opts(8, 4))),
    ];
    for (name, way) in ways {
        let d = tempfile::tempdir().unwrap();
        let (hub, clones) = set_up(d.path(), n, secs, broken);
        let t = Instant::now();
        let landed = match way {
            None => by_hand(&clones, &hub),
            Some(mut o) => {
                // In the sandbox, where `sc` is there to be put in it.
                let sc = std::env::current_exe().unwrap();
                let sc = sc.ancestors().map(|d| d.join("sc")).find(|p| p.is_file());
                o.whole_computer = sc.is_none();
                o.program = sc;
                o.write.push(d.path().join("runs"));
                by_queue(&clones, &hub, d.path(), o)
            }
        };
        let took: Duration = t.elapsed();
        let runs = fs::read_dir(d.path().join("runs")).unwrap().count();
        println!(
            "{name:<34} {:>8.1} {runs:>6} {landed:>7}",
            took.as_secs_f64()
        );
    }
}
