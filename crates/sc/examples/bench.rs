//! Speed benchmark: `cargo xtask bench` (release build). Prints one line per
//! operation with the time taken, so speed claims in PRs have numbers.
//! Public files only: vault speed is measured by its own tests.

use sc::repo::{By, CommitOpts, Repo};
use std::fs;
use std::path::Path;
use std::time::Instant;

fn timed<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let r = f();
    println!("{name:<52} {:>10.2} ms", t.elapsed().as_secs_f64() * 1000.0);
    r
}

fn by() -> By {
    By {
        person: Some("bench".into()),
        agent: Some("bench-agent".into()),
        model: None,
    }
}

fn commit(r: &Repo, m: &str) -> String {
    r.commit(
        &CommitOpts {
            message: m.into(),
            by: by(),
            ..Default::default()
        },
        None,
    )
    .expect("commit")
    .id
}

fn fill(root: &Path, files: usize) {
    for i in 0..files {
        let d = root.join(format!("src/m{:02}", i % 50));
        fs::create_dir_all(&d).unwrap();
        let body: String = (0..40)
            .map(|l| format!("fn f{i}_{l}() -> u32 {{ {} }}\n", i * 31 + l))
            .collect();
        fs::write(d.join(format!("f{i}.rs")), body).unwrap();
    }
}

fn main() {
    let files: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(2000);
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("work");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    fill(&root, files);
    println!("{files} files, about 1.5 KB each\n");
    timed("first commit (every file is new)", || commit(&r, "first"));
    timed(
        "status right after (files too new to trust the cache)",
        || r.status().unwrap(),
    );
    // The stat cache trusts a file once it is two seconds older than the cache.
    std::thread::sleep(std::time::Duration::from_millis(2200));
    r.status().unwrap();
    timed("status, nothing changed", || r.status().unwrap());
    fs::write(root.join("src/m00/f0.rs"), "fn changed() {}\n").unwrap();
    timed("status, 1 file changed", || r.status().unwrap());
    timed("commit, 1 file changed", || commit(&r, "one"));
    timed("100 commits of 1 file each", || {
        for i in 0..100 {
            fs::write(root.join("src/m01/f1.rs"), format!("fn v{i}() {{}}\n")).unwrap();
            commit(&r, "small");
        }
    });
    let head = r.head().unwrap().unwrap();
    timed("log of 102 commits", || r.log(&head, usize::MAX).unwrap());
    timed("branch + switch", || {
        r.switch("feature", None, true, &by()).unwrap()
    });
    fs::write(root.join("src/m02/f2.rs"), "fn feature() {}\n").unwrap();
    commit(&r, "feature");
    r.switch("main", None, false, &by()).unwrap();
    fs::write(root.join("src/m03/f3.rs"), "fn main_side() {}\n").unwrap();
    commit(&r, "main side");
    timed("merge (two sides, no conflict)", || {
        r.merge("feature", &by(), None).unwrap()
    });
    sync_bench(&r, d.path());
    git_bench(&r, d.path());
    timed("fsck (every object)", || r.fsck().unwrap());
    agents_bench(d.path(), 100);
    for n in [10, 300, 1200] {
        branches_bench(d.path(), n);
    }
    for n in [10, 1500, 6000] {
        history_bench(d.path(), n);
    }
}

/// RA-8 / T92: landing one change that fast-forwards `main`, which has `n`
/// commits of history. Median of 9.
fn history_bench(dir: &Path, n: usize) {
    let base = dir.join(format!("history-{n}"));
    let seed = base.join("seed");
    fs::create_dir_all(&seed).unwrap();
    let r = Repo::init(&seed).unwrap();
    fs::write(seed.join(".sc-visibility"), "public **\n").unwrap();
    for i in 0..n {
        fs::write(seed.join("h.txt"), format!("{i}\n")).unwrap();
        commit(&r, "h");
    }
    let hub = base.join("hub");
    Repo::init_bare(&hub, None).unwrap();
    r.push(&hub, "main", &by(), None, None).unwrap();
    let mut times = Vec::new();
    for i in 0..9 {
        let b = format!("next/{i}");
        r.switch(&b, None, true, &by()).unwrap();
        fs::write(seed.join(format!("n{i}.txt")), "next\n").unwrap();
        commit(&r, "next");
        let t0 = Instant::now();
        let res = r.land(&hub, &b, "main", &by(), None, None).unwrap();
        times.push(t0.elapsed());
        assert_eq!(res.outcome, "fast-forward");
        r.switch("main", None, false, &by()).unwrap();
        r.pull(&hub, "main", false, &by(), None, None).unwrap();
    }
    times.sort();
    let label = format!("land 1 change, {n} commits of history (median of 9)");
    println!("{label:<55}{:>10.2} ms", times[4].as_secs_f64() * 1e3);
    // From a clone in which someone else has landed since, as every agent's is.
    let (c, _) = Repo::clone_from(&hub, &base.join("behind"), &by(), None, None).unwrap();
    let mut times = Vec::new();
    for i in 0..9 {
        fs::write(seed.join(format!("m{i}.txt")), "more\n").unwrap();
        commit(&r, "more");
        r.push(&hub, "main", &by(), None, None).unwrap();
        let b = format!("behind/{i}");
        c.switch(&b, None, true, &by()).unwrap();
        fs::write(c.root().join(format!("c{i}.txt")), "mine\n").unwrap();
        commit(&c, "mine");
        let t0 = Instant::now();
        c.push(&hub, &b, &by(), None, None).unwrap();
        times.push(t0.elapsed());
        c.switch("main", None, false, &by()).unwrap();
    }
    times.sort();
    let label = format!("push from a clone that is behind, {n} commits");
    println!("{label:<55}{:>10.2} ms", times[4].as_secs_f64() * 1e3);
}

/// Issue #30: landing one small change on a remote that already holds `n`
/// branches (one per finished agent task, each with its own commit). Median
/// of 9 landings.
fn branches_bench(dir: &Path, n: usize) {
    let base = dir.join(format!("branches-{n}"));
    let seed = base.join("seed");
    fs::create_dir_all(&seed).unwrap();
    let r = Repo::init(&seed).unwrap();
    fs::write(seed.join(".sc-visibility"), "public **\n").unwrap();
    fs::write(seed.join("README"), "start\n").unwrap();
    commit(&r, "start");
    let hub = base.join("hub");
    Repo::init_bare(&hub, None).unwrap();
    r.push(&hub, "main", &by(), None, None).unwrap();
    for i in 0..n {
        let b = format!("task/{i}");
        r.switch(&b, None, true, &by()).unwrap();
        fs::write(seed.join(format!("t{i}.txt")), "done\n").unwrap();
        commit(&r, "task");
        r.push(&hub, &b, &by(), None, None).unwrap();
        r.switch("main", None, false, &by()).unwrap();
    }
    let mut times = Vec::new();
    for i in 0..9 {
        let b = format!("next/{i}");
        r.switch(&b, None, true, &by()).unwrap();
        fs::write(seed.join(format!("n{i}.txt")), "next\n").unwrap();
        commit(&r, "next");
        let t0 = Instant::now();
        r.land(&hub, &b, "main", &by(), None, None).unwrap();
        times.push(t0.elapsed());
        r.switch("main", None, false, &by()).unwrap();
        r.pull(&hub, "main", false, &by(), None, None).unwrap();
    }
    times.sort();
    let label = format!("land 1 change, {n} branches on the remote (median of 9)");
    println!("{label:<55}{:>10.2} ms", times[4].as_secs_f64() * 1e3);
}

/// BUILD.md section 1: `n` agents, each with its own clone of a small
/// repository, land a branch on `main` at the same moment: once with
/// `sc land` (the remote merges), once the old way (pull, merge, push,
/// retry on a race). Prints total time, landings per second, and the
/// slowest agent's wait.
fn agents_bench(dir: &Path, n: usize) {
    use std::sync::{Arc, Barrier};
    for how in ["land", "pull+merge+push"] {
        let base = dir.join(format!("agents-{}", how.len()));
        let seed = base.join("seed");
        fs::create_dir_all(&seed).unwrap();
        let r = Repo::init(&seed).unwrap();
        fs::write(seed.join(".sc-visibility"), "public **\n").unwrap();
        fs::write(seed.join("README"), "start\n").unwrap();
        commit(&r, "start");
        let hub = base.join("hub");
        Repo::init_bare(&hub, None).unwrap();
        r.push(&hub, "main", &by(), None, None).unwrap();
        let clones: Vec<_> = (0..n)
            .map(|i| {
                let dst = base.join(format!("a{i}"));
                let (c, _) = Repo::clone_from(&hub, &dst, &by(), None, None).unwrap();
                c.switch(&format!("agent/{i}"), None, true, &by()).unwrap();
                fs::write(dst.join(format!("w{i}.txt")), "work\n").unwrap();
                commit(&c, "work");
                c
            })
            .collect();
        let gate = Arc::new(Barrier::new(n));
        let start = Instant::now();
        let waits: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = clones
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let gate = gate.clone();
                    let hub = hub.clone();
                    s.spawn(move || {
                        let b = format!("agent/{i}");
                        gate.wait();
                        let t0 = Instant::now();
                        if how == "land" {
                            c.land(&hub, &b, "main", &by(), None, None).unwrap();
                        } else {
                            c.push(&hub, &b, &by(), None, None).unwrap();
                            c.switch("main", None, false, &by()).unwrap();
                            loop {
                                c.pull(&hub, "main", true, &by(), None, None).unwrap();
                                c.merge(&b, &by(), None).unwrap();
                                if c.push(&hub, "main", &by(), None, None).is_ok() {
                                    break;
                                }
                            }
                        }
                        t0.elapsed()
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let total = start.elapsed();
        let slowest = waits.iter().max().unwrap();
        println!(
            "{n} agents land at once ({how}){:>width$}{:>10.2} ms  ({:.1}/s, slowest agent {:.0} ms)",
            "",
            total.as_secs_f64() * 1e3,
            n as f64 / total.as_secs_f64(),
            slowest.as_secs_f64() * 1e3,
            width = 34usize.saturating_sub(how.len()),
        );
    }
}

fn sync_bench(r: &Repo, dir: &Path) {
    let hub = dir.join("hub");
    fs::create_dir_all(&hub).unwrap();
    Repo::init_bare(&hub, Some(r.id())).unwrap();
    timed("push everything to an empty remote", || {
        r.push(&hub, "main", &by(), None, None).unwrap()
    });
    timed("push again, nothing new", || {
        r.push(&hub, "main", &by(), None, None).unwrap()
    });
    let other = dir.join("clone");
    let (c, _) = timed("clone from the remote", || {
        Repo::clone_from(&hub, &other, &by(), None, None).unwrap()
    });
    fs::write(r.root().join("src/m04/f4.rs"), "fn pushed() {}\n").unwrap();
    commit(r, "to push");
    timed("push 1 small commit", || {
        r.push(&hub, "main", &by(), None, None).unwrap()
    });
    timed("pull 1 small commit (updates the files)", || {
        c.pull(&hub, "main", false, &by(), None, None).unwrap()
    });
    timed("pull again, nothing new", || {
        c.pull(&hub, "main", false, &by(), None, None).unwrap()
    });
    for i in 0..20 {
        fs::write(r.root().join("src/m05/f5.rs"), format!("fn v{i}() {{}}\n")).unwrap();
        commit(r, "burst");
    }
    timed("push 20 small commits at once", || {
        r.push(&hub, "main", &by(), None, None).unwrap()
    });
    timed("pull 20 small commits at once", || {
        c.pull(&hub, "main", false, &by(), None, None).unwrap()
    });
}

/// BUILD.md section 11: this history out to Git, back in, and out again.
/// Skipped when `git` is not installed.
fn git_bench(r: &Repo, dir: &Path) {
    let has_git = std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_git {
        println!("git bridge: skipped (git not installed)");
        return;
    }
    let n = r
        .log(&r.head().unwrap().unwrap(), usize::MAX)
        .unwrap()
        .len();
    let g1 = dir.join("bench-export.git");
    timed(&format!("git export, {n} commits, new repository"), || {
        r.export_git(&g1, &[]).unwrap()
    });
    let root = dir.join("bench-import");
    fs::create_dir_all(&root).unwrap();
    let r2 = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    let opts = sc::repo::ImportOpts::default();
    timed(&format!("git import, {n} commits, with checkout"), || {
        r2.import_git(&g1, &opts, &by(), None).unwrap()
    });
    timed("git import again, nothing new", || {
        r2.import_git(&g1, &opts, &by(), None).unwrap()
    });
    let g2 = dir.join("bench-export2.git");
    let res = timed("git export of the imported history", || {
        r2.export_git(&g2, &[]).unwrap()
    });
    println!(
        "  round trip: {} of {} commits identical in Git",
        res.identical, res.commits
    );
}
