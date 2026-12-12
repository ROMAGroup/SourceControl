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
    timed("fsck (every object)", || r.fsck().unwrap());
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
