//! What a host does with a repository as it is after years of work: how long
//! each step takes, and where one stops. `TMPDIR=<disk> cargo run --release
//! -p sc-host --example years -- [commits] [branches] [files] [locks]
//! [0: without check results]`.
//!
//! The history is written straight into the hosted repository, one check
//! result for each commit, as the lander leaves them. Docs: docs/host.md,
//! "How large a repository may get".

#[path = "../tests/hosted/mod.rs"]
mod hosted;

use hosted::*;
use sc::gov::{CheckRecord, CheckRun};
use sc::remote::Remote;
use sc::repo::{By, CommitOpts, Repo};
use sc_host::accounts::{self, Permission::*};
use sc_host::{backup, dir, whole};
use serde_json::json;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::path::PathBuf;
use std::time::Instant;

/// Files and directories in one directory.
const WIDE: usize = 37;

fn by(person: &str) -> By {
    By {
        person: Some(person.into()),
        ..By::default()
    }
}

struct Tree {
    files: BTreeMap<String, String>,
    dirs: BTreeMap<String, String>,
}

struct Writer {
    sc: PathBuf,
}

impl Writer {
    fn put(&self, kind: &str, body: &[u8]) -> String {
        let raw = [format!("sc-{kind}\n").as_bytes(), body].concat();
        let id = blake3::hash(&raw).to_hex().to_string();
        let shard = self.sc.join("objects").join(&id[..2]);
        std::fs::create_dir_all(&shard).unwrap();
        std::fs::write(shard.join(&id[2..]), raw).unwrap();
        id
    }

    fn tree(&self, t: &Tree) -> String {
        let v = match t.dirs.is_empty() {
            true => json!({ "files": t.files }),
            false => json!({ "files": t.files, "dirs": t.dirs }),
        };
        self.put("tree", v.to_string().as_bytes())
    }

    fn commit(&self, parents: &[&str], tree: &str, n: u64, who: &str) -> String {
        let c = json!({
            "format": sc::repo::FORMAT, "parents": parents, "tree": tree,
            "message": format!("change {n}"), "by": { "person": who },
            "time": 1_600_000_000 + n * 60,
        });
        self.put("commit", c.to_string().as_bytes())
    }

    /// The result of one check, as `sc verify` writes it.
    fn checked(&self, repository: &str, commit: &str, base: &str, n: u64) {
        let r = CheckRecord {
            format: 1,
            repository: repository.into(),
            commit: commit.into(),
            into: "main".into(),
            base: Some(base.into()),
            checks: ["tests", "lint"].map(run).into(),
            replay: "not-needed".into(),
            restored: vec![],
            held_out: 0,
            replay_checks: vec![],
            audits: vec![],
            time: 1_600_000_000 + n * 60 + 30,
            runner: None,
            key: None,
            sig: None,
        };
        let at = self.sc.join("checks");
        std::fs::create_dir_all(&at).unwrap();
        let line = serde_json::to_string(&r).unwrap() + "\n";
        std::fs::write(at.join(format!("{commit}.jsonl")), line).unwrap();
    }
}

fn run(name: &str) -> CheckRun {
    CheckRun {
        name: name.into(),
        command: format!("cargo xtask {name}"),
        ok: true,
        exit: Some(0),
        ms: 61_000,
        output_hash: String::new(),
        tail: String::new(),
    }
}

/// `files` files in directories two deep, `commits` commits that change one
/// each, and `branches` branches with a commit of their own, all along the way.
fn history(r: &Repo, commits: usize, branches: usize, files: usize, checked: bool) -> Vec<String> {
    let w = Writer {
        sc: r.root().join(".sc"),
    };
    let rules = w.put("blob", b"public **\n");
    let checks = w.put("blob", b"check tests cargo xtask tests\n");
    let mut leaves: Vec<Tree> = Vec::new();
    for n in 0..files {
        if n % WIDE == 0 {
            leaves.push(Tree {
                files: BTreeMap::new(),
                dirs: BTreeMap::new(),
            });
        }
        let id = w.put("blob", format!("file {n}\n").as_bytes());
        let leaf = leaves.last_mut().unwrap();
        leaf.files.insert(format!("f{:02}.rs", n % WIDE), id);
    }
    let mut mids: Vec<Tree> = Vec::new();
    for (n, l) in leaves.iter().enumerate() {
        if n % WIDE == 0 {
            mids.push(Tree {
                files: BTreeMap::new(),
                dirs: BTreeMap::new(),
            });
        }
        let mid = mids.last_mut().unwrap();
        mid.dirs.insert(format!("d{:02}", n % WIDE), w.tree(l));
    }
    let mut root = Tree {
        files: [
            (".sc-visibility".to_string(), rules),
            (".sc-governance".to_string(), checks),
        ]
        .into(),
        dirs: BTreeMap::new(),
    };
    for (n, m) in mids.iter().enumerate() {
        root.dirs.insert(format!("part{n:03}"), w.tree(m));
    }
    let mut main = vec![w.commit(&[], &w.tree(&root), 0, "ada")];
    let mut refs = BTreeMap::new();
    let every = commits.div_ceil(branches.max(1)).max(1);
    let own = branches.div_ceil(commits.max(1)).max(1);
    for n in 1..commits {
        let f = n * 7919 % files;
        let id = w.put("blob", format!("file {f}, change {n}\n").as_bytes());
        let (leaf, mid) = (f / WIDE, f / WIDE / WIDE);
        let name = format!("f{:02}.rs", f % WIDE);
        leaves[leaf].files.insert(name, id);
        let d = w.tree(&leaves[leaf]);
        mids[mid].dirs.insert(format!("d{:02}", leaf % WIDE), d);
        root.dirs
            .insert(format!("part{mid:03}"), w.tree(&mids[mid]));
        let tree = w.tree(&root);
        let before = main.last().unwrap().clone();
        let c = w.commit(&[&before], &tree, n as u64, "ada");
        if checked {
            w.checked(r.id(), &c, &before, n as u64);
        }
        if n % every == 0 {
            for k in 0..own {
                if refs.len() < branches {
                    let b = w.commit(&[&c], &tree, (n * 10 + k) as u64, "bob");
                    refs.insert(format!("agent/task-{n:06}-{k}"), b);
                }
            }
        }
        main.push(c);
    }
    refs.insert("main".into(), main.last().unwrap().clone());
    set_refs(r, &refs);
    main
}

fn set_refs(r: &Repo, new: &BTreeMap<String, String>) {
    let p = r.root().join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    refs["head"] = "main".into();
    refs["branches"] = json!(new);
    std::fs::write(&p, refs.to_string()).unwrap();
}

fn timed<T, E: Debug>(what: &str, f: impl FnOnce() -> Result<T, E>) -> Option<T> {
    let t = Instant::now();
    let done = f();
    let took = t.elapsed().as_secs_f64();
    match done {
        Ok(v) => {
            println!("{what:<44} {took:>8.2} s");
            Some(v)
        }
        Err(e) => {
            let e: String = format!("{e:?}").chars().take(300).collect();
            println!("{what:<44} {took:>8.2} s  STOPS: {e}");
            None
        }
    }
}

fn change(r: &Repo, file: &str, text: &str, who: &str) -> String {
    std::fs::write(r.root().join(file), text).unwrap();
    let o = CommitOpts {
        message: text.into(),
        by: by(who),
        allow_exposure: false,
        skip_private: false,
    };
    r.commit(&o, None).unwrap().id
}

fn main() {
    let n: Vec<usize> = (std::env::args().skip(1))
        .map(|a| a.parse().expect("a number"))
        .collect();
    let of = |i: usize, usual: usize| n.get(i).copied().unwrap_or(usual);
    let (commits, branches) = (of(0, 20_000), of(1, 5_000));
    let (files, locks) = (of(2, 50_000), of(3, 5_000));
    let checked = of(4, 1) == 1;
    println!("{commits} commits, {branches} branches, {files} files, {locks} locks");

    let rt = tokio::runtime::Runtime::new().unwrap();
    let h = rt.block_on(start(|_| {}));
    h.db.write("more", LONG, |tx| {
        accounts::set_grant(tx, "bob", "game", Some(Push))
    })
    .unwrap();
    let tmp = std::fs::canonicalize(h.tmp.path()).unwrap();
    let hosted = Repo::open(&data(&h.tmp).join("repositories/1")).unwrap();
    let main = timed("(making it)", || {
        Ok::<_, ()>(history(&hosted, commits, branches, files, checked))
    })
    .unwrap();
    let hosted = Repo::open(hosted.root()).unwrap();
    let (ada, bob) = (h.token("ada").1, h.token("bob").1);
    let url = format!("sc://localhost:{}/game", h.at.port);
    let far = |token: &str| Remote::new(&url, h.at.ca.clone(), token).unwrap();
    let paths: Vec<String> = (0..locks)
        .map(|n| format!("part{:03}/d00/art-{n}.bin", n % 30))
        .collect();
    timed("take the locks, 1000 at a time", || {
        paths
            .chunks(1000)
            .try_for_each(|c| hosted.take_locks(c, "at work", &by("ada")).map(|_| ()))
    });

    let c = timed("clone", || {
        far(&ada).clone_to(&url, &tmp.join("c"), &by("ada"), None)
    });
    let Some((c, _)) = c else { return };
    change(&c, "part000/d00/f00.rs", "small\n", "ada");
    timed("push one commit", || far(&ada).push(&c, "main"));
    let last = c.head().unwrap().unwrap();
    timed("pull nothing", || {
        far(&ada).pull(&c, "main", false, &by("ada"), None)
    });

    // Someone who was away for all but the first hundredth.
    let old = Repo::new_clone(&tmp.join("old"), hosted.id(), "main", &url).unwrap();
    set_refs(&old, &BTreeMap::new());
    let first = main[commits / 100].clone();
    let early = timed("(someone who was away)", || {
        copy_history(&hosted, &old, &first);
        Ok::<_, ()>(())
    });
    early.unwrap();
    let old = Repo::open(old.root()).unwrap();
    old.switch("main", None, false, &by("bob")).unwrap();
    timed("pull after a long time", || {
        far(&bob).pull(&old, "main", false, &by("bob"), None)
    });

    // And someone who worked without a network.
    old.switch("offline", None, true, &by("bob")).unwrap();
    let w = Writer {
        sc: old.root().join(".sc"),
    };
    let mut at = old.head().unwrap().unwrap();
    let tree = old.read_commit(&at).unwrap().tree;
    let many = (commits / 10).max(1);
    for n in 0..many {
        let new = w.commit(&[&at], &tree, 9_000_000 + n as u64, "bob");
        if checked {
            w.checked(old.id(), &new, &at, 9_000_000 + n as u64);
        }
        at = new;
    }
    let mut refs = old.branches().unwrap();
    refs.insert("offline".into(), at);
    let p = old.root().join(".sc/refs.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["branches"] = json!(refs);
    std::fs::write(&p, v.to_string()).unwrap();
    let old = Repo::open(old.root()).unwrap();
    timed(&format!("push {many} commits made offline"), || {
        far(&bob).push(&old, "offline")
    });
    timed("land them", || far(&bob).land(&old, "offline", "main"));

    // The lander's first copy, and after one branch moved.
    timed("put a branch in line", || {
        far(&ada).pull(&c, "main", false, &by("ada"), None)?;
        c.switch("one-more", None, true, &by("ada")).unwrap();
        change(&c, "part000/d00/f01.rs", "one more\n", "ada");
        far(&ada).push(&c, "one-more")?;
        far(&ada).queue_add(&c, "one-more", "main", "")
    });
    use sc::repo::Far;
    let copy = Repo::lander_copy(&tmp.join("lander"), hosted.id(), &url).unwrap();
    let landing = sc::remote::Landing::new(far(&bob), "l".into(), None);
    timed("the lander's first copy", || landing.refresh(&copy));
    timed("the lander asks again", || landing.refresh(&copy));
    change(&c, "part000/d00/f02.rs", "and more\n", "ada");
    far(&ada).push(&c, "one-more").unwrap();
    timed("the lander, after a push", || landing.refresh(&copy));

    timed("all locks", || far(&bob).locks(&old));
    timed("the log of locks", || far(&bob).lock_log());
    timed("evidence of the last 100", || {
        let since = 1_600_000_000 + commits.saturating_sub(100) as u64 * 60;
        hosted.evidence("main", since, None)
    });

    let (at, back) = (tmp.join("copy"), tmp.join("back"));
    std::fs::create_dir(&at).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let kept = backup::Keep::default();
    let d = dir::DataDir::for_command(&data(&h.tmp)).unwrap();
    let made = timed("first backup", || whole::backup(&d, &at, kept, true));
    timed("next backup", || whole::backup(&d, &at, kept, false));
    if let Some(m) = made {
        println!("  {} problems {:?}", m.problems.len(), m.problems.first());
    }
    timed("restore", || whole::restore(&back, &at, None, true));
    println!("(main was at {})", &last[..12]);
    rt.block_on(h.end());
}

/// Gives `to` what `tip` needs of `from`, as an old pull did.
fn copy_history(from: &Repo, to: &Repo, tip: &str) {
    for id in from.outgoing(&[tip.to_string()], &[]).unwrap().objects {
        let at = to.root().join(".sc/objects").join(&id[..2]);
        std::fs::create_dir_all(&at).unwrap();
        std::fs::copy(from.object_file(&id).unwrap(), at.join(&id[2..])).unwrap();
    }
    set_refs(to, &[("main".to_string(), tip.to_string())].into());
    // On no branch yet, so that a switch writes the files.
    let p = to.root().join(".sc/refs.json");
    let refs = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, refs.replace(r#""head":"main""#, r#""head":"none""#)).unwrap();
}
