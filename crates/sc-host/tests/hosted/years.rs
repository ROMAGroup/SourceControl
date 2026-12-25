//! A repository as it is after years of work, written straight into a host's
//! directory: thousands of commits through the API would take hours.
#![allow(dead_code)] // each program uses a part of it

use sc::gov::{CheckRecord, CheckRun};
use sc::repo::Repo;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Files and directories in one directory.
const WIDE: usize = 37;

struct Tree {
    files: BTreeMap<String, String>,
    dirs: BTreeMap<String, String>,
}

pub struct Writer {
    sc: PathBuf,
}

impl Writer {
    /// Writes into the `.sc` of the repository at `root`.
    pub fn new(root: &Path) -> Writer {
        Writer {
            sc: root.join(".sc"),
        }
    }

    pub fn put(&self, kind: &str, body: &[u8]) -> String {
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

    pub fn commit(&self, parents: &[&str], tree: &str, n: u64, who: &str) -> String {
        let c = json!({
            "format": sc::repo::FORMAT, "parents": parents, "tree": tree,
            "message": format!("change {n}"), "by": { "person": who },
            "time": 1_600_000_000 + n * 60,
        });
        self.put("commit", c.to_string().as_bytes())
    }

    /// The result of one check, as `sc verify` writes it.
    pub fn checked(&self, repository: &str, commit: &str, base: &str, n: u64) {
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
pub fn history(
    r: &Repo,
    commits: usize,
    branches: usize,
    files: usize,
    checked: bool,
) -> Vec<String> {
    let w = Writer::new(r.root());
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

pub fn set_refs(r: &Repo, new: &BTreeMap<String, String>) {
    let p = r.root().join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    refs["head"] = "main".into();
    refs["branches"] = json!(new);
    std::fs::write(&p, refs.to_string()).unwrap();
}

/// Gives `to` what `tip` needs of `from`, as a pull long ago did.
pub fn copy_history(from: &Repo, to: &Repo, tip: &str) {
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

/// `n` commits on top of `branch`, which begins where the repository stands,
/// made without a network.
pub fn offline(r: &Repo, branch: &str, n: usize, checked: bool) {
    let w = Writer::new(r.root());
    let mut at = r.head().unwrap().unwrap();
    let tree = r.read_commit(&at).unwrap().tree;
    for n in 0..n {
        let new = w.commit(&[&at], &tree, 9_000_000 + n as u64, "bob");
        if checked {
            w.checked(r.id(), &new, &at, 9_000_000 + n as u64);
        }
        at = new;
    }
    let mut refs = r.branches().unwrap();
    refs.insert(branch.into(), at);
    let p = r.root().join(".sc/refs.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["branches"] = json!(refs);
    std::fs::write(&p, v.to_string()).unwrap();
}
