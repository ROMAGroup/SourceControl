//! Third review of PR #43 (head 3a6135e) (receive-side names, hub pull). Each test asserts the
//! non-regressing behaviour; a failing test is a confirmed defect.
//! Helpers copied from `redteam_receive_names.rs`.

#![allow(dead_code)]

use sc::repo::{By, CommitOpts, Repo};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

struct Lab {
    _d: tempfile::TempDir,
    root: PathBuf,
    hub: PathBuf,
    repo: Repo,
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

fn write_obj(root: &Path, kind: &str, data: &[u8]) -> String {
    let mut full = format!("sc-{kind}\n").into_bytes();
    full.extend_from_slice(data);
    let id = sc::crypto::hex(blake3::hash(&full).as_bytes());
    let p = root.join(".sc/objects").join(&id[..2]);
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join(&id[2..]), full).unwrap();
    id
}

/// A nested tree object for `paths` (all with the same blob), written into
/// `root`'s object store. `policy` is the `.sc-visibility` content.
fn mk_tree(root: &Path, paths: &[&str], policy: &str) -> String {
    let blob = write_obj(root, "blob", b"data");
    let pol = write_obj(root, "blob", policy.as_bytes());
    let mut all: Vec<(String, String)> = paths
        .iter()
        .map(|p| (p.to_string(), blob.clone()))
        .collect();
    all.push((".sc-visibility".into(), pol));
    tree_of(root, &all)
}

fn tree_of(root: &Path, all: &[(String, String)]) -> String {
    let mut files = serde_json::Map::new();
    let mut subs: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (p, b) in all {
        match p.split_once('/') {
            None => {
                files.insert(p.clone(), b.clone().into());
            }
            Some((d, rest)) => subs
                .entry(d.to_string())
                .or_default()
                .push((rest.to_string(), b.clone())),
        }
    }
    let mut dirs = serde_json::Map::new();
    for (d, v) in subs {
        dirs.insert(d, tree_of(root, &v).into());
    }
    let t = serde_json::json!({ "files": files, "dirs": dirs }).to_string();
    write_obj(root, "tree", t.as_bytes())
}

fn mk_commit(root: &Path, parents: &[&str], tree: &str) -> String {
    let c = serde_json::json!({ "format": 2, "parents": parents, "tree": tree, "message": "m", "by": {"person": "p"}, "time": 9 }).to_string();
    write_obj(root, "commit", c.as_bytes())
}

fn set_ref(root: &Path, branch: &str, id: &str) {
    let p = root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][branch] = id.into();
    fs::write(&p, refs.to_string()).unwrap();
}

const POLICY: &str = "public **\n";

impl Lab {
    /// A client with one clean commit `main` (paths `a`, `b`, `old/x`,
    /// `.sc-visibility`) pushed to a bare hub.
    fn new() -> Lab {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("w");
        fs::create_dir_all(&root).unwrap();
        let repo = Repo::init(&root).unwrap();
        fs::write(root.join(".sc-visibility"), POLICY).unwrap();
        fs::write(root.join("a"), "1").unwrap();
        repo.commit(
            &CommitOpts {
                message: "1".into(),
                by: person("p"),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let hub = d.path().join("hub");
        fs::create_dir_all(&hub).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        repo.push(&hub, "main", &person("p"), None, None).unwrap();
        Lab {
            _d: d,
            root,
            hub,
            repo,
        }
    }

    fn head(&self) -> String {
        self.repo.head().unwrap().unwrap()
    }

    /// Forge a commit (parents given) holding exactly `paths`.
    fn forge(&self, parents: &[&str], paths: &[&str]) -> String {
        let t = mk_tree(&self.root, paths, POLICY);
        mk_commit(&self.root, parents, &t)
    }

    /// Install `id` as the hub's `main` without the receive check, as a
    /// build from before the check accepted it ("legacy history").
    fn legacy_main(&self, id: &str) {
        set_ref(&self.root, "main", id);
        let _ = self.repo.push(&self.hub, "main", &person("p"), None, None); // copies objects
        set_ref(&self.hub, "main", id);
    }

    /// Install `id` as hub branch `b` without the receive check.
    fn legacy_branch(&self, b: &str, id: &str) {
        set_ref(&self.root, b, id);
        let _ = self.repo.push(&self.hub, b, &person("p"), None, None);
        set_ref(&self.hub, b, id);
    }

    fn push(&self, branch: &str, id: &str) -> Result<(), String> {
        set_ref(&self.root, branch, id);
        self.repo
            .push(&self.hub, branch, &person("p"), None, None)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

fn with<'a>(mut v: Vec<&'a str>, extra: &[&'a str]) -> Vec<&'a str> {
    v.extend_from_slice(extra);
    v
}

/// Two clean hub branches, one with `café.txt` in NFC, the other in NFD. A
/// new branch merging both holds two paths that differ only in Unicode form
/// (one name on macOS). Each merge base is clean and lacks one of the two,
/// so the merge adds the collision. With the union of merge bases (a47c8be)
/// both paths count as already here, the union itself fails the checkout
/// check, so only "added" paths (none) are checked and the push is
/// accepted. The single-base rule before a47c8be refused it.
#[test]
fn r3_merge_that_creates_a_case_collision_is_refused() {
    let l = Lab::new();
    let root = l.head();
    let x = l.forge(&[&root], &["a", "caf\u{e9}.txt"]);
    l.push("main", &x).unwrap();
    let y = l.forge(&[&root], &["a", "cafe\u{301}.txt"]);
    l.push("other", &y).unwrap();
    let merged = l.forge(&[&x, &y], &["a", "caf\u{e9}.txt", "cafe\u{301}.txt"]);
    // The same tree pushed as a move of main is refused.
    assert!(l.push("main", &merged).is_err());
    let r = l.push("combo", &merged);
    assert!(r.is_err(), "case collision accepted on a new branch: {r:?}");
}

/// Same with a file/directory clash: `café` (NFC) a file on one branch,
/// `café/x` (NFD) on the other.
#[test]
fn r3_merge_that_creates_a_file_dir_clash_is_refused() {
    let l = Lab::new();
    let root = l.head();
    let x = l.forge(&[&root], &["a", "caf\u{e9}"]);
    l.push("main", &x).unwrap();
    let y = l.forge(&[&root], &["a", "cafe\u{301}/x"]);
    l.push("other", &y).unwrap();
    let merged = l.forge(&[&x, &y], &["a", "caf\u{e9}", "cafe\u{301}/x"]);
    let r = l.push("combo", &merged);
    assert!(r.is_err(), "file/dir clash accepted on a new branch: {r:?}");
}

/// `COM¹.txt` came in as legacy history on main; `stale` forked there and
/// later removed it too; main removed it. No branch tip here holds it. A new
/// branch from main that re-adds it adds a name nothing here has, as a
/// move of main would, yet `stale`'s old merge base still holds it.
///
/// Lower severity, and a consequence of the rule review 2 suggested: kept
/// ignored as a policy question, not a confirmed defect.
#[test]
#[ignore = "policy question: union of merge bases grandfathers a name no tip holds"]
fn r3_readd_after_removal_everywhere_is_refused() {
    let l = Lab::new();
    let root = l.head();
    let m1 = l.forge(&[&root], &["a", "COM\u{b9}.txt"]);
    l.legacy_main(&m1);
    let s = l.forge(&[&m1], &["a", "s.txt"]);
    l.push("stale", &s).unwrap();
    let m2 = l.forge(&[&m1], &["a"]);
    l.push("main", &m2).unwrap();
    let f = l.forge(&[&m2], &["a", "COM\u{b9}.txt"]);
    assert!(l.push("main", &f).is_err());
    let r = l.push("feature", &f);
    assert!(r.is_err(), "re-added removed name accepted: {r:?}");
}
