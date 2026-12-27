//! Fourth review of PR #43 (head fe82b11) (receive-side names, hub pull). Each test asserts the
//! non-regressing behaviour; a failing test is a confirmed defect.
//! Helpers copied from `redteam_receive_names.rs`.

#![allow(dead_code)]

mod legacy;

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
    if !p.join(&id[2..]).exists() {
        fs::write(p.join(&id[2..]), full).unwrap();
    }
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

    /// [`Lab::forge`] for the paths of commit `on` and some more at its top:
    /// the same objects, without writing all of a large tree again.
    fn forge_more(&self, parents: &[&str], on: &str, more: &[&str]) -> String {
        let read = |kind: &str, id: &str| -> serde_json::Value {
            let raw = fs::read(self.root.join(".sc/objects").join(&id[..2]).join(&id[2..]));
            let raw = raw.unwrap();
            serde_json::from_slice(&raw[format!("sc-{kind}\n").len()..]).unwrap()
        };
        let mut tree = read("tree", read("commit", on)["tree"].as_str().unwrap());
        for p in more {
            tree["files"][*p] = write_obj(&self.root, "blob", b"data").into();
        }
        let t = write_obj(&self.root, "tree", tree.to_string().as_bytes());
        mk_commit(&self.root, parents, &t)
    }

    /// Install `id` as the hub's `main` without the receive check, as a
    /// build from before the check accepted it ("legacy history").
    fn legacy_main(&self, id: &str) {
        set_ref(&self.root, "main", id);
        legacy::objects(&self.root, &self.hub);
        set_ref(&self.hub, "main", id);
    }

    /// Install `id` as hub branch `b` without the receive check.
    fn legacy_branch(&self, b: &str, id: &str) {
        set_ref(&self.root, b, id);
        legacy::objects(&self.root, &self.hub);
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

// `COM¹.txt` came in as legacy history on main; `stale` forked there and
// later removed it too; main removed it. No branch tip here holds it. A new
// branch from main that re-adds it adds a name nothing here has, as a
// move of main would, yet `stale`'s old merge base still holds it.
// ---- probes ----

fn merge_case(a: &str, b: &str) -> (Result<(), String>, Result<(), String>) {
    let l = Lab::new();
    let root = l.head();
    let x = l.forge(&[&root], &["a", a]);
    l.push("main", &x).unwrap();
    let y = l.forge(&[&root], &["a", b]);
    l.push("other", &y).unwrap();
    let merged = l.forge(&[&x, &y], &["a", a, b]);
    (l.push("combo", &merged), l.push("main", &merged))
}

#[test]
fn p_unicode_folds_from_two_bases() {
    for (a, b) in [
        ("stra\u{df}e", "STRASSE"),
        ("f\u{131}le", "FILE"),
        ("\u{3c3}x", "\u{3c2}x"),
        ("K", "\u{212a}"),
        ("Ab", "aB"),
    ] {
        let (c, m) = merge_case(a, b);
        assert!(
            c.is_err() && m.is_err(),
            "{a:?}/{b:?}: combo {c:?} main {m:?}"
        );
    }
}

#[test]
fn p_fold_file_dir_from_two_bases() {
    for (a, b) in [("Ab", "aB/x"), ("x/stra\u{df}e", "x/STRASSE/y")] {
        let (c, m) = merge_case(a, b);
        assert!(
            c.is_err() && m.is_err(),
            "{a:?}/{b:?}: combo {c:?} main {m:?}"
        );
    }
}

#[test]
fn p_legacy_pair_in_one_base_kept_by_merge_is_accepted() {
    let l = Lab::new();
    let root = l.head();
    let leg = l.forge(&[&root], &["a", "x\u{df}", "xss"]);
    l.legacy_main(&leg);
    let y = l.forge(&[&root], &["a", "z"]);
    l.push("other", &y).unwrap();
    let merged = l.forge(&[&leg, &y], &["a", "x\u{df}", "xss", "z"]);
    let r = l.push("combo", &merged);
    assert!(r.is_ok(), "{r:?}");
    let r = l.push("main", &merged);
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn p_three_way_fold_third_member_refused() {
    let l = Lab::new();
    let root = l.head();
    let leg = l.forge(&[&root], &["a", "x\u{df}", "xss"]);
    l.legacy_main(&leg);
    let y = l.forge(&[&root], &["a", "x\u{17f}s"]);
    l.push("other", &y).unwrap();
    let merged = l.forge(&[&leg, &y], &["a", "x\u{df}", "xss", "x\u{17f}s"]);
    assert!(l.push("combo", &merged).is_err());
    // third member added directly on top of the legacy base
    let f = l.forge(&[&leg], &["a", "x\u{df}", "xss", "x\u{17f}s"]);
    assert!(l.push("feat", &f).is_err());
}

#[test]
fn p_three_way_each_pair_in_different_legacy_bases_refused() {
    let l = Lab::new();
    let root = l.head();
    let b1 = l.forge(&[&root], &["a", "x\u{df}", "xss"]);
    l.legacy_main(&b1);
    let b2 = l.forge(&[&root], &["a", "xss", "x\u{17f}s"]);
    l.legacy_branch("other", &b2);
    let merged = l.forge(&[&b1, &b2], &["a", "x\u{df}", "xss", "x\u{17f}s"]);
    let r = l.push("combo", &merged);
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn p_file_added_where_base_has_dir_refused() {
    let l = Lab::new();
    let root = l.head();
    let x = l.forge(&[&root], &["a", "d/x"]);
    l.push("main", &x).unwrap();
    let f = l.forge(&[&x], &["a", "d/x", "D"]);
    assert!(l.push("feat", &f).is_err());
    let f = l.forge(&[&x], &["a", "d/x", "D/y/z"]);
    // dir/dir case twins: not refused by check_checkout_paths either
    let _ = l.push("feat2", &f);
}

#[test]
fn p_perf_many_paths_many_branches() {
    let l = Lab::new();
    let root = l.head();
    let names: Vec<String> = (0..20_000)
        .map(|i| format!("d{}/f{i}.txt", i % 200))
        .collect();
    let mut base: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    base.push("a");
    let m = l.forge(&[&root], &base);
    l.push("main", &m).unwrap();
    let extra: Vec<String> = (0..50).map(|i| format!("b{i}.txt")).collect();
    let mut tips = Vec::new();
    for (i, e) in extra.iter().enumerate() {
        let t = l.forge_more(&[&m], &m, &[e.as_str()]);
        if i == 0 {
            assert_eq!(t, l.forge(&[&m], &with(base.clone(), &[e.as_str()])));
        }
        l.push(&format!("br{i}"), &t).unwrap();
        tips.push(t);
    }
    let parents: Vec<&str> = tips.iter().map(|s| s.as_str()).collect();
    let mut all = base.clone();
    all.extend(extra.iter().map(|s| s.as_str()));
    all.push("new.txt");
    let oct = l.forge(&parents, &all);
    let t0 = std::time::Instant::now();
    let r = l.push("octo", &oct);
    eprintln!("octopus push over 50 bases x 20k paths: {:?}", t0.elapsed());
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn p_perf_legacy_big_fold_group() {
    let l = Lab::new();
    let root = l.head();
    // 1024 case variants of a 10-letter name, plus 5000 paths below one of them.
    let alts = ["ss", "\u{df}", "\u{17f}s", "s\u{17f}", "\u{17f}\u{17f}"];
    let mut v: Vec<String> = (0..625usize)
        .map(|m| (0..4).map(|k| alts[m / 5usize.pow(k) % 5]).collect())
        .collect();
    v.extend((0..5000).map(|i| format!("SSSSSSSS/f{i}")));
    let mut p: Vec<&str> = v.iter().map(|s| s.as_str()).collect();
    p.push("a");
    let leg = l.forge(&[&root], &p);
    l.legacy_main(&leg);
    let next = l.forge(&[&leg], &with(p.clone(), &["new.txt"]));
    let t0 = std::time::Instant::now();
    let r = l.push("main", &next);
    eprintln!(
        "legacy 1024-way fold group + 5000 under it: {:?}",
        t0.elapsed()
    );
    assert!(r.is_ok(), "{r:?}");
}
