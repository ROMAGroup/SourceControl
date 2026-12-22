//! Red team, stage 5, for `check_received_names` (RV-10 fix, T116).
//! Report: docs/security/redteam/2026-12-12-receive-names.md. Each test
//! asserts the secure or non-regressing behaviour: a failing test is a
//! confirmed hole; a passing one is a refuted attack.
//!
//! A client that skips its local checks is forged by writing objects and
//! editing `.sc/refs.json`, as `redteam_integrity::rv_10_*` does.

use sc::repo::{By, CommitOpts, Repo};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

mod growth;

struct Lab {
    d: tempfile::TempDir,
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
        Lab { d, root, hub, repo }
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

    fn push(&self, branch: &str, id: &str) -> Result<(), String> {
        set_ref(&self.root, branch, id);
        self.repo
            .push(&self.hub, branch, &person("p"), None, None)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

fn legacy_paths() -> Vec<&'static str> {
    vec!["a", "COM\u{b9}.txt", "old/x", "dir/f"]
}

fn with<'a>(mut v: Vec<&'a str>, extra: &[&'a str]) -> Vec<&'a str> {
    v.extend_from_slice(extra);
    v
}

/// Baseline: a clean hub still refuses every kind of bad name (the fix
/// works where it applies).
#[test]
fn rn2_0_baseline_bad_names_are_refused_on_a_clean_hub() {
    for bad in [
        "COM\u{b2}.txt",
        "q?.txt",
        "a|b",
        "A",   // case twin of `a`
        "a/y", // `a` is a file
    ] {
        let l = Lab::new();
        let c = l.forge(&[&l.head()], &["a", bad]);
        let r = l.push("main", &c);
        assert!(r.is_err(), "{bad:?} was accepted on a clean hub");
    }
}

/// RN2-1: the hub's main already holds `COM¹.txt` (legacy). Only added paths
/// are judged, so a case-twin of an OLD path is accepted.
#[test]
fn rn2_1_legacy_tip_then_case_twin_of_an_old_path() {
    let l = Lab::new();
    let old = l.forge(&[&l.head()], &legacy_paths());
    l.legacy_main(&old);
    let c = l.forge(&[&old], &with(legacy_paths(), &["A"]));
    let r = l.push("main", &c);
    assert!(r.is_err(), "`A` next to old `a` reached the hub: {r:?}");
}

/// RN2-2: same fallback; new files that clash with an OLD path as file and
/// directory. Exact clashes (`a/y` under file `a`, file `old` over dir
/// `old/`) are refused by the read side (`read_tree`); clashes that need the
/// case fold (`Old` file next to `old/x`, `A/y` under file `a`) are not.
#[test]
fn rn2_2_legacy_tip_then_file_dir_clash_with_an_old_path() {
    let mut got = Vec::new();
    for add in ["a/y", "old", "Old", "A/y"] {
        let l = Lab::new();
        let old = l.forge(&[&l.head()], &legacy_paths());
        l.legacy_main(&old);
        let c = l.forge(&[&old], &with(legacy_paths(), &[add]));
        match l.push("main", &c) {
            Ok(()) => got.push(add),
            Err(e) => eprintln!("RN2-2 {add:?}: refused: {e}"),
        }
    }
    assert!(got.is_empty(), "reached the hub next to old paths: {got:?}");
}

/// RN2-3: the fallback and Unicode form: add the NFD spelling of an old NFC
/// name.
#[test]
fn rn2_3_legacy_tip_then_nfd_twin_of_an_old_path() {
    let l = Lab::new();
    let nfc = "caf\u{e9}";
    let nfd = "cafe\u{301}";
    let old = l.forge(&[&l.head()], &with(legacy_paths(), &[nfc]));
    l.legacy_main(&old);
    let c = l.forge(&[&old], &with(legacy_paths(), &[nfc, nfd]));
    let r = l.push("main", &c);
    assert!(r.is_err(), "NFD twin reached the hub: {r:?}");
}

/// RN2-4: the same move deletes the legacy bad name and adds a twin of a
/// surviving path: nothing legacy is left, and the twin is the only add.
#[test]
fn rn2_4_legacy_tip_move_that_drops_the_bad_name_and_adds_a_twin() {
    let l = Lab::new();
    let old = l.forge(&[&l.head()], &legacy_paths());
    l.legacy_main(&old);
    let c = l.forge(&[&old], &["a", "A", "old/x", "dir/f"]);
    let r = l.push("main", &c);
    assert!(
        r.is_err(),
        "twin accepted after the bad name was dropped: {r:?}"
    );
}

/// RN2-5: a legacy tip still takes a plain bad name among the added paths
/// (the fallback is not a free pass for new names). Expected to pass.
#[test]
fn rn2_5_legacy_tip_still_refuses_a_new_bad_name_and_a_new_twin_pair() {
    for adds in [&["new?.txt"][..], &["Q", "q"][..], &["lpt\u{b3}"][..]] {
        let l = Lab::new();
        let old = l.forge(&[&l.head()], &legacy_paths());
        l.legacy_main(&old);
        let c = l.forge(&[&old], &with(legacy_paths(), adds));
        assert!(l.push("main", &c).is_err(), "{adds:?} accepted");
    }
}

/// RN2-6: a rename that swaps names / a path that becomes a directory. The
/// path set changes only by what a full check sees, so nothing bad gets in
/// (refuted). Contents swapped between `a` and `b` keeps the set: nothing
/// to check, nothing new; `a` -> `a/` directory adds `a/y` and is judged on
/// the whole tree.
#[test]
fn rn2_6_swap_and_file_into_directory_are_judged() {
    let l = Lab::new();
    let c1 = l.forge(&[&l.head()], &["a", "b"]);
    l.push("main", &c1).unwrap();
    // Same path set, different contents: accepted, nothing new.
    let t = {
        let b1 = write_obj(&l.root, "blob", b"one");
        let b2 = write_obj(&l.root, "blob", b"two");
        let pol = write_obj(&l.root, "blob", POLICY.as_bytes());
        tree_of(
            &l.root,
            &[
                ("a".into(), b2),
                ("b".into(), b1),
                (".sc-visibility".into(), pol),
            ],
        )
    };
    let c2 = mk_commit(&l.root, &[&c1], &t);
    l.push("main", &c2).unwrap();
    // `a` turns into a directory and its twin appears: refused.
    let c3 = l.forge(&[&c2], &["a/y", "A", "b"]);
    assert!(l.push("main", &c3).is_err(), "`a/y` with `A` accepted");
    // `a` turns into a directory (clean): accepted.
    let c4 = l.forge(&[&c2], &["a/y", "b"]);
    l.push("main", &c4).unwrap();
}

/// RN2-7: a merge commit pushed directly, the second parent adding a bad
/// name relative to the old tip. Refused (refuted).
#[test]
fn rn2_7_merge_commit_pushed_directly_is_judged() {
    let l = Lab::new();
    let base = l.head();
    let side = l.forge(&[&base], &["a", "side.txt"]);
    let side2 = l.forge(&[&side], &["a", "side.txt", "pipe|name"]);
    let main2 = l.forge(&[&base], &["a", "main.txt"]);
    l.push("main", &main2).unwrap();
    let merge = l.forge(
        &[&main2, &side2],
        &["a", "main.txt", "side.txt", "pipe|name"],
    );
    assert!(l.push("main", &merge).is_err(), "merge with `|` accepted");
    // A merge on a legacy tip whose second parent holds a case twin of an
    // old path is the same fallback hole as RN2-1.
    let l = Lab::new();
    let old = l.forge(&[&l.head()], &legacy_paths());
    l.legacy_main(&old);
    let other = l.forge(&[&l.head()], &["a", "A"]);
    let merge = l.forge(&[&old, &other], &with(legacy_paths(), &["A"]));
    let r = l.push("main", &merge);
    assert!(
        r.is_err(),
        "merge bringing `A` onto legacy `a` accepted: {r:?}"
    );
}

/// RN2-8: creating a new branch from a legacy tree (old = none, whole tree
/// checked). A client pushing `feature` that holds only what main holds is
/// refused for names that are not its own: the legacy repository cannot
/// take a new branch. Regression.
#[test]
fn rn2_8_new_branch_on_a_legacy_hub_is_not_refused_for_old_names() {
    let l = Lab::new();
    let old = l.forge(&[&l.head()], &legacy_paths());
    l.legacy_main(&old);
    let feat = l.forge(&[&old], &with(legacy_paths(), &["new.txt"]));
    let r = l.push("feature", &feat);
    assert!(r.is_ok(), "new branch off a legacy tree refused: {r:?}");
}

/// RN2-9: `sc land` of a fresh branch onto a legacy `main` that would
/// fast-forward: `land` pushes the branch first (old = none, full check),
/// so the old name blocks it before the fast-forward is reached.
#[test]
fn rn2_9_land_fast_forward_onto_a_legacy_main() {
    let l = Lab::new();
    let old = l.forge(&[&l.head()], &legacy_paths());
    l.legacy_main(&old);
    let feat = l.forge(&[&old], &with(legacy_paths(), &["new.txt"]));
    set_ref(&l.root, "w", &feat);
    let r = l
        .repo
        .land(&l.hub, "w", "main", &person("p"), None, None)
        .map(|r| r.outcome);
    assert!(r.is_ok(), "ff land onto a legacy main refused: {r:?}");
}

/// RN2-10: `land` that must make a merge commit onto a legacy main. The
/// landed-tree check (pre-existing, whole tree) refuses it for old names.
/// Not caused by `check_received_names`; recorded as the same regression
/// class.
#[test]
fn rn2_10_land_merge_commit_onto_a_legacy_main() {
    let l = Lab::new();
    let base = l.head();
    let old = l.forge(&[&base], &legacy_paths());
    l.legacy_main(&old);
    let feat = l.forge(&[&base], &["a", "new.txt"]);
    set_ref(&l.root, "w", &feat);
    let r = l
        .repo
        .land(&l.hub, "w", "main", &person("p"), None, None)
        .map(|r| r.outcome);
    assert!(r.is_ok(), "merging land onto a legacy main refused: {r:?}");
}

/// RN2-11: a land that makes a merge commit on a CLEAN hub with a bad name
/// brought by the branch: refused by the landed-tree check (refuted), and
/// the fast-forward variant refused by the new check (refuted).
#[test]
fn rn2_11_land_with_a_bad_name_is_refused_both_ways() {
    // Fast-forward.
    let l = Lab::new();
    let feat = l.forge(&[&l.head()], &["a", "x<y"]);
    set_ref(&l.root, "w", &feat);
    assert!(
        l.repo
            .land(&l.hub, "w", "main", &person("p"), None, None)
            .is_err()
    );
    // Merge commit: main moves on the hub first.
    let l = Lab::new();
    let base = l.head();
    let m2 = l.forge(&[&base], &["a", "m.txt"]);
    l.push("main", &m2).unwrap();
    let feat = l.forge(&[&base], &["a", "x*y"]);
    set_ref(&l.root, "w", &feat);
    assert!(
        l.repo
            .land(&l.hub, "w", "main", &person("p"), None, None)
            .is_err()
    );
}

/// RN2-12: `sc pull` run in the hub (T124 area): the hub pulls a branch
/// from a client whose tip holds `COM¹.txt`. The receive check is not run
/// on a pull, so the hub's main takes the name, and every later push then
/// sees a legacy tip (the RN2-1 fallback).
#[test]
fn rn2_12_pull_in_the_hub_skips_the_name_check() {
    let l = Lab::new();
    let bad = l.forge(&[&l.head()], &["a", "COM\u{b9}.txt"]);
    set_ref(&l.root, "main", &bad);
    let hub = Repo::open(&l.hub).unwrap();
    let r = hub
        .pull(&l.root, "main", false, &person("p"), None, None)
        .map(|r| r.outcome);
    assert!(r.is_err(), "the hub pulled COM\u{b9}.txt into main: {r:?}");
}

/// RN2-13: a bad name cannot hide as private. The tree stores public files
/// only (private ones live in a manifest the hub cannot read), so a policy
/// that calls the path private does not exempt it (refuted).
#[test]
fn rn2_13_a_bad_name_claimed_private_is_still_checked() {
    let l = Lab::new();
    let pol = "private COM\u{b9}.txt\npublic **\n";
    let t = mk_tree(&l.root, &["a", "COM\u{b9}.txt"], pol);
    let c = mk_commit(&l.root, &[&l.head()], &t);
    let r = l.push("main", &c);
    assert!(r.is_err(), "bad name under a private rule accepted: {r:?}");
}

/// RN2-14: cost on a large tree (100 files to a directory). The first push
/// (old = none) and a push adding one file each build and fold every path;
/// a push that adds no path should not. Each must grow in line with the
/// tree: 64,000 files may not take over 8 times as long as 16,000 (linear:
/// 4, quadratic: 16), whatever the machine's speed or load (issue #91).
#[test]
fn rn2_14_cost_on_a_large_tree() {
    growth::assert_linear_steps(
        &["create", "add one path", "edit only"],
        std::time::Duration::from_secs(200),
        || large_tree_pushes(16_000),
        || large_tree_pushes(16_000 * growth::STEP),
    );
}

/// How long three pushes to a new hub take: `files` files, then one more,
/// then new contents for all of them.
fn large_tree_pushes(files: usize) -> Vec<std::time::Duration> {
    let l = Lab::new();
    let names: Vec<String> = (0..files)
        .map(|i| format!("d{:04}/file-{i}.txt", i % (files / 100)))
        .collect();
    let mut paths: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    let push = |id: &str| {
        let clock = growth::Clock::start();
        l.push("main", id).unwrap();
        clock.elapsed()
    };
    let big = l.forge(&[&l.head()], &paths);
    let first = push(&big);
    paths.push("added.txt");
    let c2 = l.forge(&[&big], &paths);
    let add_one = push(&c2);
    // Contents change only: no path added.
    let blob = write_obj(&l.root, "blob", b"changed");
    let pol = write_obj(&l.root, "blob", POLICY.as_bytes());
    let mut all: Vec<(String, String)> = paths
        .iter()
        .map(|p| (p.to_string(), blob.clone()))
        .collect();
    all.push((".sc-visibility".into(), pol));
    let t3 = tree_of(&l.root, &all);
    let c3 = mk_commit(&l.root, &[&c2], &t3);
    let edit = push(&c3);
    eprintln!(
        "RN2-14, {files} files: create {first:?}, add one path {add_one:?}, edit only {edit:?}"
    );
    let _ = &l.d;
    vec![first, add_one, edit]
}
