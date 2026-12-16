//! Sixth independent review of PR #45 (rules follow main), head d87a4df.
//! Each test asserts the correct behaviour.
//! - `review6_evidence_on_a_long_follower_branch_stays_fast` fails on
//!   d87a4df: the walk back now follows every move's old tip down to the
//!   root, so `sc evidence` on a branch with no rules file is cubic in its
//!   length (1,000 commits: ~43 s in release; 2,000: minutes).
//! - The other two pass and close sabotage gaps: no test caught letting a
//!   journaled deletion not end the scan, or reading "no journaled `main`
//!   yet" in `arrived_protected` as today's `main` (a clone).

use sc::crypto::Key;
use sc::gov;
use sc::repo::{By, CommitOpts, Repo};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}
fn agent() -> By {
    By {
        person: Some("p".into()),
        agent: Some("claude".into()),
        model: Some("m".into()),
    }
}
fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}
fn commit(r: &Repo, msg: &str, by: By) -> String {
    r.commit(
        &CommitOpts {
            message: msg.into(),
            by,
            ..Default::default()
        },
        None,
    )
    .unwrap()
    .id
}
fn rules(k: &Key, extra: &str) -> String {
    format!(
        "{extra}approver alice {}\n",
        gov::public_key_hex(k).unwrap()
    )
}
fn set_ref(root: &Path, b: &str, id: &str) {
    let p = root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][b] = id.into();
    fs::write(&p, refs.to_string()).unwrap();
}
fn setup() -> (tempfile::TempDir, std::path::PathBuf, Repo, Key) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    put(&root, ".sc-visibility", "public **\n");
    put(&root, "a", "1\n");
    commit(&r, "init, no rules", person("p"));
    (d, root, r, alice)
}
fn ok_on(r: &Repo, branch: &str, id: &str) -> bool {
    r.evidence(branch, 0, None)
        .unwrap()
        .commits
        .iter()
        .find(|c| c.id == id)
        .unwrap()
        .ok
}

/// A journaled deletion (an undo of the branch's creation) means the
/// commit is no longer there by the journal's account. Put back by hand
/// (T55) with a journaled commit on top, it must not be judged by the
/// creation that was undone, made while `main` protected nothing.
#[test]
fn review6_evidence_a_deletion_ends_the_scan() {
    let (_d, root, r, alice) = setup();
    r.switch("side", None, true, &person("p")).unwrap();
    put(&root, "q", "unapproved\n");
    let bad = commit(&r, "agent change to q while main is lax", agent());
    r.create_branch("legacy", Some(&bad), &person("p")).unwrap();
    r.switch("legacy", None, false, &person("p")).unwrap();
    r.undo(&person("p"), None).unwrap();
    assert_eq!(r.branches().unwrap().get("legacy"), None, "setup: deleted");
    for f in [".sc-visibility", "a", "q"] {
        fs::remove_file(root.join(f)).ok();
    }
    r.switch("main", None, false, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch legacy\nprotect q\n"),
    );
    commit(&r, "main protects legacy", person("p"));
    set_ref(&root, "legacy", &bad);
    r.switch("legacy", None, false, &person("p")).unwrap();
    put(&root, "b", "own work\n");
    commit(&r, "own work on legacy", person("p"));
    assert!(
        !ok_on(&r, "legacy", &bad),
        "a deleted branch put back by hand passes evidence by its undone creation"
    );
}

/// In a clone, branches are filled in name order, so `dev` is journaled
/// before `main`: no rules were known then, and its arrival does not count
/// as judged. Reading it as today's `main` would let a commit put on `dev`
/// by hand in the hub (T55) start a new protected branch in the clone.
#[test]
fn review6_clone_hand_placed_follower_commit_is_not_a_protected_base() {
    let (d, root, r, alice) = setup();
    r.create_branch("dev", None, &person("p")).unwrap();
    r.switch("side", None, true, &person("p")).unwrap();
    put(&root, "s", "side\n");
    let x = commit(&r, "side work", person("p"));
    r.switch("main", None, false, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch dev\nbranch rel\n"),
    );
    commit(&r, "main protects dev and rel", person("p"));
    set_ref(&root, "dev", &x);
    assert!(
        r.create_branch("rel", Some(&x), &person("p")).is_err(),
        "setup: refused in the hub"
    );
    let dst = d.path().join("clone");
    let (c, _) = Repo::clone_from(&root, &dst, &person("bea"), None, None).unwrap();
    assert_eq!(c.branches().unwrap().get("dev"), Some(&x), "setup: cloned");
    let there = c.create_branch("rel", Some(&x), &person("bea"));
    assert!(
        there.is_err(),
        "in a clone, rel started from a commit put on dev by hand: {there:?}"
    );
}

/// `sc evidence` on a branch with no rules file must cost about what it
/// does on one with its own: each commit's scan may not walk every move's
/// old tip down to the root (cubic). 300 commits each; own rules as the
/// yardstick, generous slack for load.
#[test]
#[ignore = "wall-clock timing (passes in 4.6 s debug with the memo); run by hand"]
fn review6_evidence_on_a_long_follower_branch_stays_fast() {
    const N: usize = 300;
    let (_d, root, r, alice) = setup();
    r.create_branch("legacy", None, &person("p")).unwrap();
    r.create_branch("own", None, &person("p")).unwrap();
    let grow = |b: &str| {
        r.switch(b, None, false, &person("p")).unwrap();
        if b == "own" {
            put(&root, ".sc-governance", &rules(&alice, "protect q\n"));
            commit(&r, "own rules", person("p"));
        }
        for i in 0..N {
            put(&root, &format!("{b}.txt"), &format!("{i}\n"));
            commit(&r, "c", person("p"));
        }
    };
    grow("own");
    grow("legacy");
    r.switch("main", None, false, &person("p")).unwrap();
    put(&root, ".sc-governance", &rules(&alice, "protect q\n"));
    commit(&r, "main gets rules", person("p"));
    let timed = |b: &str| {
        let t = Instant::now();
        let ev = r.evidence(b, 0, None).unwrap();
        assert!(ev.commits.len() > N);
        t.elapsed()
    };
    let own = timed("own");
    let leg = timed("legacy");
    eprintln!("evidence over {N} commits: own rules {own:?}, follows main {leg:?}");
    assert!(
        leg < own * 15 + Duration::from_millis(1500),
        "evidence on a branch that follows main: {leg:?}, with its own rules: {own:?}"
    );
}
