//! Third independent review of PR #45 (rules follow main), head 8512ea5.
//! Each test asserts the correct behaviour; a failing test is a confirmed
//! defect on the PR head.

use sc::crypto::Key;
use sc::gov;
use sc::repo::{By, CommitOpts, Repo};
use std::fs;
use std::path::Path;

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

/// `branch_rules_when` now takes `main` as it was when the commit first
/// came into the repository on *any* branch. A commit made on a side
/// branch before `main` protected `legacy`, and put on `legacy` later by
/// editing refs (T55, what evidence exists to catch), is judged by the old
/// `main`, which protected nothing: an unapproved change to protected `q`
/// on protected `legacy` passes `sc evidence` (fail-open). At ddbb720 the
/// missing `legacy` journal entry fell back to `main` as it is now and the
/// change was flagged.
#[test]
fn review3_evidence_commit_moved_onto_follower_judged_by_main_before_protection() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    put(&root, ".sc-visibility", "public **\n");
    put(&root, "a", "1\n");
    commit(&r, "init, no rules", person("p"));
    r.create_branch("legacy", None, &person("p")).unwrap();
    r.switch("side", None, true, &person("p")).unwrap();
    put(&root, "q", "unapproved\n");
    let bad = commit(&r, "agent change to q on a side branch", agent());
    r.switch("main", None, false, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch legacy\nprotect q\n"),
    );
    commit(&r, "main protects legacy", person("p"));
    set_ref(&root, "legacy", &bad);

    let ev = r.evidence("legacy", 0, None).unwrap();
    let c = ev.commits.iter().find(|c| c.id == bad).unwrap();
    assert!(
        !c.ok,
        "an unapproved change to protected q, moved onto protected legacy by hand, passes evidence"
    );
}

/// The other side of the same rule: a commit made on a side branch while
/// `main` protected `legacy`, fast-forwarded into `legacy` by `sc merge`
/// after `main` stopped protecting it (allowed then, no approval needed),
/// is reported as a violation: evidence judges it by `main` when it was
/// first committed, not when it landed on `legacy`.
#[test]
fn review3_evidence_fast_forward_judged_by_main_when_first_committed_not_when_it_landed() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    put(&root, ".sc-visibility", "public **\n");
    put(&root, "a", "1\n");
    commit(&r, "init, no rules", person("p"));
    r.create_branch("legacy", None, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch legacy\nprotect q\n"),
    );
    commit(&r, "main protects legacy", person("p"));
    r.switch("side", None, true, &person("p")).unwrap();
    fs::remove_file(root.join(".sc-governance")).unwrap();
    commit(&r, "side follows main", person("p"));
    put(&root, "q", "work\n");
    let x = commit(&r, "change to q on side", agent());
    r.switch("main", None, false, &person("p")).unwrap();
    put(&root, ".sc-governance", &rules(&alice, ""));
    commit(&r, "main no longer protects legacy", person("p"));
    r.switch("legacy", None, false, &person("p")).unwrap();
    r.merge("side", &person("p"), None)
        .expect("setup: legacy is unprotected now, the fast-forward is allowed");
    assert_eq!(
        r.branches().unwrap().get("legacy"),
        Some(&x),
        "setup: not a fast-forward"
    );

    let ev = r.evidence("legacy", 0, None).unwrap();
    let c = ev.commits.iter().find(|c| c.id == x).unwrap();
    assert!(
        c.ok,
        "a fast-forward allowed when it landed is reported as a violation: {:?}",
        c.problem
    );
}

/// The merge of `main` (T127, #40) into this PR: `arrived_protected` asks
/// whether the move that put a commit on a protected branch was judged with
/// `governance_at`, the plain reading, not `branch_rules`. A follower that
/// `main` protects is never "protected" in that reading, so a protected
/// branch cannot be created from a commit that reached protected `legacy`
/// judged, while the same flow from `main` works (RP-9).
#[test]
fn review3_protected_branch_from_a_judged_commit_on_a_protected_follower() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    put(&root, ".sc-visibility", "public **\n");
    put(&root, "a", "1\n");
    commit(&r, "init, no rules", person("p"));
    r.create_branch("legacy", None, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch legacy\nbranch rel\nprotect q\n"),
    );
    commit(&r, "main protects legacy and rel", person("p"));
    r.switch("legacy", None, false, &person("p")).unwrap();
    put(&root, "a", "2\n");
    let judged = commit(&r, "ordinary commit on protected legacy", person("p"));
    r.create_branch("rel", Some(&judged), &person("p"))
        .expect("a commit that reached protected legacy judged may start protected rel");
}
