//! Second independent review of PR #45 (rules follow main), head ddbb720.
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

/// `branch_rules_when` takes `main` as it was when the *follower's* journal
/// first holds the commit. A commit that landed on `main` before `main` had
/// any rules, and was legitimate there, is reported as a violation in the
/// evidence of a branch created from `main` after `main` gained rules:
/// the same commit is `ok` in `sc evidence main` and a violation in
/// `sc evidence dev`.
#[test]
fn review2_evidence_commit_from_before_branch_existed_judged_by_later_main() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    put(&root, ".sc-visibility", "public **\n");
    put(&root, "a", "1\n");
    commit(&r, "init, no rules", person("p"));
    put(&root, "q", "agent work\n");
    let legit = commit(&r, "agent change while nothing is protected", agent());
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch main\nbranch dev\nprotect q\n"),
    );
    commit(&r, "main gets rules", person("p"));
    // Build stage: since T127 (#40), a protected branch is made only from a
    // commit that reached a protected branch judged; one ordinary commit
    // on the now-protected main gives that (RP-9).
    put(&root, "a", "2\n");
    commit(&r, "first judged commit on main", person("p"));
    r.create_branch("dev", None, &person("p")).unwrap();

    let on_main = r.evidence("main", 0, None).unwrap();
    assert!(on_main.commits.iter().find(|c| c.id == legit).unwrap().ok);
    let on_dev = r.evidence("dev", 0, None).unwrap();
    let c = on_dev.commits.iter().find(|c| c.id == legit).unwrap();
    assert!(
        c.ok,
        "a commit legitimate when it landed (on main, no rules) is a violation in dev's evidence: {:?}",
        c.problem
    );
}

/// On a clone, `clone_from` pulls branches in name order, so a follower
/// named before `main` (here `legacy`) is journalled before `main` is.
/// `branch_rules_when` then finds no `main` yet and judges the follower's
/// commits by no rules at all (fail-open; RH-16 again): a commit that
/// breaks main's protection of `legacy` is flagged in the original
/// repository but passes in its clone.
#[test]
fn review2_evidence_on_a_clone_judges_follower_by_no_rules() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    put(&root, ".sc-visibility", "public **\n");
    put(&root, "a", "1\n");
    commit(&r, "init", person("p"));
    r.create_branch("legacy", None, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch legacy\nprotect q\n"),
    );
    commit(&r, "main protects legacy", person("p"));
    // A change to protected `q` with no approval, put on `legacy` by
    // editing refs: exactly what evidence exists to catch. It is made on a
    // follower (no rules file of its own), as a real `legacy` commit is.
    r.switch("side", None, true, &person("p")).unwrap();
    fs::remove_file(root.join(".sc-governance")).unwrap();
    commit(&r, "follower without rules", person("p"));
    put(&root, "q", "unapproved\n");
    let bad = commit(&r, "unapproved change to q", agent());
    r.switch("main", None, false, &person("p")).unwrap();
    set_ref(&root, "legacy", &bad);

    let here = r.evidence("legacy", 0, None).unwrap();
    assert!(
        !here.commits.iter().find(|c| c.id == bad).unwrap().ok,
        "setup: the original repository does not flag the unapproved change"
    );
    let dst = d.path().join("clone");
    let (c, _) = Repo::clone_from(&root, &dst, &person("p"), None, None).unwrap();
    let there = c.evidence("legacy", 0, None).unwrap();
    assert!(
        !there.commits.iter().find(|x| x.id == bad).unwrap().ok,
        "the clone's evidence passes a change the original flags (follower judged by no rules)"
    );
}

/// `sc integrity <rev>` now judges by the *current* branch's rules, not by
/// the branch the commit is on: the same follower commit gets main's
/// `tests` lines when checked from the follower and none when checked from
/// `main` (where `from` has no rules file and main reads it plainly).
#[test]
fn review2_integrity_of_depends_on_the_checked_out_branch() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    put(&root, ".sc-visibility", "public **\n");
    put(&root, ".sc-governance", &rules(&alice, ""));
    put(&root, "a", "1\n");
    commit(&r, "init", person("p"));
    r.switch("legacy", None, true, &person("p")).unwrap();
    fs::remove_file(root.join(".sc-governance")).unwrap();
    commit(&r, "no rules", person("p"));
    r.switch("main", None, false, &person("p")).unwrap();
    put(&root, ".sc-governance", &rules(&alice, "tests checks/**\n"));
    commit(&r, "main lists tests", person("p"));
    r.switch("legacy", None, false, &person("p")).unwrap();
    put(
        &root,
        "checks/cases.py",
        "def test_a():\n    assert f(1) == 1\n\ndef test_b():\n    assert f(2) == 2\n",
    );
    commit(&r, "specs", person("p"));
    put(&root, "checks/cases.py", "def test_a():\n    pass\n");
    let id = commit(&r, "weaken", person("p"));
    let rules_of = |r: &Repo| -> Vec<String> {
        r.integrity_of(None, &id, None)
            .unwrap()
            .into_iter()
            .map(|f| f.rule)
            .collect()
    };
    let from_legacy = rules_of(&r);
    assert!(
        !from_legacy.is_empty(),
        "setup: main's tests line not applied"
    );
    r.switch("main", None, false, &person("p")).unwrap();
    assert_eq!(
        rules_of(&r),
        from_legacy,
        "sc integrity <rev> gives a different answer depending on the branch checked out"
    );
}
