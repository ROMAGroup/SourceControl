//! Fourth independent review of PR #45 (rules follow main), head 422d779.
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

/// `branch_rules_when` takes the first journal move on the judged branch
/// whose new tip has the commit as *any* ancestor. A commit that came onto
/// `legacy` only as a merge's second parent, while nothing was protected,
/// is not on `legacy`'s own line and was never judged as a change to it.
/// Put on that line later by editing refs (T55), after `main` protected
/// `legacy`, it is judged by the old `main` through that merge's move, and
/// an unapproved change to protected `q` passes `sc evidence` (fail-open).
/// Without the earlier merge (review 3, test 1) the same change is flagged.
#[test]
fn review4_evidence_commit_merged_in_as_second_parent_then_moved_by_hand() {
    let (_d, root, r, alice) = setup();
    r.create_branch("legacy", None, &person("p")).unwrap();
    r.switch("side", None, true, &person("p")).unwrap();
    put(&root, "q", "unapproved\n");
    let bad = commit(&r, "agent change to q on a side branch", agent());
    r.switch("legacy", None, false, &person("p")).unwrap();
    put(&root, "b", "legacy work\n");
    commit(&r, "own work on legacy", person("p"));
    let m = r.merge("side", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "merged", "setup: not a true merge");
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
        "an unapproved change to protected q, once only a merge's second parent, passes evidence once moved onto legacy's line by hand"
    );
}

/// The move that brought a commit onto the branch can since have been
/// undone (`arrived_protected` checks this, RP-9; evidence does not). A
/// commit fast-forwarded into `legacy` while nothing was protected, undone,
/// and put back by editing refs after `main` protected `legacy`, is judged
/// by the old `main` through the undone move: the unapproved change to
/// protected `q` passes evidence, though `sc merge` refuses it now.
#[test]
fn review4_evidence_uses_a_move_that_was_undone() {
    let (_d, root, r, alice) = setup();
    r.create_branch("legacy", None, &person("p")).unwrap();
    r.switch("side", None, true, &person("p")).unwrap();
    put(&root, "q", "unapproved\n");
    let bad = commit(&r, "agent change to q on a side branch", agent());
    r.switch("legacy", None, false, &person("p")).unwrap();
    let m = r.merge("side", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "fast-forward", "setup");
    r.undo(&person("p"), None).unwrap();
    assert_ne!(
        r.branches().unwrap().get("legacy"),
        Some(&bad),
        "setup: undo"
    );
    r.switch("main", None, false, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch legacy\nprotect q\n"),
    );
    commit(&r, "main protects legacy", person("p"));
    r.switch("legacy", None, false, &person("p")).unwrap();
    assert!(
        r.merge("side", &person("p"), None).is_err(),
        "setup: the merge is refused now"
    );
    set_ref(&root, "legacy", &bad);

    let ev = r.evidence("legacy", 0, None).unwrap();
    let c = ev.commits.iter().find(|c| c.id == bad).unwrap();
    assert!(
        !c.ok,
        "an unapproved change to protected q passes evidence through a move that was undone"
    );
}
