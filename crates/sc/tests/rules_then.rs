//! "Which rules applied then": a move is judged by the rules in force when
//! it happened, not by today's. Follow-ups to the fourth review of #45.

use sc::crypto::Key;
use sc::gov;
use sc::repo::{By, CommitOpts, Repo};
use std::fs;
use std::path::{Path, PathBuf};

fn person() -> By {
    By {
        person: Some("p".into()),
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
    fs::write(root.join(p), s).unwrap();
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
fn setup() -> (tempfile::TempDir, PathBuf, Repo, Key) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let r = Repo::init(&root).unwrap();
    put(&root, ".sc-visibility", "public **\n");
    put(&root, "a", "1\n");
    (d, root, r, Key::generate().unwrap())
}

/// Evidence judges a commit by `main` just before the move that brought it,
/// not by the earliest `main`. `main` starts out protecting `legacy`
/// (`main` itself unprotected), then drops its rules; `legacy`, made after
/// that, takes an agent's change to `q`, which nothing protects any more.
/// Judged by the first `main`, it would be a violation.
#[test]
fn evidence_uses_main_just_before_the_move_not_the_earliest() {
    let (_d, root, r, alice) = setup();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch legacy\nprotect q\n"),
    );
    commit(&r, "main starts out protecting legacy", person());
    fs::remove_file(root.join(".sc-governance")).unwrap();
    commit(&r, "main drops its rules", person());
    r.create_branch("legacy", None, &person()).unwrap();
    r.switch("legacy", None, false, &person()).unwrap();
    put(&root, "q", "agent change, nothing protects it now\n");
    let x = commit(&r, "agent changes q", agent());
    let ev = r.evidence("legacy", 0, None).unwrap();
    let c = ev.commits.iter().find(|c| c.id == x).unwrap();
    assert!(
        c.ok,
        "a commit allowed when it landed is flagged: {:?}",
        c.problem
    );
}

/// A branch created while nothing protected it was never judged. `main`
/// protecting it later does not make its creation "created protected", so a
/// new protected branch cannot start from that commit through it.
#[test]
fn a_branch_protected_after_its_creation_was_not_created_protected() {
    let (_d, root, r, alice) = setup();
    let c0 = commit(&r, "start, no rules", person());
    r.create_branch("b", Some(&c0), &person()).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch b\nbranch rel\n"),
    );
    commit(&r, "main now protects b and rel", person());
    let res = r.create_branch("rel", Some(&c0), &person());
    assert!(
        res.is_err(),
        "rel started from a commit no judged move brought: {res:?}"
    );
}

/// The same for a move: `b` took a commit while nothing protected it;
/// protecting `b` later does not make that move judged.
#[test]
fn a_move_made_before_protection_was_not_judged() {
    let (_d, root, r, alice) = setup();
    let c0 = commit(&r, "start, no rules", person());
    r.create_branch("b", Some(&c0), &person()).unwrap();
    r.switch("b", None, false, &person()).unwrap();
    put(&root, "a", "2\n");
    let x = commit(&r, "unjudged commit on b", agent());
    r.switch("main", None, false, &person()).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch b\nbranch rel\n"),
    );
    commit(&r, "main now protects b and rel", person());
    let res = r.create_branch("rel", Some(&x), &person());
    assert!(
        res.is_err(),
        "rel started from a commit an unjudged move brought: {res:?}"
    );
}
