//! Fifth independent review of PR #45 (rules follow main), head 7bd79cc.
//! Each test asserts the correct behaviour. The two `evidence_undo*` /
//! `undone*` tests fail on 7bd79cc (confirmed fail-open defects); the other
//! two pass and close sabotage gaps: no test caught dropping the walk's stop
//! at the move's old tip, or ignoring the old commit's own rules file in
//! `arrived_protected`.

mod addrules;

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

/// The walk back stops at the move's old tip only when that tip is on the
/// new one's first-parent line. An undo (or any backward move) never meets
/// it, so it walks to the root and counts as the move that brought every
/// commit below. A commit put on `legacy` by hand (T55) while `main`
/// protected it is flagged; after `main` drops its rules, an undo back onto
/// it, and `main` protecting `legacy` again, it is judged by the `main` of
/// the undo and passes evidence (fail-open). The undo did not bring it.
#[test]
fn review5_evidence_undo_back_onto_a_hand_placed_commit_does_not_bring_it() {
    let (_d, root, r, alice) = setup();
    r.create_branch("legacy", None, &person("p")).unwrap();
    r.switch("side", None, true, &person("p")).unwrap();
    put(&root, "q", "unapproved\n");
    let bad = commit(&r, "agent change to q", agent());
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
    let before = r.evidence("legacy", 0, None).unwrap();
    assert!(
        !before.commits.iter().find(|c| c.id == bad).unwrap().ok,
        "setup: flagged before"
    );
    r.switch("main", None, false, &person("p")).unwrap();
    fs::remove_file(root.join(".sc-governance")).unwrap();
    commit(&r, "main drops its rules", person("p"));
    r.switch("legacy", None, false, &person("p")).unwrap();
    r.undo(&person("p"), None).unwrap();
    assert_eq!(
        r.branches().unwrap().get("legacy"),
        Some(&bad),
        "setup: undo"
    );
    fs::remove_file(root.join("b")).unwrap();
    r.switch("main", None, false, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch legacy\nprotect q\n"),
    );
    commit(&r, "main protects legacy again", person("p"));
    let ev = r.evidence("legacy", 0, None).unwrap();
    let c = ev.commits.iter().find(|c| c.id == bad).unwrap();
    assert!(
        !c.ok,
        "flagged before the undo, passes after: the undo did not bring it"
    );
}

fn protect_legacy(r: &Repo, root: &Path, alice: &Key, on: bool) {
    r.switch("main", None, false, &person("p")).unwrap();
    if on {
        put(
            root,
            ".sc-governance",
            &rules(alice, "branch legacy\nprotect q\n"),
        );
        commit(r, "main protects legacy", person("p"));
    } else {
        fs::remove_file(root.join(".sc-governance")).unwrap();
        commit(r, "main drops rules", person("p"));
    }
}

/// A later move forward from a hand-placed commit does not bring it: the
/// walk must stop at the move's old tip.
#[test]
fn review5_evidence_later_move_from_a_hand_placed_commit_does_not_bring_it() {
    let (_d, root, r, alice) = setup();
    r.create_branch("legacy", None, &person("p")).unwrap();
    r.switch("side", None, true, &person("p")).unwrap();
    put(&root, "q", "unapproved\n");
    let bad = commit(&r, "agent change to q", agent());
    protect_legacy(&r, &root, &alice, true);
    set_ref(&root, "legacy", &bad);
    let before = r.evidence("legacy", 0, None).unwrap();
    assert!(
        !before.commits.iter().find(|c| c.id == bad).unwrap().ok,
        "setup: flagged"
    );
    protect_legacy(&r, &root, &alice, false);
    r.switch("legacy", None, false, &person("p")).unwrap();
    put(&root, "b", "own work\n");
    commit(
        &r,
        "own work on legacy while nothing protects it",
        person("p"),
    );
    protect_legacy(&r, &root, &alice, true);
    let ev = r.evidence("legacy", 0, None).unwrap();
    let c = ev.commits.iter().find(|c| c.id == bad).unwrap();
    assert!(
        !c.ok,
        "a later commit on top of a hand-placed commit made it pass evidence"
    );
}

/// The move that brought the commit was undone; the commit came back by
/// hand (T55) and a later journaled commit on top makes the journal's last
/// word hold it again. The undone move must not count.
#[test]
fn review5_evidence_undone_move_counts_again_after_a_later_commit() {
    let (_d, root, r, alice) = setup();
    r.create_branch("legacy", None, &person("p")).unwrap();
    r.switch("side", None, true, &person("p")).unwrap();
    put(&root, "q", "unapproved\n");
    let bad = commit(&r, "agent change to q on a side branch", agent());
    r.switch("legacy", None, false, &person("p")).unwrap();
    let m = r.merge("side", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "fast-forward", "setup");
    r.undo(&person("p"), None).unwrap();
    fs::remove_file(root.join("q")).ok();
    protect_legacy(&r, &root, &alice, true);
    set_ref(&root, "legacy", &bad);
    r.switch("legacy", None, false, &person("p")).unwrap();
    put(&root, "b", "own work\n");
    commit(&r, "own work on legacy", person("p"));
    let ev = r.evidence("legacy", 0, None).unwrap();
    let c = ev.commits.iter().find(|c| c.id == bad).unwrap();
    assert!(
        !c.ok,
        "an unapproved change to protected q passes evidence through a move that was undone, once a commit sits on top"
    );
}

/// `arrived_protected` reads the rules then from the old commit's own file
/// when it has one, not from `main`: `b` carried its own rules, which did
/// not protect `b`, so the move that made `b` protect itself was not judged,
/// even though `main` protected `b`. A protected branch must not start
/// from that move.
#[test]
fn review5_own_rules_file_that_does_not_protect_the_branch_wins_over_main() {
    let (_d, root, r, alice) = setup();
    let c0 = r.branches().unwrap().get("main").cloned().unwrap();
    r.create_branch("b", Some(&c0), &person("p")).unwrap();
    r.switch("b", None, false, &person("p")).unwrap();
    put(&root, ".sc-governance", &rules(&alice, "branch rel\n"));
    commit(&r, "b's own rules: rel protected, b not", person("p"));
    r.switch("main", None, false, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch b\nbranch rel\n"),
    );
    commit(&r, "main protects b and rel", person("p"));
    r.switch("b", None, false, &person("p")).unwrap();
    put(
        &root,
        ".sc-governance",
        &rules(&alice, "branch b\nbranch rel\n"),
    );
    // Made before issue #44 was built, when b's own file was all that bound
    // it: `main` protects `b`, so today the commit is refused.
    let x = addrules::as_older_sc(&root, || {
        commit(&r, "unjudged: b now protects itself", person("p"))
    });
    let res = r.create_branch("rel", Some(&x), &person("p"));
    assert!(
        res.is_err(),
        "rel started from a commit an unjudged move brought: {res:?}"
    );
}
