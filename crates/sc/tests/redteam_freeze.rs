//! Red team for the freeze rule at a shared remote (T98, T99); see
//! docs/security/redteam/2026-12-12-freeze-at-remote.md. Each test asserts
//! the behaviour the docs promise, so a failing test is a confirmed finding.

use sc::crypto::Key;
use sc::gov::{self, Approval};
use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::PathBuf;

struct W {
    d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
    h: PathBuf,
    alice: Key,
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}
fn agent(a: &str, p: &str) -> By {
    By {
        person: Some(p.into()),
        agent: Some(a.into()),
        model: Some("m".into()),
    }
}
fn put(w: &W, p: &str, s: &str) {
    let f = w.root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}
fn commit(w: &W, msg: &str, by: By) -> String {
    w.repo
        .commit(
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
fn today() -> i64 {
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400) as i64
}
fn date(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}
const ALWAYS: &str = "freeze dev 2000-01-01 2999-12-31";

/// A hub with `main` and `dev` pushed, `dev` frozen by `freeze`, and one
/// approver, alice. HEAD is on `main`.
fn world(freeze: &str, extra: &str) -> W {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    let w = W {
        d,
        root,
        repo,
        h,
        alice,
    };
    put(&w, ".sc-visibility", "public **\n");
    put(
        &w,
        ".sc-governance",
        &format!(
            "{freeze}\napprover alice {}\n{extra}",
            gov::public_key_hex(&w.alice).unwrap()
        ),
    );
    put(&w, "a", "1\n");
    commit(&w, "init", person("root"));
    push(&w, "main").unwrap();
    w.repo.create_branch("dev", None, &person("p")).unwrap();
    push(&w, "dev").unwrap();
    w
}
fn push(w: &W, b: &str) -> Result<sc::repo::SyncResult, RepoError> {
    w.repo.push(&w.h, b, &person("p"), None, None)
}
fn remote(w: &W, b: &str) -> Option<String> {
    Repo::open(&w.h)
        .unwrap()
        .branches()
        .unwrap()
        .get(b)
        .cloned()
}
fn set_ref(w: &W, b: &str, id: &str) {
    let p = w.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][b] = id.into();
    fs::write(&p, refs.to_string()).unwrap();
}
/// Commits `file` on a branch made from the current HEAD (or switches to it).
fn on(w: &W, branch: &str, create: bool, file: &str, body: &str, by: By) -> String {
    w.repo.switch(branch, None, create, &person("p")).unwrap();
    put(w, file, body);
    commit(w, &format!("{file}={body}"), by)
}
fn approve_dev(w: &W, id: &str) {
    w.repo
        .approve(id, "dev", &w.alice, "alice", true, "ok", &person("alice"))
        .unwrap();
}
fn refused(r: &Result<sc::repo::SyncResult, RepoError>) -> bool {
    matches!(r, Err(RepoError::Governance(m)) if m.contains("frozen"))
}
/// A merge commit made the way T55 allows: merge state written by hand.
fn hand_merge(w: &W, theirs: &str, by: By) -> String {
    let state = serde_json::json!({ "theirs": theirs, "branch": "work" });
    fs::write(w.root.join(".sc/local/merge.json"), state.to_string()).unwrap();
    commit(w, "Merge work", by)
}
fn forge(w: &W, id: &str, a: &Approval) {
    let p = w.root.join(".sc/approvals").join(format!("{id}.jsonl"));
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut s = fs::read_to_string(&p).unwrap_or_default();
    s.push_str(&serde_json::to_string(a).unwrap());
    s.push('\n');
    fs::write(p, s).unwrap();
}

// ---- A. getting commits onto the frozen branch anyway ----

/// RF-1: the approver wrote an earlier commit in what the approval covers.
/// A local merge ignores such an approval; the remote takes it.
#[test]
fn rf_1_approver_wrote_a_commit_the_approved_tip_covers() {
    let w = world(ALWAYS, "");
    let _a = on(&w, "work", true, "a", "alice wrote this\n", person("alice"));
    let x = on(&w, "work", false, "b", "bob\n", person("bob"));
    approve_dev(&w, &x);
    let dev0 = remote(&w, "dev").unwrap();
    // Local rule: alice cannot approve a range she wrote part of.
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    assert!(
        w.repo.merge("work", &person("p"), None).is_err(),
        "a local merge refuses an approver who wrote part of the range"
    );
    set_ref(&w, "dev", &x);
    let r = push(&w, "dev");
    assert!(
        refused(&r),
        "the remote took alice's approval of her own work: {r:?}"
    );
    assert_eq!(remote(&w, "dev").unwrap(), dev0);
}

/// RF-2: an approval signed by the person who wrote the tip itself, built
/// without `Repo::approve` (which is the only place that forbids it).
#[test]
fn rf_2_approver_approves_own_commit_with_a_hand_signed_record() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", person("alice"));
    let a = Approval::sign(&w.alice, w.repo.id(), &x, "dev", "alice", 1, true, "").unwrap();
    forge(&w, &x, &a);
    set_ref(&w, "dev", &x);
    let r = push(&w, "dev");
    assert!(refused(&r), "self-approval accepted at the remote: {r:?}");
}

/// RF-3: a merge commit whose second parent is approved, but whose contents
/// are not that commit's (nothing binds the merge commit's tree).
#[test]
fn rf_3_merge_commit_carries_content_the_approval_never_covered() {
    let w = world(ALWAYS, "");
    let wk = on(&w, "work", true, "a", "approved\n", agent("claude", "p"));
    approve_dev(&w, &wk);
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    w.repo.switch("x", None, true, &person("p")).unwrap();
    put(&w, "backdoor.txt", "not approved by anyone\n");
    let m = hand_merge(&w, &wk, agent("claude", "p"));
    set_ref(&w, "dev", &m);
    let r = push(&w, "dev");
    assert!(
        refused(&r),
        "the remote took a merge commit with unapproved content: {r:?}"
    );
}

/// RF-4: an approval for a commit that already landed on dev (any time
/// before, approvals never expire) is reused as the second parent of a new
/// merge commit with other content.
#[test]
fn rf_4_old_override_approval_reused_for_a_new_merge_commit() {
    let w = world(ALWAYS, "");
    let wk = on(&w, "work", true, "a", "approved\n", agent("claude", "p"));
    approve_dev(&w, &wk);
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    // Build stage: merges into a frozen branch now always make a merge
    // commit (was "fast-forward"), so the approval is used once here.
    assert_eq!(
        w.repo.merge("work", &person("p"), None).unwrap().outcome,
        "merged"
    );
    push(&w, "dev").unwrap();
    w.repo.switch("x", None, true, &person("p")).unwrap();
    put(&w, "backdoor.txt", "later, during the same freeze\n");
    let m = hand_merge(&w, &wk, agent("claude", "p"));
    set_ref(&w, "dev", &m);
    let before = remote(&w, "dev");
    let r = push(&w, "dev");
    assert!(
        refused(&r) && remote(&w, "dev") == before,
        "a commit landed on frozen dev on an approval given for an earlier one: {r:?}"
    );
}

/// RF-5: an approved tip covers every commit below it, written by anyone,
/// even when the person approved only the diff of the last commit.
#[test]
fn rf_5_approved_tip_covers_unapproved_commits_below_it() {
    let w = world(ALWAYS, "");
    let _u = on(&w, "work", true, "a", "unreviewed\n", agent("claude", "p"));
    let x = on(&w, "work", false, "b", "tiny\n", agent("claude", "p"));
    approve_dev(&w, &x);
    set_ref(&w, "dev", &x);
    let r = push(&w, "dev");
    // The protected-branch rule for a direct commit refuses (it needs an
    // approved merge); documented rule says "an approved tip".
    assert!(
        refused(&r),
        "two commits landed on a frozen branch on one approval of the second: {r:?}"
    );
}

/// RF-6: a branch that does not exist at the remote yet is created from
/// commits no one approved.
#[test]
fn rf_6_new_branch_with_a_frozen_name_is_created_during_the_freeze() {
    let w = world("freeze later 2000-01-01 2999-12-31", "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    set_ref(&w, "later", &x);
    let r = push(&w, "later");
    assert!(
        refused(&r),
        "a frozen branch name was created at the remote from unapproved commits: {r:?}"
    );
}

/// RF-6b: the same, with the freeze line removed from the pushed tip's own
/// `.sc-governance`. The remote must not read the freeze for a branch it
/// is about to create from the commit being pushed: the pusher wrote it.
#[test]
fn rf_6b_new_frozen_branch_with_the_freeze_dropped_from_its_own_rules() {
    let w = world("freeze later 2000-01-01 2999-12-31", "");
    w.repo.switch("work", None, true, &person("p")).unwrap();
    let rules = fs::read_to_string(w.root.join(".sc-governance")).unwrap();
    let without: String = rules
        .lines()
        .filter(|l| !l.starts_with("freeze"))
        .map(|l| format!("{l}\n"))
        .collect();
    put(&w, ".sc-governance", &without);
    put(&w, "a", "2\n");
    let x = commit(&w, "drop the freeze", person("p"));
    set_ref(&w, "later", &x);
    let r = push(&w, "later");
    assert!(
        refused(&r),
        "a frozen branch name was created at the remote by dropping the freeze from the pushed rules: {r:?}"
    );
    assert_eq!(remote(&w, "later"), None);
}

/// RF-7: an approval for another branch does not count.
#[test]
fn rf_7_approval_for_another_branch_is_refused() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    w.repo
        .approve(&x, "main", &w.alice, "alice", true, "", &person("alice"))
        .unwrap();
    set_ref(&w, "dev", &x);
    assert!(refused(&push(&w, "dev")));
}

/// RF-8: an approval without --override-freeze does not count.
#[test]
fn rf_8_plain_approval_is_refused() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    w.repo
        .approve(&x, "dev", &w.alice, "alice", false, "", &person("alice"))
        .unwrap();
    set_ref(&w, "dev", &x);
    assert!(refused(&push(&w, "dev")));
}

/// RF-9: approval of a different commit; approved tip plus an extra commit.
#[test]
fn rf_9_other_commit_or_extra_commit_after_the_approved_one_is_refused() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    let y = on(&w, "other", true, "c", "3\n", agent("claude", "p"));
    approve_dev(&w, &y);
    set_ref(&w, "dev", &x);
    assert!(
        refused(&push(&w, "dev")),
        "approval of another commit counted"
    );
    w.repo.switch("work", None, false, &person("p")).unwrap();
    approve_dev(&w, &x);
    let z = on(&w, "work", false, "d", "4\n", agent("claude", "p"));
    set_ref(&w, "dev", &z);
    assert!(
        refused(&push(&w, "dev")),
        "commit after the approved one landed"
    );
}

/// RF-10: unlisted approver, wrong key under a listed name, bad signature.
#[test]
fn rf_10_unlisted_approver_wrong_key_and_bad_signature_are_refused() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    let eve = Key::generate().unwrap();
    forge(
        &w,
        &x,
        &Approval::sign(&eve, w.repo.id(), &x, "dev", "eve", 1, true, "").unwrap(),
    );
    forge(
        &w,
        &x,
        &Approval::sign(&eve, w.repo.id(), &x, "dev", "alice", 1, true, "").unwrap(),
    );
    let mut bad = Approval::sign(&w.alice, w.repo.id(), &x, "dev", "alice", 1, true, "").unwrap();
    bad.note = "changed after signing".into();
    forge(&w, &x, &bad);
    set_ref(&w, "dev", &x);
    assert!(refused(&push(&w, "dev")));
}

/// RF-11: the same push carries a governance change that adds an approver
/// and ends the freeze. Rules come from the remote's current tip.
#[test]
fn rf_11_governance_changed_in_the_same_push_does_not_help() {
    let w = world(ALWAYS, "");
    let eve = Key::generate().unwrap();
    let t = on(
        &w,
        "work",
        true,
        ".sc-governance",
        &format!("approver eve {}\n", gov::public_key_hex(&eve).unwrap()),
        person("eve"),
    );
    forge(
        &w,
        &t,
        &Approval::sign(&eve, w.repo.id(), &t, "dev", "eve", 1, true, "").unwrap(),
    );
    set_ref(&w, "dev", &t);
    assert!(
        refused(&push(&w, "dev")),
        "new approver trusted in the same push"
    );
}

/// RF-12: `sc land` onto the frozen branch.
#[test]
fn rf_12_land_onto_a_frozen_branch_is_refused() {
    let w = world(ALWAYS, "");
    on(&w, "work", true, "z", "new\n", agent("claude", "p"));
    push(&w, "work").unwrap();
    let r = w
        .repo
        .land(&w.h, "work", "dev", &agent("claude", "p"), None, None);
    assert!(
        matches!(r, Err(RepoError::Governance(ref m)) if m.contains("frozen")),
        "{r:?}"
    );
}

/// RF-13: a protected branch that is also frozen keeps its own rules.
#[test]
fn rf_13_protected_frozen_branch_still_refuses_a_direct_commit() {
    let w = world(ALWAYS, "branch main\nbranch dev\n");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    set_ref(&w, "dev", &x);
    let before = remote(&w, "dev");
    assert!(push(&w, "dev").is_err());
    assert_eq!(remote(&w, "dev"), before);
}

// ---- B. legitimate work that must not be refused ----

/// RF-14: a freeze that ended yesterday or starts tomorrow holds nothing;
/// one that ends today still does (inclusive, UTC).
#[test]
fn rf_14_freeze_window_edges() {
    for (from, to, held) in [
        (today() - 3, today() - 1, false),
        (today() + 1, today() + 3, false),
        (today() - 3, today(), true),
        (today(), today() + 3, true),
    ] {
        let w = world(&format!("freeze dev {} {}", date(from), date(to)), "");
        let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
        set_ref(&w, "dev", &x);
        let r = push(&w, "dev");
        if held {
            assert!(refused(&r), "freeze {from}..{to} not held: {r:?}");
        } else {
            assert!(r.is_ok(), "freeze {from}..{to} refused work: {r:?}");
            assert_eq!(remote(&w, "dev").unwrap(), x);
        }
    }
}

/// RF-15: other branches are not touched by a freeze on dev.
#[test]
fn rf_15_other_branches_are_not_frozen() {
    let w = world(ALWAYS, "");
    on(&w, "feature", true, "f", "1\n", agent("claude", "p"));
    push(&w, "feature").unwrap();
    on(&w, "main", false, "m", "1\n", person("p"));
    push(&w, "main").unwrap();
}

/// RF-16: an approval given after an earlier refused push reaches the remote
/// and the approved merge then lands (T99), including with an approver
/// key that signs while the tip's objects are already there.
#[test]
fn rf_16_approval_given_after_a_refused_push_lands() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    set_ref(&w, "dev", &x);
    assert!(refused(&push(&w, "dev")));
    // Build stage: what lands during a freeze is a merge commit of the
    // approved commit (no longer the approved tip itself), so put dev back
    // and merge. The approval was given after `x` reached the remote.
    let before = remote(&w, "dev").unwrap();
    set_ref(&w, "dev", &before);
    approve_dev(&w, &x);
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    let m = w.repo.merge("work", &person("p"), None).unwrap();
    assert!(push(&w, "dev").is_ok());
    assert_eq!(remote(&w, "dev").unwrap(), m.commit.unwrap());
}

// ---- C. records now that the tip's always travel ----

/// RF-17: a record file can be filled with junk (well-formed, unsigned)
/// until the remote's copy for a commit is at the 64 MiB read cap; the real
/// approval then pushes it over, every later read of that file fails, and
/// the approved commit can never land at the remote.
#[test]
fn rf_17_junk_records_poison_a_commit_s_approval_file_at_the_remote() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    let mut junk =
        Approval::sign(&w.alice, w.repo.id(), &x, "dev", "nobody", 1, false, "").unwrap();
    let base = serde_json::to_string(&junk).unwrap().len() + 1;
    junk.note = "x".repeat((64 << 20) - 10 - base);
    forge(&w, &x, &junk);
    push(&w, "work").unwrap();
    // The victim's own copy holds only the real approval.
    let f = w.root.join(".sc/approvals").join(format!("{x}.jsonl"));
    fs::remove_file(&f).unwrap();
    approve_dev(&w, &x);
    // Build stage: land it the way a freeze now requires, as a merge commit.
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    w.repo.merge("work", &person("p"), None).unwrap();
    let r = push(&w, "dev");
    assert!(
        r.is_ok(),
        "junk pushed by someone else keeps an approved commit off the remote: {r:?}"
    );
}

/// RF-18: the same line twice in one record file is stored twice.
#[test]
fn rf_18_duplicate_lines_in_one_file_are_stored_once() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    let a = Approval::sign(&w.alice, w.repo.id(), &x, "dev", "alice", 1, true, "").unwrap();
    forge(&w, &x, &a);
    forge(&w, &x, &a);
    push(&w, "work").unwrap();
    let text = fs::read_to_string(w.h.join(".sc/approvals").join(format!("{x}.jsonl"))).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
}

/// RF-19: malformed lines, other JSON, invalid UTF-8 never travel.
#[test]
fn rf_19_malformed_lines_do_not_travel() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    let p = w.root.join(".sc/approvals").join(format!("{x}.jsonl"));
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut raw = b"not json\n{}\nnull\n[1]\n{\"format\":1}\n".to_vec();
    raw.extend_from_slice(&[0xff, 0xfe, b'\n']);
    fs::write(&p, raw).unwrap();
    push(&w, "work").unwrap();
    let q = w.h.join(".sc/approvals").join(format!("{x}.jsonl"));
    assert!(!q.exists() || fs::read_to_string(&q).unwrap().is_empty());
}

/// RF-20: records for a commit the remote does not have are not sent.
#[test]
fn rf_20_records_for_unrelated_commits_do_not_travel() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    let ghost = "ab".repeat(32);
    let a = Approval::sign(&w.alice, w.repo.id(), &ghost, "dev", "alice", 1, true, "").unwrap();
    forge(&w, &ghost, &a);
    push(&w, "work").unwrap();
    assert!(
        !w.h.join(".sc/approvals")
            .join(format!("{ghost}.jsonl"))
            .exists()
    );
    let _ = (&x, &w.d);
}

// ---- red team of the review fixes (2026-12-12) ----

/// RV-1 (#25): the hub's HEAD names a branch it does not have. `sc init
/// --bare` leaves HEAD on `main`; a team whose only branch is `trunk` never
/// pushes `main`. RF-6b reads the remote's rules from HEAD, finds none, and
/// the pushed tip's own rules (written by the pusher) decide alone.
#[test]
fn rv_1_new_frozen_branch_when_the_hub_head_names_a_missing_branch() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    let w = W {
        d,
        root,
        repo,
        h,
        alice: Key::generate().unwrap(),
    };
    put(&w, ".sc-visibility", "public **\n");
    put(&w, ".sc-governance", "freeze later 2000-01-01 2999-12-31\n");
    put(&w, "a", "1\n");
    commit(&w, "init", person("root"));
    w.repo.create_branch("trunk", None, &person("p")).unwrap();
    push(&w, "trunk").unwrap();
    assert_eq!(remote(&w, "main"), None, "the hub has no main");
    w.repo.switch("work", None, true, &person("p")).unwrap();
    put(&w, ".sc-governance", "");
    put(&w, "a", "2\n");
    let x = commit(&w, "drop the freeze", person("p"));
    set_ref(&w, "later", &x);
    let r = push(&w, "later");
    assert!(
        refused(&r),
        "frozen branch created at a hub whose HEAD names a missing branch: {r:?}"
    );
}

/// RV-2 (#25, RF-22): the freeze is written in another branch's rules
/// (`dev` freezes `later`), not in HEAD's. Only HEAD's rules are read.
#[test]
fn rv_2_new_frozen_branch_frozen_only_in_a_non_head_branch() {
    let w = world("", "");
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    let rules = fs::read_to_string(w.root.join(".sc-governance")).unwrap();
    put(
        &w,
        ".sc-governance",
        &format!("{rules}freeze later 2000-01-01 2999-12-31\n"),
    );
    commit(&w, "freeze later", person("root"));
    push(&w, "dev").unwrap();
    w.repo.switch("main", None, false, &person("p")).unwrap();
    let x = on(&w, "work", true, "a", "2\n", agent("claude", "p"));
    set_ref(&w, "later", &x);
    let r = push(&w, "later");
    assert!(
        refused(&r),
        "frozen (in dev's rules) branch created from unapproved commits: {r:?}"
    );
}

/// RV-3 (pre-existing, same class as #29): a pull run in the hub moves a
/// frozen branch with no judging at all; only a push is judged.
#[test]
fn rv_3_a_pull_in_the_hub_moves_a_frozen_branch_unjudged() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "unapproved\n", agent("claude", "p"));
    set_ref(&w, "dev", &x);
    let before = remote(&w, "dev");
    assert!(refused(&push(&w, "dev")), "the push is refused");
    let hub = Repo::open(&w.h).unwrap();
    let r = hub.pull(&w.root, "dev", false, &person("ops"), None, None);
    assert!(
        r.is_err() && remote(&w, "dev") == before,
        "a pull in the hub put {x} on frozen dev: {r:?}"
    );
}

/// T124 fix: a pull with `--take-remote` in the hub does not replace the
/// history of a branch its rules guard (here a freeze the branch's own
/// tip added, pushed while the branch was not yet frozen).
#[test]
fn rv_3b_a_take_remote_pull_in_the_hub_does_not_replace_a_frozen_branch() {
    let w = world("", "");
    let init = w.repo.head().unwrap().unwrap();
    // dev moves on to x1, whose rules freeze dev from now on.
    put(
        &w,
        ".sc-governance",
        &format!(
            "{ALWAYS}\napprover alice {}\n",
            gov::public_key_hex(&w.alice).unwrap()
        ),
    );
    let x1 = on(&w, "dev", false, "a", "x1\n", person("p"));
    push(&w, "dev").unwrap();
    assert_eq!(remote(&w, "dev").as_deref(), Some(x1.as_str()));
    // Another line from init.
    w.repo.switch("main", None, false, &person("p")).unwrap();
    w.repo
        .create_branch("other", Some(&init), &person("p"))
        .unwrap();
    let x2 = on(&w, "other", false, "a", "x2\n", person("p"));
    set_ref(&w, "dev", &x2);
    let hub = Repo::open(&w.h).unwrap();
    let r = hub.pull(&w.root, "dev", true, &person("ops"), None, None);
    assert!(
        r.is_err() && remote(&w, "dev").as_deref() == Some(x1.as_str()),
        "a take-remote pull replaced frozen dev: {r:?}"
    ); // And this hub still clones: frozen dev's commit is on no other
    // branch, which a judged fill of the new clone would refuse.
    let dst = w.d.path().join("clone");
    assert!(Repo::clone_from(&w.h, &dst, &person("bea"), None, None).is_ok());
}

/// T124 fix, the other side: cloning a hub still works when a frozen
/// branch sits on commits no other branch has and sorts after `main`.
/// Filling a new clone is not judged (the source judged those branches);
/// judged, `zdev` would be refused as a frozen branch made from new
/// commits.
#[test]
fn rv_3c_cloning_a_hub_with_a_frozen_branch_still_works() {
    let w = world("", "");
    w.repo.create_branch("zdev", None, &person("p")).unwrap();
    push(&w, "zdev").unwrap();
    put(
        &w,
        ".sc-governance",
        &format!(
            "freeze zdev 2000-01-01 2999-12-31\napprover alice {}\n",
            gov::public_key_hex(&w.alice).unwrap()
        ),
    );
    on(&w, "zdev", false, "a", "z\n", person("p"));
    push(&w, "zdev").unwrap();
    let dst = w.d.path().join("clone");
    let r = Repo::clone_from(&w.h, &dst, &person("bea"), None, None);
    assert!(r.is_ok(), "the hub no longer clones: {:?}", r.err());
}

/// Issue #42 (studio lead: yes): a branch whose commit carries no rules
/// file follows `main`'s. `legacy` dropped its rules file; `main` protects
/// `legacy`. An agent's unapproved change pushed to it is refused, as it
/// would be if `legacy` carried those rules itself (RH-16).
#[test]
fn issue_42_a_branch_without_rules_follows_mains() {
    let w = world("", "");
    w.repo.create_branch("legacy", None, &person("p")).unwrap();
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    fs::remove_file(w.root.join(".sc-governance")).unwrap();
    commit(&w, "no rules", person("p"));
    push(&w, "legacy").unwrap();
    w.repo.switch("main", None, false, &person("p")).unwrap();
    put(
        &w,
        ".sc-governance",
        &format!(
            "branch legacy\nprotect q\napprover alice {}\n",
            gov::public_key_hex(&w.alice).unwrap()
        ),
    );
    commit(&w, "protect legacy", person("p"));
    push(&w, "main").unwrap();
    let before = remote(&w, "legacy");
    // Locally too: the agent's commit straight onto legacy is refused.
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    put(&w, "q", "direct\n");
    let direct = w.repo.commit(
        &sc::repo::CommitOpts {
            message: "direct".into(),
            by: agent("claude", "p"),
            ..Default::default()
        },
        None,
    );
    assert!(
        direct.is_err(),
        "a local commit on legacy took main's protection lightly: {direct:?}"
    );
    put(&w, "q", "y\n");
    // The client's own check refuses the commit on legacy now; made on a
    // side branch and moved there by hand, as a client that skips it would.
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    let y = on(&w, "side", true, "q", "y\n", agent("claude", "p"));
    set_ref(&w, "legacy", &y);
    let r = push(&w, "legacy");
    assert!(
        r.is_err() && remote(&w, "legacy") == before,
        "an unapproved commit landed on legacy, which main protects: {r:?}"
    );
}
