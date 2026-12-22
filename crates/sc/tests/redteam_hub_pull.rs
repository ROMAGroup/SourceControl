//! Red team for the hub pull (T124); see
//! docs/security/redteam/2026-12-12-hub-pull.md. Each test asserts the
//! behaviour the docs promise, so a failing test is a confirmed finding;
//! a passing one is a refuted attack.

mod addrules;

use sc::crypto::Key;
use sc::gov;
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
#[allow(dead_code)]
fn today() -> i64 {
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 86_400) as i64
}
#[allow(dead_code)]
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
/// A merge commit made the way T55 allows: merge state written by hand.
fn hand_merge(w: &W, theirs: &str, by: By) -> String {
    let state = serde_json::json!({ "theirs": theirs, "branch": "work" });
    fs::write(w.root.join(".sc/local/merge.json"), state.to_string()).unwrap();
    commit(w, "Merge work", by)
}
fn pk(w: &W) -> String {
    gov::public_key_hex(&w.alice).unwrap()
}
fn hub(w: &W) -> Repo {
    Repo::open(&w.h).unwrap()
}
/// A second, empty hub with the same id and the same branches pushed.
fn twin(w: &W) -> PathBuf {
    let t = w.d.path().join("twin");
    Repo::init_bare(&t, Some(w.repo.id())).unwrap();
    let cur = w.repo.current_branch().unwrap();
    for b in ["main", "dev"] {
        w.repo.push(&t, b, &person("p"), None, None).unwrap();
    }
    let _ = cur;
    t
}
fn push_to(w: &W, t: &std::path::Path, b: &str) -> Result<sc::repo::SyncResult, RepoError> {
    w.repo.push(t, b, &person("p"), None, None)
}
fn public_hub(w: &W) {
    fs::write(w.h.join(".sc-visibility"), "public **\n").unwrap();
}
fn pull(w: &W, b: &str, take: bool) -> Result<sc::repo::SyncResult, RepoError> {
    hub(w).pull(&w.root, b, take, &person("ops"), None, None)
}
fn reachable(w: &W, from_branch: &str, id: &str) -> bool {
    let h = hub(w);
    match remote(w, from_branch) {
        Some(t) => h
            .log(&t, 100_000)
            .unwrap()
            .iter()
            .any(|(c, _)| c.as_str() == id),
        None => false,
    }
}
fn any_branch_reaches(w: &W, id: &str) -> bool {
    hub(w)
        .branches()
        .unwrap()
        .keys()
        .any(|b| reachable(w, b, id))
}

/// RH-1: the hub marker is "no remote". `sc remote <dir>` is a public
/// command: setting it in the hub turns off all judging of its pulls.
#[test]
fn rh_1_sc_remote_in_the_hub_turns_off_judging_of_pulls() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "unapproved\n", agent("claude", "p"));
    set_ref(&w, "dev", &x);
    let before = remote(&w, "dev");
    let h = hub(&w);
    // what `sc remote <dir>` does
    h.set_remote(&w.root).unwrap();
    let r = h.pull(&w.root, "dev", false, &person("ops"), None, None);
    assert!(
        r.is_err() && remote(&w, "dev") == before,
        "after `sc remote`, the hub took {x} onto frozen dev: {r:?}"
    );
}

/// RH-2: the same through a remote that points at the hub itself, which
/// `set_remote` accepts (same id).
#[test]
fn rh_2_remote_set_to_the_hub_itself_turns_off_judging() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "unapproved\n", agent("claude", "p"));
    set_ref(&w, "dev", &x);
    let before = remote(&w, "dev");
    let h = hub(&w);
    let _ = h.set_remote(&w.h);
    let r = h.pull(&w.root, "dev", false, &person("ops"), None, None);
    assert!(
        r.is_err() && remote(&w, "dev") == before,
        "a hub with itself as remote took {x} onto frozen dev: {r:?}"
    );
}

/// RH-3: a protected branch that is not in the hub yet is created by a pull
/// from unapproved commits.
#[test]
fn rh_3_pull_creates_a_protected_branch_from_unapproved_commits() {
    let w = world("", "branch rel\nprotect a f q z secret/**\n");
    let x = on(&w, "work", true, "a", "unapproved\n", agent("claude", "p"));
    let t = twin(&w);
    set_ref(&w, "rel", &x);
    assert!(push_to(&w, &t, "rel").is_err(), "the push is refused");
    let r = pull(&w, "rel", false);
    assert!(
        r.is_err() && remote(&w, "rel").is_none(),
        "pull created protected rel: {r:?}"
    );
}

/// RH-4: a frozen new branch whose own tip dropped the freeze (RF-6b) by pull.
#[test]
fn rh_4_pull_creates_a_frozen_branch_with_the_freeze_dropped_from_its_tip() {
    let w = world("freeze later 2000-01-01 2999-12-31", "");
    w.repo.switch("work", None, true, &person("p")).unwrap();
    put(
        &w,
        ".sc-governance",
        &format!("approver alice {}\n", pk(&w)),
    );
    put(&w, "a", "2\n");
    let x = commit(&w, "drop the freeze", person("p"));
    set_ref(&w, "later", &x);
    let r = pull(&w, "later", false);
    assert!(
        r.is_err() && remote(&w, "later").is_none(),
        "pull created frozen `later`: {r:?}"
    );
}

/// RH-5: a held hub: a fast-forward pull of unapproved commits on a branch
/// is judged as a push of the same commit is (differential).
#[test]
fn rh_5_held_hub_judges_a_pull_like_a_push() {
    let w = world("", "hold");
    let x = on(&w, "work", true, "a", "unapproved\n", person("p"));
    let t = twin(&w);
    set_ref(&w, "dev", &x);
    let before = remote(&w, "dev");
    let pushed = push_to(&w, &t, "dev");
    let pulled = pull(&w, "dev", false);
    assert_eq!(
        pushed.is_err(),
        pulled.is_err(),
        "push {pushed:?} but pull {pulled:?}"
    );
    if pushed.is_err() {
        assert_eq!(remote(&w, "dev"), before);
    }
}

/// RH-6: take-remote replacing a branch whose old tip's rules say `hold`
/// (the hold is added by the tip itself, pushed while not yet held).
#[test]
fn rh_6_take_remote_replaces_a_held_branch() {
    let w = world("", "");
    let init = w.repo.head().unwrap().unwrap();
    put(
        &w,
        ".sc-governance",
        &format!("hold\napprover alice {}\n", pk(&w)),
    );
    let x1 = on(&w, "dev", false, "a", "x1\n", person("p"));
    push(&w, "dev").unwrap();
    w.repo.switch("main", None, false, &person("p")).unwrap();
    w.repo
        .create_branch("other", Some(&init), &person("p"))
        .unwrap();
    let x2 = on(&w, "other", false, "a", "x2\n", person("p"));
    set_ref(&w, "dev", &x2);
    let r = pull(&w, "dev", true);
    assert!(
        r.is_err() && remote(&w, "dev").as_deref() == Some(x1.as_str()),
        "a held branch was replaced by pull --take-remote: {r:?}"
    );
}

/// RH-7: agent-deny. The rules in force at the source lacked the agent-deny
/// line when the agent committed, then a person approved and merged by hand
/// (T55-style); a push and a pull must agree.
#[test]
fn rh_7_agent_deny_is_judged_in_a_hub_pull_as_in_a_push() {
    let w = world(
        "",
        "branch main dev\nprotect a f q z secret/**\nagent-deny claude secret/**\n",
    );
    w.repo.switch("work", None, true, &person("p")).unwrap();
    let t = twin(&w);
    // the agent line is dropped on the work branch by a person
    put(
        &w,
        ".sc-governance",
        &format!("approver alice {}\n", pk(&w)),
    );
    commit(&w, "drop rules", person("p"));
    // (`main`'s line still binds the branch, issue #44: a client without
    // that check.)
    let x = addrules::as_older_sc(&w.root, || {
        on(&w, "work", false, "secret/k", "1\n", agent("claude", "p"))
    });
    approve_dev(&w, &x);
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    w.repo.switch("x", None, true, &person("p")).unwrap();
    let m = hand_merge(&w, &x, person("p"));
    set_ref(&w, "dev", &m);
    let before = remote(&w, "dev");
    let pushed = push_to(&w, &t, "dev");
    let pulled = pull(&w, "dev", false);
    assert_eq!(
        pushed.is_err(),
        pulled.is_err(),
        "push {pushed:?} but pull {pulled:?}"
    );
    if pushed.is_err() {
        assert_eq!(remote(&w, "dev"), before);
    }
}

/// RH-8 (regression): a hub admin's legitimate pull of an approved merge
/// into a protected branch works; the approval record travels with it.
#[test]
fn rh_8_a_legitimate_approved_merge_is_pulled() {
    let w = world("", "branch main dev\nprotect a f q z secret/**\n");
    let x = on(&w, "work", true, "a", "approved\n", agent("claude", "p"));
    approve_dev(&w, &x);
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    w.repo.merge("work", &person("p"), None).unwrap();
    let tip = w.repo.head().unwrap().unwrap();
    let r = pull(&w, "dev", false);
    assert!(
        r.is_ok() && remote(&w, "dev").as_deref() == Some(tip.as_str()),
        "refused a pull the push accepts: {r:?}"
    );
}

/// RH-9 (regression): unrelated branches still move and appear while
/// another branch is frozen or protected.
#[test]
fn rh_9_unguarded_branches_still_pull() {
    let w = world(ALWAYS, "branch main\nprotect a f q z secret/**\n");
    let x = on(&w, "feat", true, "f", "1\n", agent("claude", "p"));
    let r = pull(&w, "feat", false);
    assert!(r.is_ok(), "a new unguarded branch is refused: {r:?}");
    let y = on(&w, "feat", false, "f", "2\n", agent("claude", "p"));
    let r = pull(&w, "feat", false);
    assert!(
        r.is_ok() && remote(&w, "feat").as_deref() == Some(y.as_str()),
        "forward move of an unguarded branch refused: {r:?} (x={x})"
    );
}

/// RH-10 (regression): a take-remote pull of an unguarded branch whose
/// diverged side holds commits already on main must not be refused on a
/// lock over a file those commits changed before it was locked.
///
/// Build stage: this move is forward, not a replacement; the refusal comes
/// from the lock walk, which push shares. Kept as written, ignored until
/// issue #41.
#[test]
#[ignore = "shared with push: the lock walk counts commits already on another branch; issue #41"]
fn rh_10_take_remote_not_refused_for_history_main_already_has() {
    let w = world("", "");
    public_hub(&w);
    // main gets a change to `a` by bob.
    w.repo.switch("main", None, false, &person("p")).unwrap();
    put(&w, "a", "bob\n");
    let m1 = commit(&w, "bob a", person("bob"));
    push(&w, "main").unwrap();
    // The hub's dev goes its own way, then alice locks `a`.
    let h = hub(&w);
    h.lock_files(&["a".to_string()], "", &person("alice"))
        .unwrap();
    // work: dev diverges from the hub's dev (which is init) by merging main
    // is not needed: dev here is a new line over m1.
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    put(&w, "d", "d\n");
    let d1 = commit(&w, "dev side", person("p"));
    // hub dev moves on a different line, from init
    let hub_dev = remote(&w, "dev").unwrap();
    assert_ne!(hub_dev, d1);
    // make the local dev contain m1 (history main already has)
    w.repo.switch("main", None, false, &person("p")).unwrap();
    w.repo
        .create_branch("dev2", Some(&m1), &person("p"))
        .unwrap();
    w.repo.switch("dev2", None, false, &person("p")).unwrap();
    put(&w, "d", "d2\n");
    let d2 = commit(&w, "dev2", person("p"));
    set_ref(&w, "dev", &d2);
    let r = pull(&w, "dev", true);
    assert!(
        r.is_ok() && remote(&w, "dev").as_deref() == Some(d2.as_str()),
        "legit take-remote pull refused: {r:?}"
    );
}

/// RH-11: the lock check in a pull: a commit by someone else on a file
/// locked in the hub.
#[test]
fn rh_11_locked_file_changed_by_another_is_refused_by_pull() {
    let w = world("", "");
    public_hub(&w);
    hub(&w)
        .lock_files(&["a".to_string()], "", &person("alice"))
        .unwrap();
    let x = on(&w, "work", true, "a", "bob\n", person("bob"));
    set_ref(&w, "dev", &x);
    let r = pull(&w, "dev", false);
    assert!(r.is_err(), "bob changed alice's locked file by pull: {r:?}");
}

/// RH-12: take-remote of an unguarded branch with a lock violation: the
/// diverged path must still be lock-checked.
#[test]
fn rh_12_take_remote_cannot_bring_a_locked_file_change() {
    let w = world("", "");
    public_hub(&w);
    let init = w.repo.head().unwrap().unwrap();
    // hub's dev moves so the next one diverges
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    put(&w, "z", "z\n");
    commit(&w, "dev z", person("p"));
    push(&w, "dev").unwrap();
    hub(&w)
        .lock_files(&["a".to_string()], "", &person("alice"))
        .unwrap();
    w.repo.switch("main", None, false, &person("p")).unwrap();
    w.repo
        .create_branch("other", Some(&init), &person("p"))
        .unwrap();
    let x = on(&w, "other", false, "a", "bob\n", person("bob"));
    set_ref(&w, "dev", &x);
    let before = remote(&w, "dev");
    let r = pull(&w, "dev", true);
    assert!(
        r.is_err() && remote(&w, "dev") == before,
        "take-remote carried a locked-file change: {r:?}"
    );
}

/// RH-13: the backup name is predictable (`backup/<branch>-<8 of old>`).
/// Someone pushes a branch of that name first; the take-remote then
/// "keeps" nothing and the old tip is no longer on any branch.
///
/// Build stage: the hub refuses to replace history by pull (RH-15), so the
/// old tip stays on `dev`. The backup naming is fixed too; see
/// `rh_13b_*` for a client, where take-remote still runs.
#[test]
fn rh_13_a_squatted_backup_name_loses_the_old_history() {
    let w = world("", "");
    let init = w.repo.head().unwrap().unwrap();
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    put(&w, "z", "z\n");
    let old = commit(&w, "dev z", person("p"));
    push(&w, "dev").unwrap();
    // squat
    let name = format!("backup/dev-{}", &old[..8]);
    w.repo.switch("main", None, false, &person("p")).unwrap();
    w.repo
        .create_branch("tmp", Some(&init), &person("p"))
        .unwrap();
    let s = on(&w, "tmp", false, "s", "s\n", person("p"));
    set_ref(&w, &name, &s);
    let sq = push(&w, &name);
    assert!(sq.is_ok(), "could not squat: {sq:?}");
    // a diverged dev
    let x = on(&w, "other", true, "a", "x\n", person("p"));
    let _ = x;
    w.repo
        .create_branch("other2", Some(&init), &person("p"))
        .unwrap();
    let y = on(&w, "other2", false, "q", "y\n", person("p"));
    set_ref(&w, "dev", &y);
    let r = pull(&w, "dev", true);
    assert!(r.is_err(), "the hub replaced dev's history: {r:?}");
    assert!(
        any_branch_reaches(&w, &old),
        "the take-remote left the old dev tip {old} on no branch (backup name was taken)"
    );
}

/// RH-14: the backup branch is made with no check of its own: a name the
/// rules protect is created at commits nobody approved.
#[test]
fn rh_14_backup_branch_creation_skips_the_protected_new_branch_rule() {
    let w = world("", "");
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    put(&w, "z", "z\n");
    let old = commit(&w, "dev z unreviewed", agent("claude", "p"));
    push(&w, "dev").unwrap();
    let name = format!("backup/dev-{}", &old[..8]);
    // main's rules (pushed next) protect that exact name
    w.repo.switch("main", None, false, &person("p")).unwrap();
    put(
        &w,
        ".sc-governance",
        &format!(
            "branch {name}\nprotect a f q z secret/**\napprover alice {}\n",
            pk(&w)
        ),
    );
    commit(&w, "rules", person("p"));
    push(&w, "main").unwrap();
    let init = w.repo.resolve("main").unwrap();
    let _ = init;
    let first = w
        .repo
        .log(&w.repo.resolve("main").unwrap(), 10)
        .unwrap()
        .last()
        .unwrap()
        .0
        .clone();
    w.repo
        .create_branch("other", Some(&first), &person("p"))
        .unwrap();
    let y = on(&w, "other", false, "q", "y\n", person("p"));
    set_ref(&w, "dev", &y);
    let _ = pull(&w, "dev", true);
    assert!(
        remote(&w, &name).is_none(),
        "a protected branch name {name} was created at unapproved commits"
    );
}

/// RH-15: a branch protected only by another branch's rules (its own tip
/// predates them) is replaced whole by take-remote; a push of any
/// non-forward move is refused.
#[test]
fn rh_15_take_remote_replaces_a_branch_main_protects_but_its_own_tip_lacks_rules() {
    let w = world("", "");
    // legacy: its tip has no rules file.
    w.repo.switch("main", None, false, &person("p")).unwrap();
    w.repo.create_branch("legacy", None, &person("p")).unwrap();
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    fs::remove_file(w.root.join(".sc-governance")).unwrap();
    commit(&w, "no rules", person("p"));
    push(&w, "legacy").unwrap();
    // main now protects legacy.
    w.repo.switch("main", None, false, &person("p")).unwrap();
    put(
        &w,
        ".sc-governance",
        &format!(
            "branch legacy\nprotect a f q z secret/**\napprover alice {}\n",
            pk(&w)
        ),
    );
    commit(&w, "protect legacy", person("p"));
    push(&w, "main").unwrap();
    let init = w
        .repo
        .log(&w.repo.resolve("main").unwrap(), 10)
        .unwrap()
        .last()
        .unwrap()
        .0
        .clone();
    w.repo
        .create_branch("other", Some(&init), &person("p"))
        .unwrap();
    let y = on(&w, "other", false, "q", "y\n", agent("claude", "p"));
    set_ref(&w, "legacy", &y);
    let before = remote(&w, "legacy");
    let r = pull(&w, "legacy", true);
    assert!(
        r.is_err() && remote(&w, "legacy") == before,
        "main's rules protect legacy but pull --take-remote replaced it: {r:?}"
    );
}

/// RH-16: the forward pull of the same legacy branch with unapproved
/// commits (same blind spot for a plain move forward).
#[test]
fn rh_16_forward_pull_onto_a_branch_main_protects_but_its_tip_lacks_rules() {
    let w = world("", "");
    w.repo.switch("main", None, false, &person("p")).unwrap();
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
            "branch legacy\nprotect a f q z secret/**\napprover alice {}\n",
            pk(&w)
        ),
    );
    commit(&w, "protect legacy", person("p"));
    push(&w, "main").unwrap();
    let t2 = w.d.path().join("twin2");
    Repo::init_bare(&t2, Some(w.repo.id())).unwrap();
    for b in ["legacy", "main"] {
        push_to(&w, &t2, b).unwrap();
    }
    // By a client that skips its own checks: `sc` refuses this commit now.
    w.repo.switch("legacy", None, false, &person("p")).unwrap();
    let y = addrules::as_older_sc(&w.root, || {
        on(&w, "legacy", false, "q", "y\n", agent("claude", "p"))
    });
    eprintln!(
        "RH16 same commit pushed to a twin hub: {:?}",
        push_to(&w, &t2, "legacy").map(|r| r.outcome)
    );
    let r = pull(&w, "legacy", false);
    assert!(
        r.is_err() && remote(&w, "legacy").as_deref() != Some(y.as_str()),
        "unapproved commit landed on legacy, which main protects: {r:?}"
    );
}

/// RH-17: a non-bare hub (made by cloning, remote file removed) with its
/// HEAD on a protected main: a pull of main from unapproved commits.
#[test]
fn rh_17_non_bare_hub_on_protected_main_is_judged() {
    let w = world("", "branch main\nprotect a f q z secret/**\n");
    let hub_dir = w.d.path().join("hub2");
    let (h2, _) = Repo::clone_from(&w.h, &hub_dir, &person("ops"), None, None).unwrap();
    fs::remove_file(hub_dir.join(".sc/local/remote")).unwrap();
    assert!(h2.remote().is_none());
    let x = on(&w, "work", true, "a", "unapproved\n", agent("claude", "p"));
    let t = twin(&w);
    set_ref(&w, "main", &x);
    let before = h2.head().unwrap();
    eprintln!(
        "RH17 push to twin: {:?}",
        push_to(&w, &t, "main").map(|r| r.outcome)
    );
    let r = h2.pull(&w.root, "main", false, &person("ops"), None, None);
    assert!(
        r.is_err() && h2.head().unwrap() == before,
        "a non-bare hub moved protected main by pull: {r:?}"
    );
    assert_eq!(
        fs::read_to_string(hub_dir.join("a")).unwrap(),
        "1\n",
        "files changed"
    );
}

/// RH-18: a refused take-remote pull leaves nothing behind (no backup
/// branch) when it fails after the backup was made (dirty non-bare hub).
#[test]
fn rh_18_a_failed_take_remote_leaves_no_backup_branch() {
    let w = world("", "");
    let hub_dir = w.d.path().join("hub2");
    let (h2, _) = Repo::clone_from(&w.h, &hub_dir, &person("ops"), None, None).unwrap();
    fs::remove_file(hub_dir.join(".sc/local/remote")).unwrap();
    // hub2 commits on main so it diverges from work's main
    fs::write(hub_dir.join("h"), "h\n").unwrap();
    h2.commit(
        &CommitOpts {
            message: "hub side".into(),
            by: person("ops"),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let x = on(&w, "other", true, "a", "x\n", person("p"));
    set_ref(&w, "main", &x);
    fs::write(hub_dir.join("dirty"), "d\n").unwrap();
    fs::write(hub_dir.join("a"), "dirty\n").unwrap();
    let before = h2.branches().unwrap();
    let r = h2.pull(&w.root, "main", true, &person("ops"), None, None);
    assert!(r.is_err(), "dirty tree should stop the pull: {r:?}");
    assert_eq!(
        h2.branches().unwrap(),
        before,
        "a refused pull still wrote refs (backup branch)"
    );
}

/// RH-19: clone_from reaches the unjudged fill only into a new directory:
/// pointing it at the hub must not change the hub.
#[test]
fn rh_19_clone_from_into_an_existing_hub_is_refused() {
    let w = world(ALWAYS, "");
    let x = on(&w, "work", true, "a", "unapproved\n", agent("claude", "p"));
    set_ref(&w, "dev", &x);
    let before = hub(&w).branches().unwrap();
    // clone the work dir (it holds unapproved dev) over the hub dir
    let r = Repo::clone_from(&w.root, &w.h, &person("ops"), None, None);
    assert!(r.is_err(), "cloned over a repository: ok");
    assert_eq!(hub(&w).branches().unwrap(), before);
}

/// RH-20: a failed clone leaves a repository with no remote: it is then a
/// "hub" for judging. Pulls into it are judged, not unjudged: no hole,
/// but a second clone attempt into it must still be refused.
#[test]
fn rh_20_clone_fill_from_an_unguarded_source_gives_a_remote() {
    let w = world(ALWAYS, "");
    let dst = w.d.path().join("c");
    let (c, _) = Repo::clone_from(&w.h, &dst, &person("bea"), None, None).unwrap();
    assert!(c.remote().is_some(), "a clone has its remote");
    // a clone's pull is not judged (local user's own repo): known, T124
    let x = on(&w, "work", true, "a", "unapproved\n", agent("claude", "p"));
    set_ref(&w, "dev", &x);
    assert!(
        c.pull(&w.root, "dev", false, &person("bea"), None, None)
            .is_ok(),
        "a clone pulls from any source"
    );
}

/// RH-21 (cost): a hub pull of N new branches costs about what a push of
/// the same N costs.
#[test]
#[ignore = "wall-clock timing; failed once under load in review of #43; run by hand"]
fn rh_21_cost_of_pulling_many_branches_is_near_a_push() {
    let w = world("", "");
    let init = w.repo.head().unwrap().unwrap();
    let n = 150;
    for i in 0..n {
        w.repo
            .create_branch(&format!("b{i}x"), Some(&init), &person("p"))
            .unwrap();
        on(
            &w,
            &format!("b{i}x"),
            false,
            &format!("f{i}"),
            "1\n",
            person("p"),
        );
    }
    // a second hub gets them by push, the real one by pull.
    let h2 = w.d.path().join("hub2");
    Repo::init_bare(&h2, Some(w.repo.id())).unwrap();
    let t = std::time::Instant::now();
    for i in 0..n {
        w.repo
            .push(&h2, &format!("b{i}x"), &person("p"), None, None)
            .unwrap();
    }
    let push_t = t.elapsed();
    let t = std::time::Instant::now();
    for i in 0..n {
        pull(&w, &format!("b{i}x"), false).unwrap();
    }
    let pull_t = t.elapsed();
    eprintln!("push {push_t:?} pull {pull_t:?}");
    assert!(
        pull_t < push_t * 3 + std::time::Duration::from_secs(2),
        "pull {pull_t:?} vs push {push_t:?}"
    );
}

/// RH-13 in a client, where `--take-remote` still replaces a diverged
/// branch: a branch already named like the backup (here made by hand) does
/// not make the backup be skipped; the old tip gets a free name.
#[test]
fn rh_13b_a_taken_backup_name_in_a_client_gets_another_name() {
    let w = world("", "");
    let init = w.repo.head().unwrap().unwrap();
    let dst = w.d.path().join("client");
    let (c, _) = Repo::clone_from(&w.h, &dst, &person("bea"), None, None).unwrap();
    // The client's dev goes its own way.
    c.switch("dev", None, false, &person("bea")).unwrap();
    fs::write(dst.join("z"), "z\n").unwrap();
    let old = c
        .commit(
            &sc::repo::CommitOpts {
                message: "client z".into(),
                by: person("bea"),
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .id;
    c.switch("main", None, false, &person("bea")).unwrap();
    // A branch already sits at the backup name, elsewhere.
    c.create_branch(
        &format!("backup/dev-{}", &old[..8]),
        Some(&init),
        &person("bea"),
    )
    .unwrap();
    // The hub's dev moves on another line.
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    put(&w, "q", "y\n");
    commit(&w, "hub dev", person("p"));
    push(&w, "dev").unwrap();
    let r = c.pull(&w.h, "dev", true, &person("bea"), None, None);
    assert!(r.is_ok(), "{r:?}");
    let kept = c
        .branches()
        .unwrap()
        .into_iter()
        .any(|(n, t)| n.starts_with("backup/dev-") && t == old);
    assert!(kept, "the old dev tip {old} is on no backup branch");
}

/// RH-18 in a client: a `--take-remote` pull refused for a dirty working
/// tree leaves no backup branch behind (the backup is made only once
/// nothing else can refuse the pull).
#[test]
fn rh_18b_a_refused_take_remote_in_a_client_leaves_no_backup() {
    let w = world("", "");
    let dst = w.d.path().join("client");
    let (c, _) = Repo::clone_from(&w.h, &dst, &person("bea"), None, None).unwrap();
    c.switch("dev", None, false, &person("bea")).unwrap();
    fs::write(dst.join("z"), "z\n").unwrap();
    c.commit(
        &sc::repo::CommitOpts {
            message: "client z".into(),
            by: person("bea"),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    w.repo.switch("dev", None, false, &person("p")).unwrap();
    put(&w, "q", "y\n");
    commit(&w, "hub dev", person("p"));
    push(&w, "dev").unwrap();
    // dev is checked out in the client, with an uncommitted change.
    fs::write(dst.join("z"), "dirty\n").unwrap();
    let r = c.pull(&w.h, "dev", true, &person("bea"), None, None);
    assert!(r.is_err(), "a dirty take-remote went through: {r:?}");
    let backups = c
        .branches()
        .unwrap()
        .into_keys()
        .filter(|n| n.starts_with("backup/"))
        .count();
    assert_eq!(backups, 0, "a refused pull left a backup branch");
}

/// A working repository with no remote (it may be a person's own, or a
/// non-bare shared one) still replaces a diverged branch on
/// `--take-remote`, but not one the rules guard: here `dev` is frozen by
/// the rules on the current branch (`main`), though `dev`'s own commit has
/// no freeze (RH-15 outside a bare repository).
#[test]
fn rh_15b_a_working_repo_with_no_remote_keeps_a_branch_main_freezes() {
    let w = world("", "");
    let init = w.repo.head().unwrap().unwrap();
    // `main` here gains a freeze on dev; dev's own tip has none.
    put(
        &w,
        ".sc-governance",
        &format!(
            "{ALWAYS}\napprover alice {}\n",
            sc::gov::public_key_hex(&w.alice).unwrap()
        ),
    );
    commit(&w, "freeze dev", person("p"));
    // dev here moves on from init (made before the freeze).
    w.repo
        .create_branch("devwork", Some(&init), &person("p"))
        .unwrap();
    let mine = on(&w, "devwork", false, "z", "mine\n", person("p"));
    set_ref(&w, "dev", &mine);
    w.repo.switch("main", None, false, &person("p")).unwrap();
    // The other side's dev goes another way.
    let dst = w.d.path().join("client");
    let (c, _) = Repo::clone_from(&w.h, &dst, &person("bea"), None, None).unwrap();
    let p = dst.join(".sc/refs.json");
    c.switch("main", None, false, &person("bea")).unwrap();
    c.create_branch("side", Some(&init), &person("bea"))
        .unwrap();
    c.switch("side", None, false, &person("bea")).unwrap();
    fs::write(dst.join("q"), "theirs\n").unwrap();
    let theirs = c
        .commit(
            &sc::repo::CommitOpts {
                message: "theirs".into(),
                by: person("bea"),
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .id;
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"]["dev"] = theirs.into();
    fs::write(&p, refs.to_string()).unwrap();
    let r = w.repo.pull(&dst, "dev", true, &person("p"), None, None);
    assert!(
        r.is_err(),
        "a take-remote replaced dev, which main's rules freeze: {r:?}"
    );
    assert_eq!(w.repo.branches().unwrap()["dev"], mine);
}
