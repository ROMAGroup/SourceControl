//! Red team of T127 (issue #35): `check_new_protected_branch` now needs the
//! journal to show that `at` reached a protected branch while that branch
//! was protected. Each test asserts the secure behaviour: a FAILING test is
//! a CONFIRMED finding; a passing one is REFUTED. Needs `git` on PATH for
//! the import tests only.

mod growth;
mod long;

use sc::repo::{By, CommitOpts, ImportOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn agent(i: usize) -> By {
    By {
        person: Some("p".into()),
        agent: Some(format!("agent-{i}")),
        model: Some("m".into()),
    }
}
fn person() -> By {
    By {
        person: Some("pat".into()),
        agent: None,
        model: None,
    }
}
fn commit(r: &Repo, msg: &str) -> String {
    r.commit(
        &CommitOpts {
            message: msg.into(),
            by: person(),
            ..Default::default()
        },
        None,
    )
    .unwrap()
    .id
}
fn write(root: &Path, p: &str, c: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, c).unwrap();
}

struct Two {
    _d: tempfile::TempDir,
    h: PathBuf,
    a: Repo,
    ra: PathBuf,
    first: String,
}
fn two(policy: &str, files: &[(&str, &str)]) -> Two {
    let d = tempfile::tempdir().unwrap();
    let seed = d.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    let r = Repo::init(&seed).unwrap();
    fs::write(seed.join(".sc-visibility"), policy).unwrap();
    for (p, c) in files {
        write(&seed, p, c);
    }
    let first = commit(&r, "start");
    let h = d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    r.push(&h, "main", &person(), None, None).unwrap();
    let ra = d.path().join("a");
    let (a, _) = Repo::clone_from(&h, &ra, &agent(1), None, None).unwrap();
    Two {
        _d: d,
        h,
        a,
        ra,
        first,
    }
}

/// Puts `name` at commit `id` straight into the refs file, as a client
/// that skips its local protected-branch check would.
fn set_branch(root: &Path, name: &str, id: &str) {
    let p = root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][name] = serde_json::Value::String(id.to_string());
    fs::write(&p, serde_json::to_vec_pretty(&refs).unwrap()).unwrap();
}

fn hub_has(t: &Two, b: &str) -> bool {
    Repo::open(&t.h)
        .unwrap()
        .branches()
        .unwrap()
        .contains_key(b)
}

/// RP-1: one push moves unprotected `main` over two commits; the first
/// adds the rules that protect `main` and `rel`, the second is plain.
/// `rel` is then created at the intermediate commit, and at the tip.
/// Both must be refused: the push was judged under the old rules.
/// (Refuted if this passes.)
#[test]
fn rp_1_multi_commit_push_with_protection_added_in_the_middle() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch rel\n"), ("a", "1\n")],
    );
    write(&t.ra, ".sc-governance", "branch rel\nbranch main\n");
    let mid = commit(&t.a, "adds protection");
    write(&t.ra, "a", "2\n");
    let tip = commit(&t.a, "plain");
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    for at in [&mid, &tip] {
        set_branch(&t.ra, "rel", at);
        let r = t.a.push(&t.h, "rel", &person(), None, None);
        assert!(
            !hub_has(&t, "rel"),
            "rel created at {at} from an unjudged push ({r:?})"
        );
    }
}

/// RP-2: the commit that adds the protection reaches `main` through the
/// second parent of a merge pushed while `main` was unprotected. Refuted
/// if `rel` at that commit is refused.
#[test]
fn rp_2_second_parent_of_a_merge_pushed_while_unprotected() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch rel\n"), ("a", "1\n")],
    );
    t.a.switch("side", None, true, &person()).unwrap();
    write(&t.ra, ".sc-governance", "branch rel\nbranch main\n");
    let x = commit(&t.a, "side adds protection");
    t.a.switch("main", None, false, &person()).unwrap();
    write(&t.ra, "b", "other\n");
    commit(&t.a, "main moves too, so the merge is real");
    t.a.merge("side", &person(), None).unwrap();
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    set_branch(&t.ra, "rel", &x);
    let r = t.a.push(&t.h, "rel", &person(), None, None);
    assert!(!hub_has(&t, "rel"), "rel created at {x} ({r:?})");
}

/// RP-3: laundering through a second branch. `dev` is unprotected, moves to
/// commits whose rules protect `dev`, `main` and `rel`, with no judgement;
/// `main` is not touched. `rel` at that commit must be refused.
#[test]
fn rp_3_second_branch_launders_the_protection() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch rel\n"), ("a", "1\n")],
    );
    t.a.switch("dev", None, true, &person()).unwrap();
    t.a.push(&t.h, "dev", &person(), None, None).unwrap();
    write(
        &t.ra,
        ".sc-governance",
        "branch rel\nbranch dev\nbranch main\n",
    );
    let x = commit(&t.a, "dev adds protection");
    t.a.push(&t.h, "dev", &person(), None, None).unwrap();
    set_branch(&t.ra, "rel", &x);
    let r = t.a.push(&t.h, "rel", &person(), None, None);
    assert!(!hub_has(&t, "rel"), "rel created via dev ({r:?})");
}

/// RP-4: undo on the hub (an administrator's shell) cannot rewind a
/// branch to leave a journal line that vouches for an unjudged commit.
/// `main` moves to X (adds protection, unjudged); undo is refused there
/// because X protects `main`; `rel` at X stays refused. Then the same with
/// `main` moved twice (X1 plain, X2 adds protection), one undo in between.
/// Refuted if all refused.
#[test]
fn rp_4_undo_and_redo_on_the_hub_do_not_vouch_for_unjudged_commits() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch rel\n"), ("a", "1\n")],
    );
    write(&t.ra, "a", "2\n");
    commit(&t.a, "x1 plain");
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    let hub = Repo::open(&t.h).unwrap();
    hub.undo(&person(), None).unwrap(); // main back at the first commit
    write(&t.ra, ".sc-governance", "branch rel\nbranch main\n");
    let x2 = commit(&t.a, "x2 adds protection");
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    // main at x2 is protected: the hub's undo must refuse
    assert!(hub.undo(&person(), None).is_err());
    set_branch(&t.ra, "rel", &x2);
    let r = t.a.push(&t.h, "rel", &person(), None, None);
    assert!(!hub_has(&t, "rel"), "rel created after undo/redo ({r:?})");
}

/// RP-5: a merge that lands with no protected change is not approved by
/// anyone, yet its second parent chain is "judged". Commit X1 changes a
/// protected path (`secret/`) and X2 reverts it, so the merge commit's tree
/// equals `main`'s and needs no approval. `rel` is then created at X1, the
/// unreviewed commit holding the change.
#[test]
fn rp_5_reverted_unreviewed_commit_inside_a_merge_becomes_protected_history() {
    let t = two(
        "public **\n",
        &[
            (".sc-governance", "branch main rel\nprotect secret/**\n"),
            ("secret/k", "good\n"),
        ],
    );
    t.a.switch("side", None, true, &person()).unwrap();
    write(&t.ra, "secret/k", "evil\n");
    write(
        &t.ra,
        ".sc-governance",
        "branch main rel\nprotect secret/**\napprovals 2\n",
    );
    let x1 = commit(
        &t.a,
        "x1: unreviewed change to a protected path and to the rules",
    );
    write(&t.ra, "secret/k", "good\n");
    write(
        &t.ra,
        ".sc-governance",
        "branch main rel\nprotect secret/**\n",
    );
    commit(&t.a, "x2: revert");
    t.a.switch("main", None, false, &person()).unwrap();
    write(&t.ra, "b", "routine\n");
    commit(&t.a, "main routine");
    let m = t.a.merge("side", &person(), None);
    m.expect("the client's merge");
    t.a.push(&t.h, "main", &person(), None, None)
        .expect("the hub takes a merge that changes no protected path");
    set_branch(&t.ra, "rel", &x1);
    let r = t.a.push(&t.h, "rel", &person(), None, None);
    assert!(
        !hub_has(&t, "rel"),
        "protected rel was created at {x1}, a commit nobody approved that changes a protected path ({r:?})"
    );
}

/// RP-6: a journal line the pusher chose. The pusher cannot write the
/// hub's journal (only the hub does, via push), so the line is forged by
/// someone with the hub's `.sc` (T55: that person can edit refs.json as
/// well). Asserts only that the forgery is caught by `audit` (the hash
/// chain); creation itself does not read the chain.
#[test]
fn rp_6_forged_journal_line_is_visible_to_audit() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch rel\n"), ("a", "1\n")],
    );
    write(&t.ra, ".sc-governance", "branch rel\nbranch main\n");
    let x = commit(&t.a, "adds protection");
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    let j = t.h.join(".sc/journal.jsonl");
    let mut s = fs::read_to_string(&j).unwrap();
    s.push_str(&format!(
        "{{\"time\":1,\"branch\":\"main\",\"old\":\"{}\",\"new\":\"{}\",\"action\":\"push\",\"by\":{{}},\"prev\":\"\"}}\n",
        t.first, x
    ));
    fs::write(&j, s).unwrap();
    assert!(!Repo::open(&t.h).unwrap().audit().unwrap().ok);
}

/// RP-7: the journal is the only evidence; with it gone, a branch has no
/// moves and its tip counts as created, the old (vulnerable) behaviour.
/// After the unjudged push, the hub's journal is lost (rotated away, a
/// restore from backup, a hub made before the journal): `rel` must still
/// be refused (fail closed).
#[test]
fn rp_7_a_missing_journal_fails_closed() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch rel\n"), ("a", "1\n")],
    );
    write(&t.ra, ".sc-governance", "branch rel\nbranch main\n");
    let x = commit(&t.a, "adds protection");
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    fs::remove_file(t.h.join(".sc/journal.jsonl")).unwrap();
    set_branch(&t.ra, "rel", &x);
    let r = t.a.push(&t.h, "rel", &person(), None, None);
    assert!(!hub_has(&t, "rel"), "journal lost, rel created ({r:?})");
}

/// RP-8: a clone must not lock its user out. Fresh clone, then a pull that
/// moves `main`, then `rel` locally at the clone-time tip, and at an older
/// commit.
#[test]
fn rp_8_clone_then_pull_can_still_create_a_protected_branch() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch main rel\n"), ("a", "1\n")],
    );
    let tip0 = t.a.head().unwrap().unwrap();
    // someone else advances the hub
    let d2 = t._d.path().join("b");
    let (b, _) = Repo::clone_from(&t.h, &d2, &agent(2), None, None).unwrap();
    write(&d2, "a", "2\n");
    commit(&b, "next");
    b.push(&t.h, "main", &person(), None, None).unwrap();
    t.a.pull(&t.h, "main", false, &person(), None, None)
        .unwrap();
    t.a.create_branch("rel", Some(&tip0), &person())
        .expect("rel at the commit main had when cloned");
    t.a.create_branch("rel2", Some(&t.first), &person()).ok(); // rel2 is not protected: always fine
    let now = t.a.head().unwrap().unwrap();
    t.a.create_branch("rel3", Some(&now), &person()).ok();
}

/// RP-9: the documented bootstrap on one machine: commit, add the rules in
/// a second commit, branch off the protected `release`. Before the change
/// this worked. Now `release` at the tip is refused (it is the T127
/// shape), while a further commit on the now-protected `main` unlocks it.
/// Asserts the workaround works; the refusal is the price of the fix.
#[test]
fn rp_9_bootstrap_needs_one_more_commit_then_works() {
    let d = tempfile::tempdir().unwrap();
    let r = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    write(d.path(), "a", "1\n");
    commit(&r, "one");
    write(d.path(), ".sc-governance", "branch main release\n");
    let c2 = commit(&r, "rules");
    let first = r.create_branch("release", Some(&c2), &person());
    write(d.path(), "a", "2\n");
    let c3 = commit(&r, "routine on protected main");
    let second = r.create_branch("release2", Some(&c3), &person());
    eprintln!("rp_9 at the rules commit: {first:?}; after one more: {second:?}");
    assert!(second.is_ok() || first.is_ok(), "{first:?} {second:?}");
}

/// RP-10: cost. A long-lived hub: 1,500 commits, one journal line each.
/// Creating a protected branch at the oldest commit walks the journal
/// newest first and does an ancestor walk per line, twice. Must stay
/// fast, since the hub holds its lock for the whole check and a refused
/// attempt costs the same.
#[test]
fn rp_10_a_long_journal_does_not_stall_branch_creation() {
    let t = two(
        "public **\n",
        &[(".sc-governance", "branch main rel\n"), ("a", "0\n")],
    );
    let mut ids = vec![t.first.clone()];
    for i in 1..1500 {
        write(&t.ra, "a", &format!("{i}\n"));
        ids.push(commit(&t.a, &format!("c{i}")));
    }
    t.a.push(&t.h, "main", &person(), None, None).unwrap();
    let j = t.h.join(".sc/journal.jsonl");
    let mut s = fs::read_to_string(&j).unwrap();
    for w in ids.windows(2) {
        s.push_str(&format!(
            "{{\"time\":1,\"branch\":\"main\",\"old\":\"{}\",\"new\":\"{}\",\"action\":\"push\",\"by\":{{}},\"prev\":\"\"}}\n",
            w[0], w[1]
        ));
    }
    fs::write(&j, s).unwrap();
    set_branch(&t.ra, "rel", &ids[1]);
    let start = Instant::now();
    let r = t.a.push(&t.h, "rel", &person(), None, None);
    let took = start.elapsed();
    eprintln!("rp_10 took {took:?}");
    assert!(took.as_secs() < 5, "creating rel took {took:?} ({r:?})");
}

/// RP-10 once more, for a walk that is cheap for each line and still grows with
/// the journal, which 5 seconds for 1,500 lines let through.
/// A long-lived hub, with one journal line for each commit.
/// Creating a protected branch at the oldest commit walks the journal newest
/// first and does an ancestor walk per line, twice. Each walk has to end where
/// the line before began: the hub holds its lock for the whole check, and a
/// refused attempt costs the same.
#[test]
fn rp_10_each_line_of_a_long_journal_is_walked_to_from_the_line_before() {
    const LINES: usize = 1_000;
    let hub_of = |n: usize| {
        let t = two(
            "public **\n",
            &[(".sc-governance", "branch main rel\n"), ("a", "0\n")],
        );
        let mut ids = vec![t.first.clone()];
        ids.extend(long::history(&t.ra, "a", n - 1));
        t.a.push(&t.h, "main", &person(), None, None).unwrap();
        let j = t.h.join(".sc/journal.jsonl");
        let mut s = fs::read_to_string(&j).unwrap();
        for w in ids.windows(2) {
            s.push_str(&format!(
                "{{\"time\":1,\"branch\":\"main\",\"old\":\"{}\",\"new\":\"{}\",\"action\":\"push\",\"by\":{{}},\"prev\":\"\"}}\n",
                w[0], w[1]
            ));
        }
        fs::write(&j, s).unwrap();
        set_branch(&t.ra, "rel", &ids[1]);
        t
    };
    // The same each time: the hub is as it was before.
    let create = |t: &Two| {
        let kept = ["refs.json", "journal.jsonl"].map(|f| t.h.join(".sc").join(f));
        let was = kept.each_ref().map(|f| fs::read(f).unwrap());
        let clock = growth::Clock::start();
        let r = t.a.push(&t.h, "rel", &person(), None, None);
        let took = clock.elapsed();
        assert!(r.is_ok(), "{r:?}");
        kept.iter()
            .zip(was)
            .for_each(|(f, w)| fs::write(f, w).unwrap());
        vec![took]
    };
    let large = hub_of(LINES * growth::STEP);
    // 0.2 seconds, and 6 or more with a walk from the tip or a look at the
    // journal for each line. Up to 2 there is no such walk: what others write
    // to the disk at that time counts for more than the work, so the growth
    // is looked at only above that.
    let start = Instant::now();
    let slow = |_| start.elapsed().as_secs() > 20 || create(&large)[0] > Duration::from_secs(2);
    if (0..5).all(slow) {
        let small = hub_of(LINES);
        growth::assert_linear_steps(
            &["a protected branch where the journal is long"],
            Duration::from_secs(5),
            || create(&small),
            || create(&large),
        );
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Ada")
        .env("GIT_AUTHOR_EMAIL", "ada@studio.example")
        .env("GIT_COMMITTER_NAME", "Bo")
        .env("GIT_COMMITTER_EMAIL", "bo@studio.example")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", dir.join("no-such-config"))
        .output()
        .expect("git runs");
    assert!(out.status.success(), "git {args:?}");
}
fn gcommit(dir: &Path, m: &str) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", m]);
}

/// RP-11: two imports. The first moves `main` (unprotected, journaled at
/// the first import) to unreviewed commits whose rules protect `main`; the
/// second creates `rel` there. The journal line of the first import has
/// an unprotected old commit, so `rel` must be refused.
#[test]
fn rp_11_import_then_a_second_import_creating_rel() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("g");
    fs::create_dir_all(&src).unwrap();
    git(&src, &["init", "-q"]);
    let root = d.path().join("sc");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    write(&src, ".sc-governance", "branch rel\n");
    write(&src, "a", "1\n");
    gcommit(&src, "one");
    let o = ImportOpts::default();
    repo.import_git(&src, &o, &person(), None).unwrap();
    write(&src, ".sc-governance", "branch rel\nbranch main\n");
    gcommit(&src, "two");
    repo.import_git(&src, &o, &person(), None).unwrap();
    git(&src, &["branch", "rel"]);
    let r = repo.import_git(&src, &o, &person(), None);
    assert!(
        !repo.branches().unwrap().contains_key("rel"),
        "rel created by the second import ({r:?})"
    );
}

/// RP-12: the virtual pending move. A client edits refs.json to move
/// `main` to unjudged commits (no journal line); `rel` is created at them
/// in the same local session, on a repository that has `main` journaled
/// at the old commit. Must be refused (pending move from an unprotected
/// commit).
#[test]
fn rp_12_unjournaled_tip_counts_from_the_last_journaled_commit() {
    let d = tempfile::tempdir().unwrap();
    let r = Repo::init(d.path()).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    write(d.path(), ".sc-governance", "branch rel\n");
    write(d.path(), "a", "1\n");
    commit(&r, "one");
    write(d.path(), ".sc-governance", "branch rel\nbranch main\n");
    let x = commit(&r, "two");
    // pretend the second commit was never journaled: drop the last line
    let j = d.path().join(".sc/journal.jsonl");
    let s = fs::read_to_string(&j).unwrap();
    let keep: Vec<&str> = s.lines().take(1).collect();
    fs::write(&j, keep.join("\n") + "\n").unwrap();
    let res = r.create_branch("rel", Some(&x), &person());
    assert!(
        matches!(res, Err(RepoError::Governance(_))),
        "rel created at an unjournaled tip: {res:?}"
    );
}
