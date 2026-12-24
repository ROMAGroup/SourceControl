//! File locks (docs/locks.md): functional tests plus attacks named after
//! their threat ids in docs/security/threat-model.md.

use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
}

fn env(policy: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), policy).unwrap();
    Env { d, root, repo }
}

fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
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

fn commit(r: &Repo, msg: &str, by: By) -> Result<String, RepoError> {
    r.commit(
        &CommitOpts {
            message: msg.into(),
            by,
            ..Default::default()
        },
        None,
    )
    .map(|c| c.id)
}

fn paths(p: &[&str]) -> Vec<String> {
    p.iter().map(|s| s.to_string()).collect()
}

fn is_locked(r: Result<impl std::fmt::Debug, RepoError>) -> bool {
    matches!(r, Err(RepoError::FileLocked(_)))
}

/// A repo with one commit holding `art/hero.png` and `src/a.rs`.
fn started() -> Env {
    let e = env("public **\nprivate secret/**\n");
    put(&e.root, "art/hero.png", "v1");
    put(&e.root, "src/a.rs", "fn a() {}\n");
    commit(&e.repo, "1", person("ann")).unwrap();
    e
}

#[test]
fn lock_blocks_other_peoples_commits_until_unlocked() {
    let e = started();
    let ls = e
        .repo
        .lock_files(&paths(&["art/hero.png"]), "repainting", &person("ann"))
        .unwrap();
    assert_eq!(ls.len(), 1);
    assert_eq!(ls[0].note, "repainting");
    // Locking your own lock again is fine and changes nothing.
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    assert_eq!(e.repo.file_locks().unwrap().len(), 1);

    put(&e.root, "art/hero.png", "bea's version");
    assert!(is_locked(commit(&e.repo, "bea", person("bea"))));
    // Another file in the same commit does not get around it.
    put(&e.root, "src/a.rs", "fn a() { 1; }\n");
    assert!(is_locked(commit(&e.repo, "bea", person("bea"))));
    // The holder commits freely.
    commit(&e.repo, "ann", person("ann")).unwrap();

    // Unlocking someone else's lock without --break is refused.
    assert!(is_locked(e.repo.unlock_files(
        &paths(&["art/hero.png"]),
        &person("bea"),
        None
    )));
    assert_eq!(
        e.repo
            .unlock_files(&paths(&["art/hero.png"]), &person("ann"), None)
            .unwrap(),
        paths(&["art/hero.png"])
    );
    put(&e.root, "art/hero.png", "bea's v2");
    commit(&e.repo, "bea", person("bea")).unwrap();
    // Unlocking a path nobody holds is not an error.
    assert!(
        e.repo
            .unlock_files(&paths(&["art/hero.png"]), &person("bea"), None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn unrelated_files_commit_while_a_lock_is_held() {
    let e = started();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    put(&e.root, "src/a.rs", "fn a() { 2; }\n");
    commit(&e.repo, "bea", person("bea")).unwrap();
}

#[test]
fn lock_is_all_or_nothing() {
    let e = started();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    assert!(is_locked(e.repo.lock_files(
        &paths(&["src/a.rs", "art/hero.png"]),
        "",
        &person("bea")
    )));
    let held = e.repo.file_locks().unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].by, person("ann"));
}

#[test]
fn a_person_breaks_a_stale_lock_with_a_reason_and_it_is_logged() {
    let e = started();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    // --break needs a real reason.
    assert!(matches!(
        e.repo
            .unlock_files(&paths(&["art/hero.png"]), &person("bea"), Some("  ")),
        Err(RepoError::Usage(_))
    ));
    e.repo
        .unlock_files(
            &paths(&["art/hero.png"]),
            &person("bea"),
            Some("ann is away for a week"),
        )
        .unwrap();
    assert!(e.repo.file_locks().unwrap().is_empty());
    let log = e.repo.lock_events().unwrap();
    let last = log.last().unwrap();
    assert_eq!(last.action, "break");
    assert_eq!(last.by, person("bea"));
    assert_eq!(last.holder, Some(person("ann")));
    assert_eq!(last.reason, "ann is away for a week");
}

#[test]
fn t117_an_agent_cannot_break_or_commit_through_anothers_lock() {
    let e = started();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    let bot = agent("bot", "bea");
    assert!(is_locked(e.repo.unlock_files(
        &paths(&["art/hero.png"]),
        &bot,
        Some("I need it")
    )));
    // Not even an agent working for the holder: the person may be editing
    // the file by hand.
    let own_bot = agent("bot", "ann");
    assert!(is_locked(e.repo.unlock_files(
        &paths(&["art/hero.png"]),
        &own_bot,
        Some("I need it")
    )));
    put(&e.root, "art/hero.png", "bot's version");
    assert!(is_locked(commit(&e.repo, "bot", own_bot.clone())));
    assert!(is_locked(commit(&e.repo, "bot", bot)));
    assert_eq!(e.repo.file_locks().unwrap().len(), 1);
    // An agent's own lock is its own to release.
    e.repo
        .unlock_files(&paths(&["art/hero.png"]), &person("ann"), None)
        .unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &own_bot)
        .unwrap();
    commit(&e.repo, "bot", own_bot.clone()).unwrap();
    e.repo
        .unlock_files(&paths(&["art/hero.png"]), &own_bot, None)
        .unwrap();
}

/// The shared repository is asked by a client that did not look at the rules.
#[test]
fn t118_the_shared_repository_takes_no_lock_on_what_its_rules_say_is_private() {
    let e = started();
    let take = |p: &str| {
        e.repo
            .take_locks(&paths(&["src/a.rs", p]), "", &person("bea"))
    };
    for p in ["secret/boss.txt", "secret", "Secret/deep/boss.txt"] {
        assert!(matches!(take(p), Err(RepoError::Usage(_))), "{p}");
    }
    assert!(e.repo.file_locks().unwrap().is_empty());
    take("art/new.png").unwrap();
    // What it was once told it can let go of.
    let free = e
        .repo
        .unlock_files(&paths(&["art/new.png"]), &person("bea"), None);
    assert_eq!(free.unwrap(), ["art/new.png"]);
}

/// Somebody who may push opens the rules: the file is private until a commit
/// changes that, and so is its name.
#[test]
fn t118_open_rules_do_not_open_the_name_of_a_private_file() {
    let e = env("public **
private secret/**
");
    put(&e.root, "secret/boss.txt", "x");
    let v = sc::vault::Vault::init(&e.d.path().join("v"), &sc::crypto::Key::generate().unwrap())
        .unwrap();
    let o = CommitOpts {
        message: "1".into(),
        by: person("ann"),
        ..Default::default()
    };
    e.repo.commit(&o, Some(&v)).unwrap();
    put(
        &e.root,
        ".sc-visibility",
        "public **
",
    );
    for p in ["secret/boss.txt", "SECRET/boss.txt"] {
        let r = e.repo.lock_files(&paths(&[p]), "", &person("ann"));
        assert!(matches!(r, Err(RepoError::Usage(_))), "{p}: {r:?}");
        assert!(e.repo.may_name(&paths(&[p])).unwrap().is_empty(), "{p}");
    }
    assert!(e.repo.file_locks().unwrap().is_empty());
}

#[test]
fn t118_private_and_never_paths_cannot_be_locked() {
    let e = env("public **\nprivate secret/**\nnever **/*.key\n");
    for p in ["secret/plot.md", "a/b.key"] {
        assert!(
            matches!(
                e.repo.lock_files(&paths(&[p]), "", &person("ann")),
                Err(RepoError::Usage(_))
            ),
            "{p}"
        );
    }
    // Nothing about them reached the lock files.
    for f in ["locks.json", "locks.jsonl"] {
        let raw = fs::read_to_string(e.root.join(".sc").join(f)).unwrap_or_default();
        assert!(!raw.contains("secret/"), "{f}");
    }
}

#[test]
fn t119_paths_outside_the_repo_are_refused() {
    let e = env("public **\n");
    for p in [
        "../x",
        "/etc/passwd",
        "a/../../b",
        "",
        "a\\b",
        ".sc/locks.json",
    ] {
        assert!(
            e.repo.lock_files(&paths(&[p]), "", &person("ann")).is_err(),
            "{p:?}"
        );
    }
    assert!(e.repo.file_locks().unwrap().is_empty());
}

#[test]
fn t120_the_locks_log_is_chained_and_edits_are_detected() {
    let e = started();
    let by = person("ann");
    e.repo
        .lock_files(&paths(&["art/hero.png", "src/a.rs"]), "", &by)
        .unwrap();
    e.repo
        .unlock_files(&paths(&["src/a.rs"]), &by, None)
        .unwrap();
    let log = e.repo.lock_events().unwrap();
    assert_eq!(
        log.iter().map(|l| l.action.as_str()).collect::<Vec<_>>(),
        ["lock", "lock", "unlock"]
    );
    // Rewrite who took the first lock: the chain breaks.
    let p = e.root.join(".sc").join("locks.jsonl");
    let raw = fs::read_to_string(&p).unwrap();
    fs::write(&p, raw.replacen("\"ann\"", "\"eve\"", 1)).unwrap();
    assert!(matches!(e.repo.lock_events(), Err(RepoError::Corrupt(_))));
    // Dropping a line breaks it too.
    let lines: Vec<&str> = raw.lines().collect();
    fs::write(&p, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
    assert!(matches!(e.repo.lock_events(), Err(RepoError::Corrupt(_))));
}

#[test]
fn a_corrupt_lock_table_stops_commits_instead_of_ignoring_locks() {
    let e = started();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    fs::write(e.root.join(".sc").join("locks.json"), "{not json").unwrap();
    put(&e.root, "art/hero.png", "bea's version");
    assert!(matches!(
        commit(&e.repo, "bea", person("bea")),
        Err(RepoError::Corrupt(_))
    ));
}

#[test]
fn locks_survive_reopening() {
    let e = started();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "n", &person("ann"))
        .unwrap();
    let again = Repo::open(&e.root).unwrap();
    assert_eq!(again.file_locks().unwrap()[0].path, "art/hero.png");
}

fn hub(e: &Env) -> PathBuf {
    let h = e.d.path().join("hub");
    fs::create_dir_all(&h).unwrap();
    Repo::init_bare(&h, None).unwrap();
    h
}

#[test]
fn locks_live_in_the_remote_and_every_clone_sees_them() {
    let e = started();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo.set_remote(&h).unwrap();
    let b_root = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &b_root, &person("bea"), None, None).unwrap();

    e.repo
        .lock_files(&paths(&["art/hero.png"]), "repainting", &person("ann"))
        .unwrap();
    // Bea's clone sees Ann's lock and cannot commit over it.
    assert_eq!(b.file_locks().unwrap()[0].by, person("ann"));
    put(&b_root, "art/hero.png", "bea's version");
    assert!(is_locked(commit(&b, "bea", person("bea"))));
    assert!(is_locked(b.lock_files(
        &paths(&["art/hero.png"]),
        "",
        &person("bea")
    )));
    // The lock lives in the hub, not in either clone.
    assert!(h.join(".sc").join("locks.json").exists() || h.join("locks.json").exists());
    assert!(!e.root.join(".sc").join("locks.json").exists());

    // Ann commits, pushes and unlocks; Bea pulls and then may edit.
    put(&e.root, "art/hero.png", "ann's v2");
    commit(&e.repo, "ann", person("ann")).unwrap();
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo
        .unlock_files(&paths(&["art/hero.png"]), &person("ann"), None)
        .unwrap();
    put(&b_root, "art/hero.png", "v1");
    b.pull(&h, "main", false, &person("bea"), None, None)
        .unwrap();
    put(&b_root, "art/hero.png", "bea's v3");
    commit(&b, "bea", person("bea")).unwrap();
}

#[test]
fn a_remote_of_another_repository_is_refused_for_locks() {
    let e = started();
    let other = env("public **\n");
    put(&other.root, "x", "x");
    commit(&other.repo, "x", person("ann")).unwrap();
    // set_remote itself refuses another repository, so plant the file the
    // way a hand edit would.
    fs::write(
        e.root.join(".sc").join("local").join("remote"),
        other.root.to_string_lossy().as_bytes(),
    )
    .unwrap();
    assert!(matches!(
        e.repo
            .lock_files(&paths(&["art/hero.png"]), "", &person("ann")),
        Err(RepoError::Usage(_))
    ));
}

#[test]
fn notes_are_cleaned_and_capped() {
    let e = started();
    let note = format!("a\u{1b}[31mb\u{202e}c{}", "x".repeat(2000));
    let l = e
        .repo
        .lock_files(&paths(&["art/hero.png"]), &note, &person("ann"))
        .unwrap();
    assert!(l[0].note.starts_with("a[31mbc"));
    assert_eq!(l[0].note.chars().count(), 500);
}

#[test]
fn t121_the_remote_refuses_pushed_commits_that_change_a_locked_file() {
    let e = started();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    let b_root = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &b_root, &person("bea"), None, None).unwrap();
    // Bea commits a change to the asset while nobody holds it (or with a
    // client that skips its check), then Ann locks it before Bea pushes.
    put(&b_root, "art/hero.png", "bea's version");
    put(&b_root, "src/a.rs", "fn a() { 3; }\n");
    commit(&b, "bea", person("bea")).unwrap();
    e.repo.set_remote(&h).unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    let r = b.push(&h, "main", &person("bea"), None, None);
    assert!(is_locked(r), "the hub must refuse");
    let hub_repo = Repo::open(&h).unwrap();
    assert_eq!(
        hub_repo.branches().unwrap()["main"],
        e.repo.branches().unwrap()["main"],
        "nothing moved on the hub"
    );
    // As a new branch it is refused too.
    b.create_branch("side", None, &person("bea")).unwrap();
    assert!(is_locked(b.push(&h, "side", &person("bea"), None, None)));
    // Unrelated commits still push.
    put(&e.root, "src/b.rs", "fn b() {}\n");
    commit(&e.repo, "ann b", person("ann")).unwrap();
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    // After the unlock, Bea's commit goes through.
    e.repo
        .unlock_files(&paths(&["art/hero.png"]), &person("ann"), None)
        .unwrap();
    assert_eq!(
        b.push(&h, "side", &person("bea"), None, None)
            .unwrap()
            .outcome,
        "created"
    );
}

/// A crafted merge that takes an old version through a fresh commit built
/// on an old parent (which itself leaves the file alone) is still a change
/// at the hub: the merge is judged against a clean three-way merge.
#[test]
fn t121_a_crafted_merge_through_a_fresh_side_commit_is_refused() {
    let e = started();
    let c1 = e.repo.branches().unwrap()["main"].clone();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo.set_remote(&h).unwrap();
    let b_root = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &b_root, &person("bea"), None, None).unwrap();
    put(&e.root, "art/hero.png", "ann's v2");
    commit(&e.repo, "ann v2", person("ann")).unwrap();
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    b.pull(&h, "main", false, &person("bea"), None, None)
        .unwrap();
    // A side commit on the old base that leaves the file alone.
    b.create_branch("old", Some(&c1), &person("bea")).unwrap();
    b.switch("old", None, false, &person("bea")).unwrap();
    put(&b_root, "src/c.rs", "fn c() {}\n");
    let x = commit(&b, "x", person("bea")).unwrap();
    b.switch("main", None, false, &person("bea")).unwrap();
    // A hand-made merge of it that takes the old version of the file.
    fs::write(
        b_root.join(".sc").join("local").join("merge.json"),
        format!(r#"{{"theirs":"{x}","branch":"old"}}"#),
    )
    .unwrap();
    put(&b_root, "art/hero.png", "v1");
    put(&b_root, "src/c.rs", "fn c() {}\n");
    if commit(&b, "sneaky", person("bea")).is_ok() {
        assert!(is_locked(b.push(&h, "main", &person("bea"), None, None)));
    }
    let hub_repo = Repo::open(&h).unwrap();
    let tip = hub_repo.branches().unwrap()["main"].clone();
    assert_eq!(
        hub_repo.read_file(&tip, "art/hero.png", None).unwrap(),
        b"ann's v2"
    );
}

/// Honest work around a lock still flows: Bea merges Ann's locked-file
/// work with her own and pushes, and Ann lands her own branch.
#[test]
fn merging_and_landing_the_holders_work_is_accepted() {
    let e = started();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo.set_remote(&h).unwrap();
    let b_root = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &b_root, &person("bea"), None, None).unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    // Ann works on a branch and lands it while main moves on.
    e.repo.switch("paint", None, true, &person("ann")).unwrap();
    put(&e.root, "art/hero.png", "ann's v2");
    commit(&e.repo, "ann v2", person("ann")).unwrap();
    put(&b_root, "src/b.rs", "fn b() {}\n");
    commit(&b, "bea b", person("bea")).unwrap();
    b.push(&h, "main", &person("bea"), None, None).unwrap();
    let r = e
        .repo
        .land(&h, "paint", "main", &person("ann"), None, None)
        .unwrap();
    assert_eq!(r.outcome, "landed");
    // Bea brings it in with her own new work and pushes: fine.
    put(&b_root, "src/d.rs", "fn d() {}\n");
    commit(&b, "bea d", person("bea")).unwrap();
    b.pull(&h, "paint", false, &person("bea"), None, None).ok();
    let m = b.merge("paint", &person("bea"), None).unwrap();
    assert!(
        m.outcome == "merged" || m.outcome == "fast-forward",
        "{m:?}"
    );
    b.pull(&h, "main", false, &person("bea"), None, None).ok();
    let r = b.push(&h, "main", &person("bea"), None, None);
    assert!(
        !matches!(r, Err(RepoError::FileLocked(_))),
        "honest merge refused: {r:?}"
    );
}

/// The shared repository holds the locks, so whatever moves its branches
/// is checked like a push: a pull run in the hub from a clone that has a
/// commit over someone else's lock is refused, and nothing moves.
#[test]
fn t121_a_pull_into_the_shared_repository_is_checked_like_a_push() {
    let e = started();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    let b_root = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &b_root, &person("bea"), None, None).unwrap();
    put(&b_root, "art/hero.png", "bea's version");
    commit(&b, "bea", person("bea")).unwrap();
    e.repo.set_remote(&h).unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    assert!(is_locked(b.push(&h, "main", &person("bea"), None, None)));
    let hub_repo = Repo::open(&h).unwrap();
    let before = hub_repo.branches().unwrap()["main"].clone();
    let r = hub_repo.pull(&b_root, "main", false, &person("bea"), None, None);
    assert!(is_locked(r), "the hub must refuse a pull too");
    assert_eq!(hub_repo.branches().unwrap()["main"], before);
    // A clone (whose locks live in the hub) still pulls as before.
    e.repo
        .unlock_files(&paths(&["art/hero.png"]), &person("ann"), None)
        .unwrap();
    b.push(&h, "main", &person("bea"), None, None).unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    e.repo
        .pull(&h, "main", false, &person("ann"), None, None)
        .unwrap();
}

/// The same in a repository that holds its own locks (no remote): a
/// fast-forward merge brings a commit made before the lock onto the branch,
/// and nothing would ever check it again.
#[test]
fn t121_a_merge_in_the_shared_repository_is_checked_like_a_push() {
    let e = started();
    e.repo.switch("side", None, true, &person("bea")).unwrap();
    put(&e.root, "art/hero.png", "bea's version");
    commit(&e.repo, "bea", person("bea")).unwrap();
    e.repo.switch("main", None, false, &person("bea")).unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    let before = e.repo.branches().unwrap()["main"].clone();
    assert!(is_locked(e.repo.merge("side", &person("bea"), None)));
    assert_eq!(e.repo.branches().unwrap()["main"], before);
    assert_eq!(fs::read(e.root.join("art/hero.png")).unwrap(), b"v1");
}

// ---- red team of the review fixes (2026-12-12) ----

/// RV-6 (#29): `sc undo` run twice in the hub (undo, then undo the undo)
/// puts back a commit made before the lock. Undo moves branches in the
/// repository that holds the locks and is never checked.
#[test]
fn rv_6_undo_of_an_undo_in_the_hub_brings_back_a_change_over_a_lock() {
    let e = started();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo.set_remote(&h).unwrap();
    let b_root = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &b_root, &person("bea"), None, None).unwrap();
    put(&b_root, "art/hero.png", "bea's version");
    commit(&b, "bea", person("bea")).unwrap();
    b.push(&h, "main", &person("bea"), None, None).unwrap();
    let hub_repo = Repo::open(&h).unwrap();
    let with_bea = hub_repo.branches().unwrap()["main"].clone();
    hub_repo.undo(&person("ops"), None).unwrap();
    let before = hub_repo.branches().unwrap()["main"].clone();
    assert_ne!(before, with_bea);
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    // A push of the same commit is refused now...
    assert!(is_locked(b.push(&h, "main", &person("bea"), None, None)));
    // ...an undo of the undo in the hub is not.
    let r = hub_repo.undo(&person("ops"), None);
    assert!(
        is_locked(r) && hub_repo.branches().unwrap()["main"] == before,
        "undo in the hub moved main over ann's lock"
    );
}

/// RV-7 (#29): legitimate use. Cloning a hub that has locks, with a branch
/// whose commits (by others, from before the lock) change a locked file:
/// the clone pulls every branch before its remote is set, so it runs the
/// new check on its own (empty) table and must not refuse.
#[test]
fn rv_7_cloning_a_hub_with_locks_and_old_changes_still_works() {
    let e = started();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo.set_remote(&h).unwrap();
    e.repo.switch("side", None, true, &person("bea")).unwrap();
    put(&e.root, "art/hero.png", "bea's version");
    commit(&e.repo, "bea", person("bea")).unwrap();
    e.repo.push(&h, "side", &person("bea"), None, None).unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    let c_root = e.d.path().join("c");
    let (c, out) = Repo::clone_from(&h, &c_root, &person("cy"), None, None).unwrap();
    assert_eq!(out.len(), 2);
    // A clone pulls as before, and sees the hub's lock.
    assert_eq!(c.file_locks().unwrap().len(), 1);
    c.pull(&h, "side", false, &person("cy"), None, None)
        .unwrap();
}

/// RV-6 (#29), second path: in the hub, a new branch at a commit no branch
/// has (here an undone one) brings back a change over a lock.
#[test]
fn rv_6b_a_branch_at_an_undone_commit_in_the_hub_is_checked_against_locks() {
    let e = started();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo.set_remote(&h).unwrap();
    let b_root = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &b_root, &person("bea"), None, None).unwrap();
    put(&b_root, "art/hero.png", "bea's version");
    commit(&b, "bea", person("bea")).unwrap();
    b.push(&h, "main", &person("bea"), None, None).unwrap();
    let hub_repo = Repo::open(&h).unwrap();
    let with_bea = hub_repo.branches().unwrap()["main"].clone();
    hub_repo.undo(&person("ops"), None).unwrap();
    e.repo
        .lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
        .unwrap();
    let r = hub_repo.create_branch("again", Some(&with_bea), &person("ops"));
    assert!(
        is_locked(r),
        "a branch in the hub brought bea's change back over ann's lock"
    );
    assert!(!hub_repo.branches().unwrap().contains_key("again"));
}

/// What a host says of its locks names files and is shown to people.
#[test]
fn t262_a_hosts_list_of_locks_is_checked_before_it_is_kept() {
    let t = tempfile::tempdir().unwrap();
    let r = Repo::init(t.path()).unwrap();
    std::fs::write(t.path().join(".sc/local/remote"), "sc://studio/game").unwrap();
    let lock = |path: &str, note: &str| sc::repo::FileLock {
        path: path.into(),
        by: By {
            person: Some("eve\u{1b}[2J".into()),
            ..By::default()
        },
        since: 1,
        note: note.into(),
    };
    assert!(r.file_locks().unwrap().is_empty());
    for bad in ["../x", "/etc/passwd", ".sc/refs.json", "a\u{1b}[31m", ""] {
        assert!(r.know_locks("t", vec![lock(bad, "")]).is_err(), "{bad:?}");
    }
    assert!(r.file_locks().unwrap().is_empty());
    r.know_locks("t", vec![lock("a.txt", "x\u{1b}[31m\u{202e}y")])
        .unwrap();
    let all = r.file_locks().unwrap();
    assert_eq!(
        (&*all[0].note, all[0].by.person.as_deref()),
        ("x[31my", Some("eve[2J"))
    );
    assert_eq!(r.known_locks_tip().as_deref(), Some("t"));
    // The library locks nothing in this copy alone.
    let by = By::default();
    std::fs::write(t.path().join(".sc-visibility"), "public **\n").unwrap();
    let names = ["b.txt", "A.txt", "design/x"].map(String::from);
    let rules = "public **\nprivate design/**\nprivate a.txt\nprivate A.txt\n";
    std::fs::write(t.path().join(".sc-visibility"), rules).unwrap();
    // Private now, but its lock has named it already.
    assert_eq!(r.may_name(&names).unwrap(), names[..2]);
    let e = r
        .lock_files(&["b.txt".into()], "", &by)
        .unwrap_err()
        .to_string();
    assert!(e.contains("sc://studio/game"), "{e}");
}
