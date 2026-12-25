//! Red team of file locks (docs/locks.md, threats T117 to T122). Report:
//! docs/security/redteam/2026-12-12-file-locks.md. Every test asserts the
//! safe behaviour. RL-1 to RL-14 were confirmed findings, now fixed; the
//! others show a defence that held.

mod forged;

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

fn is_locked<T: std::fmt::Debug>(r: &Result<T, RepoError>) -> bool {
    matches!(r, Err(RepoError::FileLocked(_)))
}

/// One commit by Ann holding `art/hero.png` ("v1") and `src/a.rs`.
fn started() -> Env {
    let e = env("public **\nprivate secret/**\n");
    put(&e.root, "art/hero.png", "v1");
    put(&e.root, "src/a.rs", "fn a() {}\n");
    commit(&e.repo, "1", person("ann")).unwrap();
    e
}

/// A shared bare hub with Ann's main, Ann's remote set to it, and Bea's
/// clone of it.
fn shared(e: &Env) -> (PathBuf, PathBuf, Repo) {
    let h = e.d.path().join("hub");
    fs::create_dir_all(&h).unwrap();
    Repo::init_bare(&h, None).unwrap();
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    e.repo.set_remote(&h).unwrap();
    let b_root = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &b_root, &person("bea"), None, None).unwrap();
    (h, b_root, b)
}

fn hub_file(h: &Path, branch: &str, path: &str) -> Vec<u8> {
    let hub = Repo::open(h).unwrap();
    let tip = hub.branches().unwrap()[branch].clone();
    hub.read_file(&tip, path, None).unwrap()
}

fn lock_ann(r: &Repo, p: &str) {
    r.lock_files(&paths(&[p]), "", &person("ann")).unwrap();
}

// ---------------------------------------------------------------- fixed

/// RL-1: `sc land` merges on the hub without the lock check. A branch
/// pushed before the lock is landed onto `main` after it, and the locked
/// file changes on `main` under Ann's lock.
#[test]
fn rl_1_land_brings_a_change_to_a_locked_file_onto_main() {
    let e = started();
    let (h, b_root, b) = shared(&e);
    // Bea works on a side branch and pushes it while nothing is locked.
    b.switch("side", None, true, &person("bea")).unwrap();
    put(&b_root, "art/hero.png", "bea's version");
    commit(&b, "bea", person("bea")).unwrap();
    b.push(&h, "side", &person("bea"), None, None).unwrap();
    // Main moves on (so landing is a real merge), then Ann locks.
    put(&e.root, "src/b.rs", "fn b() {}\n");
    commit(&e.repo, "ann b", person("ann")).unwrap();
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    lock_ann(&e.repo, "art/hero.png");
    // A plain push of the same history is refused...
    b.switch("main", None, false, &person("bea")).unwrap();
    // ...but landing goes straight through.
    let r = b.land(&h, "side", "main", &person("bea"), None, None);
    assert!(is_locked(&r), "land must honour the lock: {r:?}");
    assert_eq!(hub_file(&h, "main", "art/hero.png"), b"v1");
}

/// RL-2: the hub counts a change only when the file differs from every
/// parent, and never re-checks parents it already has. A crafted merge
/// whose second parent is an old commit of the branch itself puts any
/// earlier version of the locked file back, past the client and the hub.
/// Writing `.sc/local/merge.json` by hand stands in for a client that
/// skips its own check (T121).
#[test]
fn rl_2_crafted_merge_with_an_old_parent_reverts_a_locked_file() {
    let e = started();
    let c1 = e.repo.branches().unwrap()["main"].clone();
    let (h, b_root, b) = shared(&e);
    put(&e.root, "art/hero.png", "ann's v2");
    commit(&e.repo, "ann v2", person("ann")).unwrap();
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    lock_ann(&e.repo, "art/hero.png");

    b.pull(&h, "main", false, &person("bea"), None, None)
        .unwrap();
    forged::merge(&b_root, &format!(r#"{{"theirs":"{c1}","branch":"old"}}"#));
    put(&b_root, "art/hero.png", "v1");
    let local = commit(&b, "back to v1", person("bea"));
    if local.is_ok() {
        let r = b.push(&h, "main", &person("bea"), None, None);
        assert!(is_locked(&r), "the hub must refuse: {r:?}");
    }
    assert_eq!(hub_file(&h, "main", "art/hero.png"), b"ann's v2");
}

/// RL-3: lock paths are not matched to the tree. On Windows and macOS
/// `art/HERO.png` is the file `art/hero.png`; the lock is accepted and
/// protects nothing.
#[test]
fn rl_3_lock_in_another_case_protects_nothing() {
    let e = started();
    let r = e
        .repo
        .lock_files(&paths(&["art/HERO.png"]), "", &person("ann"));
    if r.is_ok() {
        put(&e.root, "art/hero.png", "bea's version");
        let c = commit(&e.repo, "bea", person("bea"));
        assert!(
            is_locked(&c),
            "a lock on art/HERO.png must cover art/hero.png: {c:?}"
        );
    }
}

/// RL-4: the same case trick gives one file two holders: Ann locks
/// `art/hero.png`, Bea locks `art/Hero.png`, both are told they hold it.
#[test]
fn rl_4_two_people_hold_one_file_through_case_variants() {
    let e = started();
    lock_ann(&e.repo, "art/hero.png");
    let r = e
        .repo
        .lock_files(&paths(&["art/Hero.png"]), "", &person("bea"));
    assert!(
        is_locked(&r) || matches!(r, Err(RepoError::Usage(_))),
        "{r:?}"
    );
}

/// RL-5: Unicode form. macOS treats NFC and NFD spellings as one name; a
/// lock typed in NFC does not cover the file stored in NFD.
#[test]
fn rl_5_lock_in_another_unicode_form_protects_nothing() {
    let e = started();
    let nfd = "art/cafe\u{301}.png";
    let nfc = "art/caf\u{e9}.png";
    put(&e.root, nfd, "v1");
    commit(&e.repo, "cafe", person("ann")).unwrap();
    let r = e.repo.lock_files(&paths(&[nfc]), "", &person("ann"));
    if r.is_ok() {
        put(&e.root, nfd, "bea's version");
        let c = commit(&e.repo, "bea", person("bea"));
        assert!(is_locked(&c), "an NFC lock must cover the NFD file: {c:?}");
    }
}

/// RL-6: locking a directory is accepted, reads as a lock, and covers
/// none of the files in it.
#[test]
fn rl_6_locking_a_directory_protects_nothing() {
    let e = started();
    let r = e.repo.lock_files(&paths(&["art"]), "", &person("ann"));
    if r.is_ok() {
        put(&e.root, "art/hero.png", "bea's version");
        let c = commit(&e.repo, "bea", person("bea"));
        assert!(
            is_locked(&c),
            "a lock on art must not be a silent no-op: {c:?}"
        );
    }
}

/// RL-7: the CLI does not make paths relative to the repository root.
/// `sc lock hero.png` run inside `art/` locks `hero.png` at the root.
#[test]
fn rl_7_cli_lock_from_a_subdirectory_locks_the_wrong_path() {
    let e = started();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .current_dir(e.root.join("art"))
        .env("SC_LOCK_WAIT", "5")
        .args(["lock", "hero.png", "--person", "ann"])
        .output()
        .unwrap();
    let locks = e.repo.file_locks().unwrap();
    assert!(
        !out.status.success() || locks.iter().all(|l| l.path == "art/hero.png"),
        "locked {:?}",
        locks.iter().map(|l| &l.path).collect::<Vec<_>>()
    );
}

/// RL-8: the lock store is the clone's own remote, not the shared
/// repository. In a clone of a clone, `sc lock` writes into the middle
/// clone, which nobody else reads: Bea is told she holds a file Ann holds
/// in the hub, and commits over Ann's lock locally.
#[test]
fn rl_8_clone_of_a_clone_locks_in_a_table_nobody_reads() {
    let e = started();
    let (_h, b_root, b) = shared(&e);
    let c_root = e.d.path().join("c");
    let (c, _) = Repo::clone_from(&b_root, &c_root, &person("cal"), None, None).unwrap();
    lock_ann(&e.repo, "art/hero.png");
    let r = c.lock_files(&paths(&["art/hero.png"]), "", &person("cal"));
    assert!(is_locked(&r), "Ann already holds it in the hub: {r:?}");
    drop(b);
}

/// RL-9: the table is written with no size limit but read with one
/// (64 MiB). One `sc lock` of 10,000 long, valid paths writes a table
/// nobody can read back: every commit and push, and every unlock, then
/// fails until someone edits `.sc/locks.json` by hand.
#[test]
fn rl_9_one_big_lock_wedges_the_repository() {
    let e = started();
    let dir = vec!["a".repeat(200); 19].join("/");
    let many: Vec<String> = (0..10_000).map(|i| format!("art/{dir}/f{i}")).collect();
    let r = e.repo.lock_files(&many, "", &person("ann"));
    if r.is_ok() {
        put(&e.root, "src/a.rs", "fn a() { 2; }\n");
        let c = commit(&e.repo, "bea", person("bea"));
        assert!(c.is_ok(), "an unrelated commit must still work: {c:?}");
        let u = e.repo.unlock_files(&many, &person("ann"), None);
        assert!(u.is_ok(), "the holder must be able to unlock: {u:?}");
    }
}

/// RL-10: a crash after the log is written and before the table is
/// renamed into place leaves a lock in the log that is not enforced, and
/// nothing notices. (Simulated by putting the old table back.)
#[test]
fn rl_10_crash_between_log_and_table_loses_the_lock_silently() {
    let e = started();
    let table = e.root.join(".sc").join("locks.json");
    lock_ann(&e.repo, "src/a.rs");
    let before = fs::read(&table).unwrap();
    lock_ann(&e.repo, "art/hero.png");
    fs::write(&table, before).unwrap();
    assert_eq!(e.repo.lock_events().unwrap().len(), 2);
    put(&e.root, "art/hero.png", "bea's version");
    let c = commit(&e.repo, "bea", person("bea"));
    assert!(c.is_err(), "a lock the log records must not vanish: {c:?}");
}

/// RL-11: a torn last line (crash mid-append) is not ended before the next
/// append, so the next event is glued onto it and the whole log is
/// unreadable from then on. The journal handles this (`ends_clean`); the
/// locks log does not.
#[test]
fn rl_11_torn_log_tail_makes_the_log_unreadable_forever() {
    let e = started();
    let log = e.root.join(".sc").join("locks.jsonl");
    lock_ann(&e.repo, "src/a.rs");
    use std::io::Write;
    fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(br#"{"time":1,"act"#)
        .unwrap();
    lock_ann(&e.repo, "art/hero.png");
    let ev = e.repo.lock_events();
    assert!(
        ev.as_ref()
            .is_ok_and(|v| v.last().is_some_and(|l| l.path == "art/hero.png")),
        "{ev:?}"
    );
}

/// RL-12: removing the last lines of the log is not detected: the chain
/// is checked forward only and its tip is not anchored anywhere.
#[test]
fn rl_12_truncating_the_log_tail_is_not_detected() {
    let e = started();
    let log = e.root.join(".sc").join("locks.jsonl");
    lock_ann(&e.repo, "src/a.rs");
    let first = fs::read(&log).unwrap();
    lock_ann(&e.repo, "art/hero.png");
    e.repo
        .unlock_files(&paths(&["art/hero.png"]), &person("ann"), None)
        .unwrap();
    fs::write(&log, first).unwrap();
    assert!(
        e.repo.lock_events().is_err(),
        "a log missing its last events must be reported"
    );
}

/// RL-13: notes and names are cleaned when written, not when read from the
/// shared table, and `sc locks` prints them raw. A table written by an
/// older or other client puts terminal escapes on every reader's screen.
#[test]
fn rl_13_notes_and_names_from_the_shared_table_are_not_cleaned() {
    let e = started();
    lock_ann(&e.repo, "art/hero.png");
    let table = e.root.join(".sc").join("locks.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&table).unwrap()).unwrap();
    let l = &mut v["locks"]["art/hero.png"];
    l["note"] = "\u{1b}]0;owned\u{7}\u{1b}[2J".into();
    l["by"]["person"] = "ann\u{1b}[8m".into();
    fs::write(&table, serde_json::to_vec(&v).unwrap()).unwrap();
    let locks = e.repo.file_locks().unwrap();
    let shown = format!("{}{}", locks[0].note, locks[0].by.display());
    assert!(!shown.chars().any(char::is_control), "{shown:?}");
}

/// RL-14: a private directory's own name can be locked: the policy
/// `private secret/**` does not match `secret` itself, so the name of a
/// directory that holds only private files goes into the shared table.
#[test]
fn rl_14_a_private_directory_name_can_be_locked() {
    let e = started();
    put(&e.root, "secret/plan.txt", "private");
    let r = e.repo.lock_files(&paths(&["secret"]), "", &person("ann"));
    assert!(r.is_err(), "the private directory name went into the table");
    assert!(
        !e.root.join(".sc").join("locks.jsonl").exists()
            || !fs::read_to_string(e.root.join(".sc").join("locks.jsonl"))
                .unwrap()
                .contains("secret")
    );
}

// -------------------------------------------------------------- held

/// A conflict resolved by taking the pre-lock side is allowed locally (the
/// merge brings it) but the hub walks the side commit and refuses it.
#[test]
fn rl_15_merge_taking_a_pre_lock_side_is_refused_at_the_hub() {
    let e = started();
    let (h, b_root, b) = shared(&e);
    b.switch("side", None, true, &person("bea")).unwrap();
    put(&b_root, "art/hero.png", "bea's version");
    commit(&b, "bea", person("bea")).unwrap();
    b.push(&h, "side", &person("bea"), None, None).unwrap();
    b.switch("main", None, false, &person("bea")).unwrap();
    lock_ann(&e.repo, "art/hero.png");
    let m = b.merge("side", &person("bea"), None).unwrap();
    assert_eq!(m.outcome, "fast-forward");
    let r = b.push(&h, "main", &person("bea"), None, None);
    assert!(is_locked(&r), "{r:?}");
    assert_eq!(hub_file(&h, "main", "art/hero.png"), b"v1");
}

/// Deleting, renaming or case-renaming a locked file counts as a change,
/// locally and at the hub.
#[test]
fn rl_16_delete_and_case_rename_of_a_locked_file_are_refused() {
    let e = started();
    let (h, b_root, b) = shared(&e);
    // Committed before the lock: a case-only rename.
    fs::rename(b_root.join("art/hero.png"), b_root.join("art/Hero.png")).unwrap();
    commit(&b, "rename", person("bea")).unwrap();
    lock_ann(&e.repo, "art/hero.png");
    assert!(is_locked(&b.push(&h, "main", &person("bea"), None, None)));
    // After the lock, locally: delete.
    let e2 = started();
    lock_ann(&e2.repo, "art/hero.png");
    fs::remove_file(e2.root.join("art/hero.png")).unwrap();
    assert!(is_locked(&commit(&e2.repo, "rm", person("bea"))));
}

/// Odd spellings of a path are refused, not stored as a second key.
#[test]
fn rl_17_odd_path_spellings_are_refused() {
    let e = started();
    for p in [
        "art//hero.png",
        "./art/hero.png",
        "art/hero.png/",
        "art/./hero.png",
        "art/../art/hero.png",
        "/art/hero.png",
        "art\\hero.png",
        "C:art/hero.png",
        ".sc/locks.json",
        ".SC/x",
        "art/hero.png.",
        "art/HERO~1.PNG",
        "art/hero\u{200b}.png",
        "art/nul",
    ] {
        let r = e.repo.lock_files(&paths(&[p]), "", &person("ann"));
        assert!(matches!(r, Err(RepoError::Usage(_))), "{p:?}: {r:?}");
    }
    assert!(e.repo.file_locks().unwrap().is_empty());
    assert!(!e.root.join(".sc").join("locks.jsonl").exists());
}

/// A hostile table key (escaping, inside `.sc`, or not matching its path)
/// is corruption, and corruption stops commits.
#[test]
fn rl_18_hostile_table_keys_are_corruption() {
    for key in ["../x", ".sc/lock", "a/../../x", "/etc/passwd"] {
        let e = started();
        lock_ann(&e.repo, "art/hero.png");
        let table = e.root.join(".sc").join("locks.json");
        let raw = fs::read_to_string(&table)
            .unwrap()
            .replace("art/hero.png", key);
        fs::write(&table, raw).unwrap();
        assert!(matches!(e.repo.file_locks(), Err(RepoError::Corrupt(_))));
        put(&e.root, "src/a.rs", "fn a() { 9; }\n");
        assert!(commit(&e.repo, "x", person("bea")).is_err(), "{key}");
    }
}

/// The remote that holds the locks is gone: commits fail closed rather
/// than reading "no locks".
#[test]
fn rl_19_unreachable_lock_store_fails_closed() {
    let e = started();
    let (h, b_root, b) = shared(&e);
    lock_ann(&e.repo, "art/hero.png");
    fs::remove_dir_all(&h).unwrap();
    put(&b_root, "art/hero.png", "bea's version");
    assert!(commit(&b, "bea", person("bea")).is_err());
    // A remote file naming garbage fails closed too.
    fs::write(b_root.join(".sc").join("local").join("remote"), "\0nowhere").unwrap();
    assert!(commit(&b, "bea", person("bea")).is_err());
}

/// Two clones racing to lock one file: exactly one wins, one event logged.
#[test]
fn rl_20_racing_clones_get_one_holder() {
    let e = started();
    let (h, _b_root, b) = shared(&e);
    let a_root = e.root.clone();
    let t1 = std::thread::spawn(move || {
        let a = Repo::open(&a_root).unwrap();
        (0..20)
            .filter(|_| {
                a.lock_files(&paths(&["art/hero.png"]), "", &person("ann"))
                    .is_ok()
            })
            .count()
    });
    let wins_b = (0..20)
        .filter(|_| {
            b.lock_files(&paths(&["art/hero.png"]), "", &person("bea"))
                .is_ok()
        })
        .count();
    let wins_a = t1.join().unwrap();
    assert!(wins_a == 0 || wins_b == 0, "both won: {wins_a} {wins_b}");
    assert_eq!(Repo::open(&h).unwrap().file_locks().unwrap().len(), 1);
    assert_eq!(Repo::open(&h).unwrap().lock_events().unwrap().len(), 1);
}

/// Editing a middle line of the log, or reordering lines, is caught.
#[test]
fn rl_21_log_edits_and_reordering_are_caught() {
    let e = started();
    let log = e.root.join(".sc").join("locks.jsonl");
    lock_ann(&e.repo, "src/a.rs");
    lock_ann(&e.repo, "art/hero.png");
    e.repo
        .unlock_files(&paths(&["art/hero.png"]), &person("ann"), None)
        .unwrap();
    let raw = fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = raw.lines().collect();
    let swapped = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]);
    fs::write(&log, swapped).unwrap();
    assert!(matches!(e.repo.lock_events(), Err(RepoError::Corrupt(_))));
    let dropped = format!("{}\n{}\n", lines[0], lines[2]);
    fs::write(&log, dropped).unwrap();
    assert!(matches!(e.repo.lock_events(), Err(RepoError::Corrupt(_))));
}

// ---------------------------------------------- only what changed is read

/// T392: the shared side looks at the directories of its files once, and
/// still lets nobody lock one, in any spelling.
#[test]
fn t392_a_directory_is_no_file_in_any_spelling() {
    let e = started();
    put(&e.root, "art/deep/Er/x.png", "x");
    commit(&e.repo, "2", person("ann")).unwrap();
    let (h, _, _b) = shared(&e);
    let hub = Repo::open(&h).unwrap();
    for p in ["art", "ART", "src", "art/deep", "art/deep/er"] {
        let r = hub.take_locks(&paths(&[p]), "", &person("ann"));
        assert!(r.is_err(), "{p}");
    }
    // A file there will be, and one that begins like a directory.
    let ok = paths(&["art/new.png", "sr", "art/deep.png"]);
    assert_eq!(hub.take_locks(&ok, "", &person("ann")).unwrap().len(), 3);
}

/// T392: a history that begins anew has no parent to compare with, so all of
/// its files count as changed.
#[test]
fn t392_a_first_commit_does_not_carry_a_locked_file() {
    let e = started();
    let (h, b_root, b) = shared(&e);
    lock_ann(&e.repo, "art/hero.png");
    let tip = b.head().unwrap().unwrap();
    let mut c = serde_json::to_value(b.read_commit(&tip).unwrap()).unwrap();
    c["parents"] = serde_json::json!([]);
    c["by"] = serde_json::json!({ "person": "bea" });
    let raw = format!("sc-commit\n{c}");
    let id = blake3::hash(raw.as_bytes()).to_hex().to_string();
    fs::create_dir_all(b_root.join(".sc/objects").join(&id[..2])).unwrap();
    fs::write(
        b_root.join(".sc/objects").join(&id[..2]).join(&id[2..]),
        raw,
    )
    .unwrap();
    let refs = b_root.join(".sc/refs.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&refs).unwrap()).unwrap();
    v["branches"]["anew"] = id.into();
    fs::write(&refs, v.to_string()).unwrap();
    let b = Repo::open(&b_root).unwrap();
    let r = b.push(&h, "anew", &person("bea"), None, None);
    assert!(is_locked(&r), "{:?}", r.map(|r| r.outcome));
}

/// T392: a damaged `commit-graph` on the shared side makes an old commit look
/// new. One from before the lock is not held against who made it.
#[test]
fn t392_an_old_commit_is_not_judged_by_a_new_lock() {
    let e = started();
    let c1 = e.repo.head().unwrap().unwrap();
    let r = &e.repo;
    put(&e.root, "art/hero.png", "v2");
    let x = commit(r, "x", person("bea")).unwrap();
    r.switch("fb", None, true, &person("bea")).unwrap();
    put(&e.root, "y", "1");
    let q = commit(r, "q", person("bea")).unwrap();
    r.switch("main", None, false, &person("ann")).unwrap();
    put(&e.root, "src/a.rs", "fn b() {}\n");
    let c = commit(r, "c", person("ann")).unwrap();
    put(&e.root, "src/a.rs", "fn c() {}\n");
    let d = commit(r, "d", person("ann")).unwrap();
    let (h, _, _b) = shared(&e);
    lock_ann(r, "art/hero.png");
    r.switch("fb", None, false, &person("bea")).unwrap();
    let m = r
        .merge("main", &person("bea"), None)
        .unwrap()
        .commit
        .unwrap();
    // Right would be: c1 1, x 2, c 3, d 4, q 3, m 5.
    let dir = h.join(".sc/local/commit-graph");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (id, g) in [(c1, 6), (x, 10), (c, 3), (d, 4), (q, 11), (m, 12)] {
        let check = blake3::hash(format!("sc-gen\n{id} {g}").as_bytes()).to_hex();
        let at = dir.join(&id[..2]);
        let was = fs::read_to_string(&at).unwrap_or_default();
        fs::write(at, format!("{was}{id} {g} {}\n", &check[..12])).unwrap();
    }
    let done = r.push(&h, "fb", &person("bea"), None, None).unwrap();
    assert_eq!(done.outcome, "created");
}
