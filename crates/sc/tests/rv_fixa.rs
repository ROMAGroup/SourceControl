//! Review of the fix that follows #96: what `sc vault get` leaves behind.
#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn sc(top: &Path, d: &Path, a: &[&str], wait: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SC_") {
            c.env_remove(k);
        }
    }
    c.current_dir(d)
        .args(a)
        .env("SC_PERSON", "tester")
        .env("SC_LOCK_WAIT", wait)
        .env("SC_VAULT_DIR", top.join("vault"))
        .env("SC_VAULT_KEY_FILE", top.join("k"))
        .output()
        .unwrap()
}

fn start(entry: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let (top, d) = (t.path(), t.path().join("r"));
    let ok = |d: &Path, a: &[&str]| assert!(sc(top, d, a, "60").status.success(), "{a:?}");
    ok(top, &["key", "new", "k"]);
    ok(top, &["vault", "init", "--no-recovery"]);
    ok(top, &["init", "r"]);
    fs::write(d.join(".sc-visibility"), "public **\n").unwrap();
    ok(&d, &["commit", "-m", "start"]);
    fs::write(top.join("plain"), entry).unwrap();
    ok(top, &["vault", "put", "door-pin", "plain"]);
    (t, d)
}

/// Another command holds the repository. Then `get` may refuse or say so,
/// but the file may not end up public without a question.
#[test]
fn a_busy_repository_does_not_lose_the_note() {
    let (t, d) = start("SECRETPLAN from the vault\n");
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(d.join(".sc/lock"))
        .unwrap();
    lock.lock().unwrap();
    let got = sc(
        t.path(),
        &d,
        &["vault", "get", "door-pin", "--out", "p.txt"],
        "0",
    );
    drop(lock);
    let c = sc(t.path(), &d, &["--agent", "bot", "commit", "-m", "x"], "60");
    let stored = d.join("p.txt").exists() && c.status.success();
    assert!(!stored, "get: {got:?}\ncommit: {c:?}");
}

/// Only printed, and too short for a commit to go by its contents: nothing
/// about it has a use on the disk, and its plain hash confirms a guess.
#[test]
fn a_short_entry_that_is_only_printed_leaves_nothing_on_the_disk() {
    let (t, d) = start("4711");
    let got = sc(t.path(), &d, &["vault", "get", "door-pin"], "60");
    assert_eq!(got.stdout, b"4711");
    let held = fs::read_to_string(d.join(".sc/local/held.json")).unwrap_or_default();
    assert!(!held.contains("door-pin"), "{held}");
    let hash = blake3::hash(b"4711").to_hex().to_string();
    assert!(!held.contains(&hash), "{held}");
}

/// `sc cat` gives out private files too: the same holds for it.
#[test]
fn a_busy_repository_does_not_give_out_a_private_file_either() {
    let (t, d) = start("anything at all, long enough");
    let run = |a: &[&str], wait: &str| sc(t.path(), &d, a, wait);
    fs::write(d.join(".sc-visibility"), "public **\nprivate plan\n").unwrap();
    fs::write(d.join("plan"), "SECRETPLAN of the past\n").unwrap();
    assert!(run(&["commit", "-m", "plan"], "60").status.success());
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(d.join(".sc/lock"))
        .unwrap();
    lock.lock().unwrap();
    let got = run(&["cat", "main", "plan"], "0");
    assert!(!got.status.success() && got.stdout.is_empty(), "{got:?}");
    // What is no secret is read as before, and so is what is noted already.
    assert!(
        run(&["cat", "main", ".sc-visibility"], "0")
            .status
            .success()
    );
    drop(lock);
    assert!(run(&["cat", "main", "plan"], "60").status.success());
    let lock = fs::File::open(d.join(".sc/lock")).unwrap();
    lock.lock().unwrap();
    assert!(run(&["cat", "main", "plan"], "0").status.success());
}

/// The list is its owner's to read, and holds no name of an entry.
#[test]
fn the_note_of_a_printed_entry_has_no_name_and_one_reader() {
    use std::os::unix::fs::PermissionsExt;
    let (t, d) = start("SECRETPLAN from the vault\n");
    let get = ["vault", "get", "door-pin"];
    assert!(sc(t.path(), &d, &get, "60").status.success());
    let list = d.join(".sc/local/held.json");
    assert_eq!(
        fs::metadata(&list).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let held = fs::read_to_string(&list).unwrap();
    assert!(
        held.contains("\"contents\"") && !held.contains("door-pin"),
        "{held}"
    );
}

/// A person says yes, then takes that commit back: the contents are held
/// again, though nobody knows a name for them.
#[test]
fn an_undo_holds_a_printed_entry_again() {
    let (t, d) = start("SECRETPLAN from the vault\n");
    let run = |a: &[&str]| sc(t.path(), &d, a, "60").status.success();
    assert!(run(&["vault", "get", "door-pin"]));
    fs::write(d.join("p.txt"), "SECRETPLAN from the vault\n").unwrap();
    assert!(!run(&["commit", "-m", "x"]));
    assert!(run(&["commit", "-m", "x", "--allow-exposure"]));
    assert!(run(&["undo"]));
    fs::write(d.join("p.txt"), "SECRETPLAN from the vault\n").unwrap();
    assert!(!run(&["commit", "-m", "x"]));
}

/// Where nothing can be written, nothing can be committed: reading goes on.
/// Where only the list cannot be, a commit still works: nothing gets out,
/// and the error names the list. (Root writes everywhere: CI is no root.)
#[test]
fn only_a_repository_that_cannot_be_written_gives_out_entries_unnoted() {
    use std::os::unix::fs::PermissionsExt;
    let (t, d) = start("SECRETPLAN from the vault\n");
    let set = |paths: &[&str], mode| {
        for p in paths.iter().filter(|p| d.join(p).exists()) {
            fs::set_permissions(d.join(p), fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    let get = || sc(t.path(), &d, &["vault", "get", "door-pin"], "60");
    fs::create_dir_all(d.join(".sc/local")).unwrap();

    set(&[".sc/local"], 0o555);
    let root = fs::write(d.join(".sc/local/probe"), "").is_ok();
    let got = get();
    set(&[".sc/local"], 0o755);
    if !root {
        let said = String::from_utf8_lossy(&got.stderr).into_owned();
        assert!(!got.status.success() && got.stdout.is_empty(), "{got:?}");
        assert!(said.contains("held.json"), "{said}");
    }

    let all = [".sc/local", ".sc", ".sc/lock"];
    set(&all, 0o555);
    let got = get();
    set(&all, 0o755);
    assert!(got.status.success(), "{got:?} (root: {root})");
    assert_eq!(got.stdout, b"SECRETPLAN from the vault\n");
}
