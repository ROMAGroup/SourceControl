//! Red team for vault rollback detection (T5); see
//! docs/security/redteam/2026-12-12-vault-rollback.md. Each test asserts the
//! behaviour the docs promise, so a failing test is a confirmed finding.
//! The two still ignored (RB-5, RB-6) are accepted limits, each with its
//! reason; run them with `--ignored` to see them fail.

use sc::crypto::Key;
use sc::vault::{Vault, VaultError};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn vault_with(data: &[u8]) -> (tempfile::TempDir, PathBuf, Key) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let k = Key::generate().unwrap();
    Vault::init(&dir, &k).unwrap().put("e", data).unwrap();
    (d, dir, k)
}

fn rolled_back<T>(r: Result<T, VaultError>) -> bool {
    matches!(r, Err(VaultError::RolledBack { .. }))
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap().path();
        let t = to.join(e.file_name().unwrap());
        if e.is_dir() {
            copy_tree(&e, &t)
        } else {
            fs::copy(&e, &t).unwrap();
        }
    }
}

/// The id of the vault named by the only line of a seen file.
fn only_id(seen: &Path) -> String {
    let t = fs::read_to_string(seen).unwrap();
    let mut l = t.lines().skip(1);
    let line = l.next().expect("one vault line");
    line.split(' ').next().unwrap().to_string()
}

#[cfg(unix)]
fn sc_cmd(env: &[(&str, &Path)]) -> std::process::Command {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sc"));
    c.env_remove("SC_VAULT_SEEN")
        .env_remove("SC_VAULT_KEY")
        .env("SC_PERSON", "p");
    for (k, v) in env {
        c.env(k, v);
    }
    c
}

/// A CLI vault with key file `<d>/k.key`, seen file `<d>/k.key.seen`.
#[cfg(unix)]
fn cli_vault(d: &Path) -> (PathBuf, PathBuf) {
    let (vd, kf) = (d.join("vault"), d.join("k.key"));
    let env = [
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ];
    assert!(
        sc_cmd(&env)
            .args(["key", "new"])
            .arg(&kf)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        sc_cmd(&env)
            .args(["vault", "init", "--no-recovery"])
            .output()
            .unwrap()
            .status
            .success()
    );
    (vd, kf)
}

#[cfg(unix)]
fn cli_put(env: &[(&str, &Path)], name: &str, body: &str) -> std::process::Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut c = sc_cmd(env)
        .args(["vault", "put", name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
    c.wait_with_output().unwrap()
}

/// RB-1 (refuted, with a caveat): a server that deletes the remote's `vault`
/// directory makes the next `sc push` re-create a vault under the same key
/// (new data key, so a new id the counter file has never seen). The wipe is
/// still not silent: the push fails because the repository's own refs expect
/// the snapshots that are gone ("no vault entry named ..."). The message does
/// not say "rolled back", and a push from a client that never pushed those
/// snapshots would succeed over the empty vault.
#[cfg(unix)]
#[test]
fn rb_1_wiped_remote_vault_is_silently_recreated_on_push() {
    let d = tempfile::tempdir().unwrap();
    let (vd, kf) = cli_vault(d.path());
    let w = d.path().join("w");
    fs::create_dir_all(&w).unwrap();
    let hub = d.path().join("hub");
    sc::repo::Repo::init_bare(&hub, None).unwrap();
    let env = [
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ];
    let run = |args: &[&str]| sc_cmd(&env).current_dir(&w).args(args).output().unwrap();
    assert!(run(&["init"]).status.success());
    fs::write(w.join("s.txt"), "private one").unwrap();
    assert!(run(&["commit", "-m", "a"]).status.success());
    let first = run(&["push", "--to", hub.to_str().unwrap()]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(hub.join("vault/vault.json").is_file());
    // The server wipes the remote vault.
    fs::remove_dir_all(hub.join("vault")).unwrap();
    fs::write(w.join("s2.txt"), "private two").unwrap();
    assert!(run(&["commit", "-m", "b"]).status.success());
    let second = run(&["push", "--to", hub.to_str().unwrap()]);
    assert!(
        !second.status.success(),
        "push re-created the wiped remote vault without a word: {}{}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
}

/// RB-2 (refuted): with the key given as text (no key file) the counters go
/// to `~/.sc/vault-seen`, so a rollback is still caught.
#[cfg(unix)]
#[test]
fn rb_2_text_key_without_key_file_is_still_protected() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let (vd, kf) = cli_vault(d.path());
    let keytext = fs::read_to_string(&kf).unwrap();
    let run = |args: &[&str]| {
        sc_cmd(&[("SC_VAULT_DIR", vd.as_path()), ("HOME", home.as_path())])
            .env("SC_VAULT_KEY", keytext.trim())
            .args(args)
            .output()
            .unwrap()
    };
    let old = fs::read(vd.join("index")).unwrap();
    // two puts: the stale index must be older than the last one.
    for b in ["one", "two"] {
        let mut c = sc_cmd(&[("SC_VAULT_DIR", vd.as_path()), ("HOME", home.as_path())])
            .env("SC_VAULT_KEY", keytext.trim())
            .args(["vault", "put", "s"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        c.stdin.take().unwrap().write_all(b.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
    }
    assert!(home.join(".sc/vault-seen").is_file());
    fs::write(vd.join("index"), old).unwrap();
    let out = run(&["vault", "list"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("went back in time"));
}

/// RB-3: the counter is remembered AFTER the index is written. If remembering
/// fails (disk full, read-only home, a directory at `<seen>.lock`), `put`
/// returns an error although the entry is committed: the caller is told it
/// failed, while the data is stored. A write-ahead order (remember the
/// intended counter first) would fail before anything changed.
#[test]
fn rb_3_put_reports_failure_after_it_committed() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    // Anything that makes the seen file unwritable: a directory at its lock.
    fs::remove_file(d.path().join("seen.lock")).unwrap();
    fs::create_dir(d.path().join("seen.lock")).unwrap();
    let r = v.put("new", &b"data"[..]);
    let stored = Vault::open(&dir, &k).unwrap().contains("new").unwrap();
    assert!(
        r.is_ok() == stored,
        "put returned {:?} but the entry is {}",
        r.as_ref().map(|_| ()).map_err(|e| e.to_string()),
        if stored { "stored" } else { "absent" }
    );
}

/// RB-4: a read-only user (or a read-only home) cannot even open a vault
/// when its counter is higher than remembered and the counter file cannot be
/// written. Every command fails until the file is fixed, though nothing was
/// wrong with the vault. (Here: a second client with its own empty seen file
/// whose directory is not writable, simulated by a directory at the lock.)
#[test]
fn rb_4_unwritable_seen_blocks_plain_reads() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen2");
    fs::create_dir(d.path().join("seen2.lock")).unwrap();
    let r = Vault::open(&dir, &k).unwrap().remember_in(&seen);
    assert!(
        r.is_ok(),
        "reading failed because the counter file could not be updated: {:?}",
        r.err().map(|e| e.to_string())
    );
}

/// RB-5: a crash (or kill) between the index write and the seen-file write
/// leaves the client one write behind. A server that then serves the index
/// from before that last write is not noticed. Simulated by restoring the
/// seen file as it was before the last put. Fix: record the intended counter
/// before writing the index.
#[test]
#[ignore = "RB-5: accepted limit. Remembering before the index write turns a crash there into a false alarm that blocks the vault; both files cannot change at once. See docs/design.md \"Vault rollback\""]
fn rb_5_crash_before_remembering_leaves_a_one_write_window() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    v.put("a", &b"1"[..]).unwrap();
    let index_before = fs::read(dir.join("index")).unwrap();
    let seen_before = fs::read(&seen).unwrap();
    v.put("b", &b"2"[..]).unwrap();
    drop(v);
    // "Crash": index of the last put is on disk, the seen update never ran.
    fs::write(&seen, seen_before).unwrap();
    // Server serves the index from before the last put.
    fs::write(dir.join("index"), index_before).unwrap();
    // The client had acknowledged the last put's index on disk; the entry
    // "b" is now gone and nothing complains.
    let r = Vault::open(&dir, &k).unwrap().remember_in(&seen);
    assert!(
        rolled_back(r),
        "a rollback of the last, interrupted write passed"
    );
}

/// RB-6: the 4,096-vault cap forgets by "least recently RAISED", not least
/// recently used. A vault only ever read stays at its old place and is the
/// first to go once 4,096 other vaults have been written. (Needs thousands of
/// vaults on one client, which a server cannot make a client create, so low.)
/// The file is built by hand with filler lines.
#[test]
#[ignore = "RB-6: accepted limit. Keeping read-only vaults would mean a write on every read; 4,096 vaults written since is far past real use. See docs/design.md \"Vault rollback\""]
fn rb_6_read_only_vault_is_forgotten_after_4096_others() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    let old_index = fs::read(dir.join("index")).unwrap();
    v.put("x", &b"2"[..]).unwrap();
    drop(v);
    let mine = fs::read_to_string(&seen).unwrap();
    let my_line = mine.lines().nth(1).unwrap().to_string();
    // Fill the file with 4,095 other vaults after mine (as if written later).
    let mut text = format!("sc-vault-seen 1\n{my_line}\n");
    for n in 1..4096u32 {
        text.push_str(&format!("{n:064x} 1\n"));
    }
    fs::write(&seen, text).unwrap();
    // I read my vault many times (no raise). Another vault now raises once.
    Vault::open(&dir, &k)
        .unwrap()
        .remember_in(&seen)
        .unwrap()
        .list()
        .unwrap();
    let (_d2, dir2, k2) = vault_with(b"o");
    Vault::open(&dir2, &k2)
        .unwrap()
        .remember_in(&seen)
        .unwrap()
        .put("z", &b"1"[..])
        .unwrap();
    fs::write(dir.join("index"), old_index).unwrap();
    let r = Vault::open(&dir, &k).unwrap().remember_in(&seen);
    assert!(rolled_back(r), "an in-use vault was evicted from the file");
}

/// RB-7 (refuted): a hostile counter file full of duplicate ids (about 16,000
/// lines in under 1 MiB) does not make opening slow. Only the client can
/// write the file, but a restored or shared home directory could carry one.
#[test]
fn rb_7_hostile_duplicate_lines_do_not_stall_open() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let mut text = String::from("sc-vault-seen 1\n");
    for round in 0..3u32 {
        for n in 0..4000u32 {
            text.push_str(&format!("{n:064x} {}\n", round + 1));
        }
    }
    assert!(text.len() < 1 << 20);
    fs::write(&seen, text).unwrap();
    let t = Instant::now();
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    for _ in 0..5 {
        v.list().unwrap();
    }
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "took {:?}",
        t.elapsed()
    );
}

/// RB-8 (refuted): a FIFO or a directory planted at the counter file path is
/// an error, never a hang, and a huge file is read only up to its cap.
#[cfg(unix)]
#[test]
fn rb_8_fifo_and_directory_at_seen_path_fail_fast() {
    let (d, dir, k) = vault_with(b"v1");
    let fifo = d.path().join("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let adir = d.path().join("adir");
    fs::create_dir(&adir).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (dir2, k2) = (dir.clone(), k.clone());
    std::thread::spawn(move || {
        let a = Vault::open(&dir2, &k2).unwrap().remember_in(&fifo).is_err();
        let b = Vault::open(&dir2, &k2).unwrap().remember_in(&adir).is_err();
        let _ = tx.send((a, b));
    });
    let (a, b) = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("opening hung on a FIFO");
    assert!(a && b, "refused (fail closed)");
}

/// RB-9: `SC_VAULT_SEEN` may point inside the vault directory (or the vault's
/// parent siblings that a server controls) and `sc` accepts it without a
/// word, so a server that swaps the whole directory also swaps the memory.
/// Key creation already refuses such paths (`refuse_key_inside_vault`).
#[cfg(unix)]
#[test]
fn rb_9_seen_file_inside_the_vault_directory_is_accepted() {
    let d = tempfile::tempdir().unwrap();
    let (vd, kf) = cli_vault(d.path());
    let inside = vd.join("seen");
    let env = [
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
        ("SC_VAULT_SEEN", inside.as_path()),
    ];
    let out = cli_put(&env, "s", "x");
    assert!(
        !out.status.success() || !String::from_utf8_lossy(&out.stderr).is_empty(),
        "accepted a counter file inside the vault directory, silently"
    );
}

/// RB-10: the counter file is replaced by `write_atomic` (rename), so a
/// symlinked `SC_VAULT_SEEN` (dotfile managers, a link into a protected
/// directory) is silently swapped for a regular file next to the link; the
/// target is never updated and goes stale.
#[cfg(unix)]
#[test]
fn rb_10_symlinked_seen_file_is_replaced_not_followed() {
    let (d, dir, k) = vault_with(b"v1");
    let real = d.path().join("real-seen");
    fs::write(&real, "sc-vault-seen 1\n").unwrap();
    let link = d.path().join("link-seen");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let v = Vault::open(&dir, &k).unwrap().remember_in(&link).unwrap();
    v.put("a", &b"1"[..]).unwrap();
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link was replaced by a regular file"
    );
    assert!(fs::read_to_string(&real).unwrap().lines().count() > 1);
}

/// RB-11 (refuted): a server that rolls the vault back cannot launder it
/// through rotation. `rotate` reads the old index through the check, so it
/// refuses, and leaves no half-built sibling behind.
#[test]
fn rb_11_rotating_a_rolled_back_vault_is_refused() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    let old = fs::read(dir.join("index")).unwrap();
    v.put("n", &b"2"[..]).unwrap();
    fs::write(dir.join("index"), old).unwrap();
    let (nk, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    let r = v.rotate(&nk, Some(&nr));
    assert!(rolled_back(r.map(|_| ())), "rotation accepted a rollback");
    let left: Vec<_> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("v.") && n != "v.lock")
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

/// RB-12 (refuted): after a rotation the new vault is tracked under its new
/// id from the next open, with a counter above the old one; the retired copy
/// keeps its own entry and opens without a false alarm.
#[test]
fn rb_12_rotation_does_not_raise_false_alarms_for_either_copy() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    v.put("a", &b"1"[..]).unwrap();
    let (nk, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    let (_new, retired) = v.rotate(&nk, Some(&nr)).unwrap();
    // A later session: new vault opens; retired opens with the old key.
    Vault::open(&dir, &nk).unwrap().remember_in(&seen).unwrap();
    Vault::open(&retired, &k)
        .unwrap()
        .remember_in(&seen)
        .unwrap();
    assert_eq!(fs::read_to_string(&seen).unwrap().lines().count(), 3);
}

/// RB-13 (refuted): a server that flips the index between the old and new
/// copy as fast as it can never gets the old one accepted: any answer a
/// reader accepts has the newer entry.
#[test]
fn rb_13_flipping_index_never_passes_the_old_one() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    let old = fs::read(dir.join("index")).unwrap();
    v.put("newer", &b"2"[..]).unwrap();
    let new = fs::read(dir.join("index")).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut flip = false;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let tmp = dir.join("index.flip");
                fs::write(&tmp, if flip { &old } else { &new }).unwrap();
                fs::rename(&tmp, dir.join("index")).unwrap();
                flip = !flip;
            }
        });
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(500) {
            let fresh = Vault::open(&dir, &k).unwrap();
            let fresh = fresh.remember_in(&seen);
            if let Ok(f) = fresh
                && let Ok(l) = f.list()
            {
                assert!(
                    l.iter().any(|e| e.name == "newer"),
                    "an old index was accepted"
                );
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
    });
}

/// RB-14 (refuted as a bug, noted as a limit): two diverging copies of one
/// vault (a `cp -r` backup that is written to) share an id, so using both
/// from one client raises the rollback error. The error is the documented
/// fork alarm; the message names the line to delete.
#[test]
fn rb_14_diverged_copy_of_a_vault_raises_the_documented_alarm() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let copy = d.path().join("copy");
    copy_tree(&dir, &copy);
    let a = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    a.put("only-in-a", &b"1"[..]).unwrap();
    let r = Vault::open(&copy, &k).unwrap().remember_in(&seen);
    match r {
        Err(VaultError::RolledBack { fix, .. }) => assert!(fix.contains(&only_id(&seen))),
        _ => panic!("expected the rollback alarm for a diverged copy"),
    }
}

/// RB-15: many `sc` processes sharing one counter file (the lock file
/// `<seen>.lock`) never raise a false alarm and the file ends at the vault's
/// real counter.
#[cfg(unix)]
#[test]
fn rb_15_concurrent_processes_share_the_seen_file() {
    let d = tempfile::tempdir().unwrap();
    let (vd, kf) = cli_vault(d.path());
    let env = [
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ];
    std::thread::scope(|s| {
        for w in 0..4 {
            let env = &env;
            s.spawn(move || {
                for i in 0..5 {
                    let out = cli_put(env, &format!("k{w}-{i}"), "x");
                    assert!(
                        out.status.success(),
                        "{}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    let l = sc_cmd(env).args(["vault", "list"]).output().unwrap();
                    assert!(l.status.success(), "{}", String::from_utf8_lossy(&l.stderr));
                }
            });
        }
    });
    let text = fs::read_to_string(d.path().join("k.key.seen")).unwrap();
    let line = text.lines().nth(1).unwrap();
    assert!(line.ends_with(" 20"), "seen file says {line}");
}

/// RB-16 (refuted): the server controls everything beside the vault,
/// including `<vault>.lock`. A directory there is an error, never a hang
/// (lock file refused as "not a plain file").
#[cfg(unix)]
#[test]
fn rb_16_hostile_lock_sibling_fails_fast() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    let lock = d.path().join("v.lock");
    let _ = fs::remove_file(&lock);
    fs::create_dir(&lock).unwrap();
    let t = Instant::now();
    let r = v.put("a", &b"1"[..]);
    assert!(r.is_err());
    assert!(t.elapsed() < Duration::from_secs(5));
}

/// RB-9 follow-up: a counter file under a `<vault>.*` sibling directory (a
/// retired vault, a rotation copy) is refused too, while a file merely
/// named like one, next to the vault, is fine (`vault.key.seen`).
#[test]
fn rb_9b_seen_file_under_a_vault_sibling_is_refused() {
    let (d, dir, k) = vault_with(b"v1");
    let retired = d.path().join(format!(
        "{}.retired-x",
        dir.file_name().unwrap().to_string_lossy()
    ));
    fs::create_dir(&retired).unwrap();
    let r = Vault::open(&dir, &k)
        .unwrap()
        .remember_in(&retired.join("seen"));
    assert!(matches!(r, Err(VaultError::Setup(_))));
    let beside = d.path().join(format!(
        "{}.key.seen",
        dir.file_name().unwrap().to_string_lossy()
    ));
    fs::write(&beside, "").unwrap();
    assert!(Vault::open(&dir, &k).unwrap().remember_in(&beside).is_ok());
}

/// RB-3 follow-up: when the counter file cannot be updated, a write is
/// refused before it changes anything. Otherwise the write would not be
/// remembered and the index from before it would pass as current.
#[test]
fn rb_3b_write_is_refused_when_it_cannot_be_remembered() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    fs::remove_file(d.path().join("seen.lock")).ok();
    fs::create_dir(d.path().join("seen.lock")).unwrap();
    assert!(v.put("new", &b"data"[..]).is_err());
    assert!(!Vault::open(&dir, &k).unwrap().contains("new").unwrap());
}

/// RB-23 (fixed): a relative `SC_VAULT_SEEN` would name a different file in
/// each working directory, so it is refused.
#[cfg(unix)]
#[test]
fn rb_23_relative_seen_path_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let (vd, kf) = cli_vault(d.path());
    let rel = Path::new("rel-seen");
    let env = [
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
        ("SC_VAULT_SEEN", rel),
    ];
    let out = cli_put(&env, "s", "x");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("absolute"));
}

/// RB-9 by a symlink (#37 review): the counter file is outside the vault,
/// but it is a link to a file inside it. Updates follow the link (RB-10),
/// so the vault's storage would control the counter: refused.
#[cfg(unix)]
#[test]
fn rb_9c_seen_file_linked_into_the_vault_is_refused() {
    let (d, dir, k) = vault_with(b"v1");
    let link = d.path().join("seen-link");
    std::os::unix::fs::symlink(dir.join("seen"), &link).unwrap();
    let r = Vault::open(&dir, &k).unwrap().remember_in(&link);
    assert!(matches!(r, Err(VaultError::Setup(_))), "{:?}", r.err());
    // A link to a file outside the vault is still fine.
    let out = d.path().join("elsewhere");
    fs::create_dir(&out).unwrap();
    let ok_link = d.path().join("ok-link");
    std::os::unix::fs::symlink(out.join("seen"), &ok_link).unwrap();
    assert!(Vault::open(&dir, &k).unwrap().remember_in(&ok_link).is_ok());
}
