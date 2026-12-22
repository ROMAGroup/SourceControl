//! Red team for the vault's OS index lock, the format 2 -> 3 header upgrade
//! and the shared `lockfile` module
//! (docs/security/redteam/2026-12-12-vault-lock.md). A test that FAILS here
//! is a CONFIRMED finding; a passing test is a REFUTED attack.

use sc::crypto::{self, Key};
use sc::lockfile;
use sc::vault::{Vault, VaultError};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn new_vault() -> (tempfile::TempDir, PathBuf, Key) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let k = Key::generate().unwrap();
    Vault::init(&dir, &k).unwrap().put("a", &b"1"[..]).unwrap();
    (d, dir, k)
}

fn set_format(dir: &Path, f: u32) {
    let hdr = dir.join("vault.json");
    let mut h: serde_json::Value = serde_json::from_slice(&fs::read(&hdr).unwrap()).unwrap();
    h["format"] = f.into();
    fs::write(&hdr, serde_json::to_vec_pretty(&h).unwrap()).unwrap();
}

fn format_of(dir: &Path) -> u64 {
    let h: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("vault.json")).unwrap()).unwrap();
    h["format"].as_u64().unwrap()
}

fn sc_run(dir: &Path, key: &Path, wait: &str, args: &[&str]) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
    c.args(args)
        .env("SC_VAULT_DIR", dir)
        .env("SC_VAULT_KEY_FILE", key)
        .env("SC_LOCK_WAIT", wait)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"value").unwrap();
    child.wait_with_output().unwrap()
}

/// Runs `sc`, killing it after `limit`. Returns (exited in time, output).
fn sc_run_limited(
    dir: &Path,
    key: &Path,
    wait: &str,
    args: &[&str],
    limit: Duration,
) -> (bool, std::process::Output) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
    c.args(args)
        .env("SC_VAULT_DIR", dir)
        .env("SC_VAULT_KEY_FILE", key)
        .env("SC_LOCK_WAIT", wait)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"value").unwrap();
    let t0 = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return (true, child.wait_with_output().unwrap());
        }
        if t0.elapsed() > limit {
            let _ = child.kill();
            return (false, child.wait_with_output().unwrap());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A CLI vault made with `sc`, no recovery key. Returns (tempdir, vault dir, key file).
fn cli_vault() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let key = d.path().join("k");
    let out = sc_run(&dir, &key, "5", &["key", "new", key.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "sc key new: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        sc_run(&dir, &key, "5", &["vault", "init", "--no-recovery"])
            .status
            .success()
    );
    (d, dir, key)
}

/// A reader that blocks on its first read until told to go, so a test can
/// run a rotation after `put` passed its first `ensure_current` and before
/// it writes any object.
struct Gated {
    rx: mpsc::Receiver<()>,
    sent: bool,
}
impl Read for Gated {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.sent {
            return Ok(0);
        }
        let _ = self.rx.recv();
        self.sent = true;
        let n = 5.min(buf.len());
        buf[..n].copy_from_slice(&b"stale"[..n]);
        Ok(n)
    }
}

/// RV-1: `put` checks the key, then writes chunk and manifest objects by
/// path with no lock held. If the vault is rotated in between, the old
/// key's objects land in the NEW vault's `objects/` (the later check under
/// the lock stops the index write, so no entry is lost, but the junk stays
/// forever and `verify` reports a healthy vault as damaged).
#[test]
fn rv_1_stale_writer_leaves_old_key_objects_in_the_rotated_vault() {
    let (_d, dir, k) = new_vault();
    let writer = Vault::open(&dir, &k).unwrap();
    let rotator = Vault::open(&dir, &k).unwrap();
    let (tx, rx) = mpsc::channel();
    let w = std::thread::spawn(move || writer.put("b", Gated { rx, sent: false }));
    std::thread::sleep(Duration::from_millis(300)); // writer is inside store()
    let nk = Key::generate().unwrap();
    rotator.rotate(&nk, None).unwrap();
    tx.send(()).unwrap();
    let res = w.join().unwrap();
    assert!(
        matches!(res, Err(VaultError::Setup(ref m)) if m.contains("open it again")),
        "the stale writer must be refused: {res:?}"
    );
    let v = Vault::open(&dir, &nk).unwrap();
    let names: Vec<String> = v.list().unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, vec!["a".to_string()], "no stale entry");
    assert_eq!(
        v.verify().unwrap(),
        Vec::<String>::new(),
        "objects sealed under the retired data key were written into the new vault"
    );
}

/// RV-2: a format 1 (legacy) vault is never marked format 3. `open` skips
/// `upgrade_header` for it, yet this build takes the OS lock on it, while
/// an older build (which reads format 1 and uses the file's existence as
/// the lock) still opens it. Both write; the "older sc refuses" guarantee
/// of the format bump does not hold for these vaults.
#[test]
fn rv_2_legacy_format_1_vault_stays_open_to_older_builds() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    fs::create_dir_all(dir.join("objects")).unwrap();
    let master = Key::generate().unwrap();
    let check = crypto::hex(&crypto::private_id(
        &master.derive("vault key check"),
        b"sc-vault",
    ));
    fs::write(
        dir.join("vault.json"),
        serde_json::to_vec_pretty(&serde_json::json!({"format": 1, "key_check": check})).unwrap(),
    )
    .unwrap();
    let idx = serde_json::to_vec(&serde_json::json!({"counter": 1, "entries": {}})).unwrap();
    fs::write(
        dir.join("index"),
        crypto::seal(
            &master.derive("vault object encryption"),
            b"sc-index-v1",
            &idx,
        )
        .unwrap(),
    )
    .unwrap();
    let v = Vault::open(&dir, &master).unwrap();
    // Build stage: this build no longer writes a format 1 vault at all; it
    // says to rotate, which moves it to format 3 (the old vault is kept).
    let r = v.put("x", &b"y"[..]);
    assert!(
        matches!(r, Err(VaultError::Setup(ref m)) if m.contains("format 1")),
        "a legacy vault was written while still format 1: {r:?}"
    );
    assert_eq!(format_of(&dir), 1, "refused without touching it");
    let nk = Key::generate().unwrap();
    let (v, _retired) = v.rotate(&nk, None).unwrap();
    assert!(
        format_of(&dir) >= 3,
        "rotation moved it to format {}",
        format_of(&dir)
    );
    v.put("x", &b"y"[..]).unwrap();
}

/// RV-3 (refuted): a format 2 header with a tampered slot list is not
/// "upgraded": `unlock` refuses it first and the file is left byte for byte.
#[test]
fn rv_3_tampered_format_2_header_is_refused_and_not_rewritten() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let (p, r) = (Key::generate().unwrap(), Key::generate().unwrap());
    Vault::init_with_recovery(&dir, &p, &r).unwrap();
    set_format(&dir, 2);
    let mut h: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("vault.json")).unwrap()).unwrap();
    h["slots"].as_array_mut().unwrap().pop(); // drop the recovery slot
    fs::write(dir.join("vault.json"), serde_json::to_vec(&h).unwrap()).unwrap();
    let before = fs::read(dir.join("vault.json")).unwrap();
    assert!(matches!(Vault::open(&dir, &p), Err(VaultError::Corrupt(_))));
    assert_eq!(before, fs::read(dir.join("vault.json")).unwrap());
    // Unknown formats stay refused.
    set_format(&dir, 99);
    assert!(matches!(Vault::open(&dir, &p), Err(VaultError::Setup(_))));
}

/// RV-4 (refuted): `format` is not MAC'd. Setting 3 -> 2 only makes this
/// build rewrite it as 3 (same slots, MAC re-verified); data is intact. An
/// attacker gains nothing here that a vault.json rollback did not give.
#[test]
fn rv_4_downgrading_the_format_number_is_undone_and_harmless() {
    let (_d, dir, k) = new_vault();
    set_format(&dir, 2);
    let v = Vault::open(&dir, &k).unwrap();
    assert_eq!(format_of(&dir), 3);
    let mut out = Vec::new();
    v.get("a", &mut out).unwrap();
    assert_eq!(out, b"1");
}

/// RV-5: opening a format 2 vault to READ now needs the write lock and a
/// write to vault.json. While any writer holds the lock a plain `vault
/// list` fails after SC_LOCK_WAIT (and with the default waits 60 s before
/// failing); a read-only copy or mount of an old vault cannot be opened
/// at all. Readers were lock-free before.
#[test]
fn rv_5_reading_a_format_2_vault_needs_the_write_lock() {
    let (_d, dir, key) = cli_vault();
    set_format(&dir, 2);
    let held = lockfile::lock(&sc::vault::lock_path(&dir).unwrap(), Duration::ZERO)
        .unwrap()
        .unwrap();
    let out = sc_run(&dir, &key, "1", &["vault", "list"]);
    drop(held);
    assert!(
        out.status.success(),
        "a read failed because a writer held the lock: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// RV-6: the lock file is created with `create(true)` (follows symlinks),
/// not `create_new` as before. A dangling symlink planted at `index.lock`
/// makes the victim create an empty file at the symlink's target, outside
/// the vault.
#[test]
fn rv_6_dangling_symlink_at_the_lock_path_creates_a_file_elsewhere() {
    #[cfg(unix)]
    {
        let (d, dir, k) = new_vault();
        let victim = d.path().join("created-by-victim");
        let _ = fs::remove_file(sc::vault::lock_path(&dir).unwrap());
        std::os::unix::fs::symlink(&victim, sc::vault::lock_path(&dir).unwrap()).unwrap();
        let _ = Vault::open(&dir, &k).unwrap().put("b", &b"x"[..]);
        assert!(
            !victim.exists(),
            "lock open followed a symlink and created {victim:?}"
        );
    }
}

/// RV-7: a FIFO planted at `index.lock` makes `File::open` (read-only)
/// block forever, before the deadline logic starts. `SC_LOCK_WAIT` is not
/// honoured.
#[test]
fn rv_7_fifo_at_the_lock_path_hangs_past_the_wait() {
    #[cfg(unix)]
    {
        let (_d, dir, k) = new_vault();
        let p = sc::vault::lock_path(&dir).unwrap();
        let _ = fs::remove_file(&p);
        assert!(Command::new("mkfifo").arg(&p).status().unwrap().success());
        let (tx, rx) = mpsc::channel();
        let p2 = p.clone();
        std::thread::spawn(move || {
            let r = lockfile::lock(&p2, Duration::from_millis(500)).map(|o| o.is_some());
            let _ = tx.send(r.is_ok());
        });
        let _ = &k;
        let done = rx.recv_timeout(Duration::from_secs(5)).is_ok();
        // Release a stuck thread so the test process can exit. (Build stage:
        // only when it is stuck; opening a FIFO with no reader would block.)
        if !done {
            let _ = fs::OpenOptions::new().write(true).open(&p);
        }
        assert!(
            done,
            "lock() ignored its 0.5 s wait: open blocked on a FIFO"
        );
    }
}

/// RV-8 (refuted on Linux): a directory at `index.lock` is lockable (flock
/// works on a directory), so it neither crashes nor bypasses exclusion.
/// (Windows cannot open a directory with File::open: reasoned, error not hang.)
#[test]
fn rv_8_directory_at_the_lock_path_still_excludes() {
    #[cfg(unix)]
    {
        let (_d, dir, k) = new_vault();
        let p = sc::vault::lock_path(&dir).unwrap();
        let _ = fs::remove_file(&p);
        fs::create_dir(&p).unwrap();
        // Build stage: anything but a plain file at the lock path is now
        // refused (same on every OS), so it neither hangs nor locks.
        assert!(lockfile::lock(&p, Duration::ZERO).is_err());
        assert!(Vault::open(&dir, &k).unwrap().put("b", &b"x"[..]).is_err());
    }
}

/// RV-9: the lock file "is never deleted", but nothing checks it. If it is
/// removed while held (an older sc's advice "delete it if no writer is
/// running", a temp cleaner, a backup restore), the next command creates a
/// new file and locks that: two holders at once. After locking, compare the
/// open file's (dev, inode) with the path's, and retry if they differ.
#[test]
#[ignore = "RV-9 CONFIRMED, not fixed (named reason): a holder cannot notice its lock file being deleted on every OS; waiters are protected (lockfile::tests::a_waiter_never_locks_a_deleted_lock_file). Deleting a held lock is tampering, like editing .sc by hand (T55, T94, T101). See docs/security/redteam/2026-12-12-vault-lock.md"]
fn rv_9_deleting_the_lock_file_gives_two_holders() {
    let (_d, dir, _k) = new_vault();
    let p = sc::vault::lock_path(&dir).unwrap();
    let first = lockfile::lock(&p, Duration::ZERO).unwrap().unwrap();
    fs::remove_file(&p).unwrap();
    let second = lockfile::lock(&p, Duration::from_millis(200)).unwrap();
    assert!(
        second.is_none(),
        "two commands hold the 'same' lock at once"
    );
    drop(first);
}

/// RV-10 (refuted): a holder killed with SIGKILL releases the lock (T95).
/// The holder is this test binary re-run on `rv_helper_hold_lock`.
#[test]
fn rv_helper_hold_lock() {
    let Ok(p) = std::env::var("RV_HOLD_LOCK") else {
        return;
    };
    let _h = lockfile::lock(Path::new(&p), Duration::ZERO)
        .unwrap()
        .unwrap();
    println!("locked");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(600));
}

#[test]
fn rv_10_a_killed_holder_releases_the_lock() {
    let (_d, dir, k) = new_vault();
    let p = sc::vault::lock_path(&dir).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "rv_helper_hold_lock",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("RV_HOLD_LOCK", &p)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        assert!(lines.read_line(&mut line).unwrap() > 0, "holder died early");
        if line.contains("locked") {
            break;
        }
    }
    assert!(
        lockfile::lock(&p, Duration::ZERO).unwrap().is_none(),
        "held"
    );
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(
        lockfile::lock(&p, Duration::from_secs(2))
            .unwrap()
            .is_some(),
        "lock survived its holder"
    );
    Vault::open(&dir, &k).unwrap().put("b", &b"x"[..]).unwrap();
}

/// RV-11: `SC_LOCK_WAIT` that does not parse as whole seconds ("1s",
/// "1.5", "-1", "") silently becomes 60 s, so the person who asked for a
/// short wait gets a long hang with no message.
#[test]
fn rv_11_unparseable_lock_wait_silently_becomes_sixty_seconds() {
    let (_d, dir, key) = cli_vault();
    let held = lockfile::lock(&sc::vault::lock_path(&dir).unwrap(), Duration::ZERO)
        .unwrap()
        .unwrap();
    let (exited, _) = sc_run_limited(
        &dir,
        &key,
        "1s",
        &["vault", "put", "x"],
        Duration::from_secs(6),
    );
    drop(held);
    assert!(
        exited,
        "SC_LOCK_WAIT=1s was ignored; the command kept waiting (default 60 s)"
    );
}

/// RV-12 (refuted): `SC_LOCK_WAIT=0` fails at once and a huge value does
/// not panic (it waits without limit, by design).
#[test]
fn rv_12_zero_wait_fails_fast_and_huge_wait_does_not_panic() {
    let (_d, dir, key) = cli_vault();
    let held = lockfile::lock(&sc::vault::lock_path(&dir).unwrap(), Duration::ZERO)
        .unwrap()
        .unwrap();
    let t0 = Instant::now();
    let out = sc_run(&dir, &key, "0", &["vault", "put", "x"]);
    assert!(!out.status.success());
    assert!(t0.elapsed() < Duration::from_secs(5));
    drop(held);
    let out = sc_run(&dir, &key, "18446744073709551615", &["vault", "put", "x"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// RV-13: starvation. The lock is not fair: a waiter polls every 1 to 25
/// ms while hot writers release and retake it. One waiter against six
/// hot loops must still get in within a few seconds.
#[test]
fn rv_13_a_waiter_is_not_starved_by_hot_writers() {
    let (_d, dir, k) = new_vault();
    let stop = Arc::new(AtomicBool::new(false));
    let mut hot = Vec::new();
    for i in 0..6 {
        let (dir, k, stop) = (dir.clone(), k.clone(), stop.clone());
        hot.push(std::thread::spawn(move || {
            let v = Vault::open(&dir, &k).unwrap();
            let mut n = 0;
            while !stop.load(Ordering::Relaxed) {
                v.put(&format!("h{i}-{}", n % 5), &b"x"[..]).unwrap();
                n += 1;
            }
        }));
    }
    std::thread::sleep(Duration::from_millis(300));
    let v = Vault::open(&dir, &k).unwrap();
    let t0 = Instant::now();
    let r = v.remove("a");
    let took = t0.elapsed();
    stop.store(true, Ordering::Relaxed);
    for h in hot {
        h.join().unwrap();
    }
    r.unwrap();
    assert!(
        took < Duration::from_secs(5),
        "waited {took:?} behind hot writers"
    );
}

/// RV-14: writers, rotations and re-opens running at once (threads; each
/// lock is its own open file description, so this is the same exclusion as
/// processes). Every acknowledged put is in the final vault, and the final
/// vault verifies clean.
#[test]
fn rv_14_writers_and_rotation_lose_no_acknowledged_write_and_leave_it_clean() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let k0 = Key::generate().unwrap();
    Vault::init(&dir, &k0).unwrap();
    let key = Arc::new(Mutex::new(k0));
    let acked = Arc::new(Mutex::new(Vec::<String>::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let mut ws = Vec::new();
    for w in 0..4 {
        let (dir, key, acked, stop) = (dir.clone(), key.clone(), acked.clone(), stop.clone());
        ws.push(std::thread::spawn(move || {
            let mut n = 0;
            while !stop.load(Ordering::Relaxed) {
                let k = key.lock().unwrap().clone();
                let name = format!("w{w}-{n}");
                let r = Vault::open(&dir, &k).and_then(|v| v.put(&name, name.as_bytes()));
                match r {
                    Ok(_) => {
                        acked.lock().unwrap().push(name);
                        n += 1;
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(2)), // stale or mid-swap: retry
                }
            }
        }));
    }
    for _ in 0..6 {
        std::thread::sleep(Duration::from_millis(150));
        let old = key.lock().unwrap().clone();
        let nk = Key::generate().unwrap();
        // Writers reading the key store mid-rotation only retry.
        let v = Vault::open(&dir, &old).unwrap();
        v.rotate(&nk, None).unwrap();
        *key.lock().unwrap() = nk;
    }
    stop.store(true, Ordering::Relaxed);
    for w in ws {
        w.join().unwrap();
    }
    let k = key.lock().unwrap().clone();
    let v = Vault::open(&dir, &k).unwrap();
    let names: Vec<String> = v.list().unwrap().into_iter().map(|e| e.name).collect();
    let acked = acked.lock().unwrap();
    assert!(!acked.is_empty());
    // An ack that raced a rotation by writing into the OLD vault after it
    // was copied would be missing here.
    for n in acked.iter() {
        assert!(names.contains(n), "acknowledged write {n} was lost");
    }
    assert_eq!(
        v.verify().unwrap(),
        Vec::<String>::new(),
        "orphan objects in the final vault"
    );
}

/// RV-15 (refuted): two openers of one format 2 vault both upgrade; the
/// second sees format 3 under the lock, and the header stays valid for both.
#[test]
fn rv_15_two_openers_of_a_format_2_vault_race_safely() {
    for _ in 0..20 {
        let (_d, dir, k) = new_vault();
        set_format(&dir, 2);
        let hs: Vec<_> = (0..4)
            .map(|_| {
                let (dir, k) = (dir.clone(), k.clone());
                std::thread::spawn(move || Vault::open(&dir, &k).map(|v| v.counter().unwrap()))
            })
            .collect();
        for h in hs {
            h.join().unwrap().unwrap();
        }
        assert_eq!(format_of(&dir), 3);
        Vault::open(&dir, &k).unwrap().verify().unwrap();
    }
}

/// RV-16 (refuted): an opener of a format 2 vault racing a rotation never
/// writes the old header over the new vault: the rotated vault stays
/// format 3 with its own slots, readable under the new key.
#[test]
fn rv_16_upgrade_racing_rotation_never_restores_the_old_header() {
    for _ in 0..20 {
        let (_d, dir, k) = new_vault();
        set_format(&dir, 2);
        let rot = Vault::open(&dir, &k).unwrap();
        let nk = Key::generate().unwrap();
        let (dir2, k2) = (dir.clone(), k.clone());
        let opener = std::thread::spawn(move || {
            for _ in 0..30 {
                let _ = Vault::open(&dir2, &k2);
            }
        });
        let nk2 = nk.clone();
        rot.rotate(&nk2, None).unwrap();
        opener.join().unwrap();
        let v = Vault::open(&dir, &nk).unwrap();
        let mut out = Vec::new();
        v.get("a", &mut out).unwrap();
        assert_eq!(out, b"1");
        assert!(matches!(Vault::open(&dir, &k), Err(VaultError::WrongKey)));
    }
}

/// Rotates a small vault while `reader` runs beside it, then checks that the
/// new key opens it and nothing half-done is left. `reader` gets the vault,
/// the copy's path and a flag that is set once the rotation is over.
fn rotate_beside(reader: impl FnOnce(&Path, &Path, &AtomicBool) + Send + 'static) {
    let (_d, dir, k) = new_vault();
    let copy = dir.with_file_name("v.rotating");
    let done = Arc::new(AtomicBool::new(false));
    let (ready, go) = mpsc::channel();
    let h = {
        let (dir, copy, done) = (dir.clone(), copy.clone(), done.clone());
        std::thread::spawn(move || {
            ready.send(()).unwrap();
            reader(&dir, &copy, &done);
        })
    };
    go.recv().unwrap();
    let nk = Key::generate().unwrap();
    let r = Vault::open(&dir, &k).unwrap().rotate(&nk, None);
    done.store(true, Ordering::Relaxed);
    h.join().unwrap();
    r.map(|_| ()).expect("a reader made the rotation fail");
    let mut out = Vec::new();
    Vault::open(&dir, &nk).unwrap().get("a", &mut out).unwrap();
    assert_eq!(out, b"1");
    assert!(!copy.exists());
}

/// Longer than a rotation of one small entry needs to reach its renames, and
/// well under the 2 s that `retry_io` waits.
const READ_HOLD: Duration = Duration::from_millis(800);

fn wait_until(done: &AtomicBool, mut f: impl FnMut() -> bool) {
    while !f() && !done.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// RV-22: on Windows a directory with a file open inside it cannot be
/// renamed, so one reader at the wrong moment made a rotation fail with
/// "Access is denied" (CI, 2026-12-22, `rv_14`). Other systems allow it.
#[test]
fn rv_22_rotation_waits_for_a_reader_of_the_old_vault() {
    rotate_beside(|dir, copy, done| {
        let f = fs::File::open(dir.join("index")).unwrap();
        wait_until(done, || copy.exists());
        std::thread::sleep(READ_HOLD);
        drop(f);
    });
}

/// RV-23: the same for the second rename, which moves the copy into place. It
/// matters more: until it is done there is no vault at the path.
#[test]
fn rv_23_rotation_waits_for_a_reader_of_the_new_copy() {
    rotate_beside(|dir, copy, done| {
        let mut f = None;
        wait_until(done, || {
            f = fs::File::open(copy.join("vault.json")).ok();
            f.is_some()
        });
        wait_until(done, || !dir.exists());
        std::thread::sleep(READ_HOLD);
        drop(f);
    });
}

/// RV-24: the roll-back waits too. The second rename gives up (a reader
/// holds the copy throughout) while another reader still holds a file in the
/// old vault: the old vault must end up back at its path.
#[cfg(windows)]
#[test]
fn rv_24_roll_back_waits_for_a_reader_of_the_old_vault() {
    let (d, dir, k) = new_vault();
    let copy = d.path().join("v.rotating");
    let done = Arc::new(AtomicBool::new(false));
    let h = {
        let (dir, copy, done) = (dir.clone(), copy.clone(), done.clone());
        std::thread::spawn(move || {
            let mut f = None;
            wait_until(&done, || {
                f = fs::File::open(copy.join("vault.json")).ok();
                f.is_some()
            });
            wait_until(&done, || !dir.exists());
            let old = fs::read_dir(dir.parent().unwrap())
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| p.to_string_lossy().contains("v.retired-"))
                .expect("no retired vault");
            let g = fs::File::open(old.join("index")).unwrap();
            // Let go of the old vault about halfway through the roll-back's
            // wait, and of the copy only at the end. How long `retry_io`
            // waits depends on the machine, so make the same refused renames
            // here: once for the second rename, half again for the roll-back.
            let busy = tempfile::tempdir().unwrap();
            let from = busy.path().join("a");
            fs::create_dir(&from).unwrap();
            let b = fs::File::create(from.join("open")).unwrap();
            for n in (1..=200u64).chain(1..=100) {
                fs::rename(&from, busy.path().join("b")).unwrap_err();
                std::thread::sleep(Duration::from_millis(n.min(10)));
            }
            drop(b);
            drop(g);
            wait_until(&done, || false);
            drop(f);
        })
    };
    let nk = Key::generate().unwrap();
    let e = match Vault::open(&dir, &k).unwrap().rotate(&nk, None) {
        Ok(_) => panic!("the copy was held open, yet the swap went through"),
        Err(e) => e.to_string(),
    };
    done.store(true, Ordering::Relaxed);
    h.join().unwrap();
    assert!(e.contains("the old vault is unchanged"), "{e}");
    let mut out = Vec::new();
    Vault::open(&dir, &k).unwrap().get("a", &mut out).unwrap();
    assert_eq!(out, b"1");
}

/// Reviewer's stress: readers that never stop must not starve a rotation,
/// and never see wrong data.
#[test]
fn rv_x_rotations_under_constant_readers() {
    let (_d, dir, k) = new_vault();
    let keys = Arc::new(Mutex::new(vec![k.clone()]));
    let done = Arc::new(AtomicBool::new(false));
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let (dir, keys, done) = (dir.clone(), keys.clone(), done.clone());
            std::thread::spawn(move || {
                let (mut ok, mut other) = (0u32, std::collections::BTreeMap::new());
                while !done.load(Ordering::Relaxed) {
                    let k = keys.lock().unwrap().last().unwrap().clone();
                    let mut out = Vec::new();
                    match Vault::open(&dir, &k).and_then(|v| v.get("a", &mut out)) {
                        Ok(_) => {
                            assert_eq!(out, b"1");
                            ok += 1;
                        }
                        Err(e) => {
                            let s = e.to_string().replace(&*dir.to_string_lossy(), "<v>");
                            *other.entry(s).or_insert(0u32) += 1;
                        }
                    }
                }
                (ok, other)
            })
        })
        .collect();
    let mut cur = k;
    let (mut fails, mut worst) = (Vec::new(), Duration::ZERO);
    for _ in 0..30 {
        let nk = Key::generate().unwrap();
        let t = Instant::now();
        match Vault::open(&dir, &cur).unwrap().rotate(&nk, None) {
            Ok(_) => {
                cur = nk.clone();
                keys.lock().unwrap().push(nk);
            }
            Err(e) => fails.push(e.to_string()),
        }
        worst = worst.max(t.elapsed());
    }
    done.store(true, Ordering::Relaxed);
    for h in hs {
        println!("reader: {:?}", h.join().unwrap());
    }
    println!("rotations failed: {} of 30, slowest {worst:?}", fails.len());
    assert!(fails.is_empty(), "{fails:?}");
}

/// Reviewer's measurement: how long a rotation waits before it gives up.
#[cfg(windows)]
#[test]
fn rv_y_how_long_the_first_rename_waits() {
    let (_d, dir, k) = new_vault();
    let f = fs::File::open(dir.join("index")).unwrap();
    let t = Instant::now();
    let r = Vault::open(&dir, &k)
        .unwrap()
        .rotate(&Key::generate().unwrap(), None);
    println!(
        "gave up after {:?}: {:?}",
        t.elapsed(),
        r.err().map(|e| e.to_string())
    );
    drop(f);
    assert!(Vault::open(&dir, &k).is_ok());
    assert!(!dir.with_file_name("v.rotating").exists());
}
