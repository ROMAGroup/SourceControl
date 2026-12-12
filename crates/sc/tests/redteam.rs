//! Red-team suite: attacks on the vault, policy and parsers that must fail
//! safely. Each test names the threat it covers in docs/security/threat-model.md
//! (T-ids). Run with `cargo xtask redteam`. Add a test here for every attack
//! a red-team pass finds, before fixing it.

use sc::crypto::Key;
use sc::policy::{Class, Policy, Verdict, check_file};
use sc::vault::{CHUNK_SIZE, Vault, VaultError};
use std::fs;
use std::path::{Path, PathBuf};

fn files(p: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(p).unwrap() {
        let e = e.unwrap().path();
        if e.is_dir() {
            out.extend(files(&e))
        } else {
            out.push(e)
        }
    }
    out.sort();
    out
}

fn objects(v: &Path) -> Vec<PathBuf> {
    files(&v.join("objects"))
}

fn vault_with(data: &[u8]) -> (tempfile::TempDir, PathBuf, Key) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let k = Key::generate().unwrap();
    Vault::init(&dir, &k).unwrap().put("e", data).unwrap();
    (d, dir, k)
}

fn get(dir: &Path, k: &Key) -> Result<Vec<u8>, VaultError> {
    let mut out = Vec::new();
    Vault::open(dir, k)?.get("e", &mut out)?;
    Ok(out)
}

/// T1: a server flips bits in stored ciphertext.
#[test]
fn t1_every_tampered_byte_is_detected() {
    let (_d, dir, k) = vault_with(b"secret level layout");
    for obj in objects(&dir) {
        let orig = fs::read(&obj).unwrap();
        for i in (0..orig.len()).step_by(7) {
            let mut t = orig.clone();
            t[i] ^= 0x80;
            fs::write(&obj, &t).unwrap();
            assert!(
                matches!(get(&dir, &k), Err(VaultError::Corrupt(_))),
                "byte {i} of {}",
                obj.display()
            );
        }
        fs::write(&obj, &orig).unwrap();
    }
    assert_eq!(get(&dir, &k).unwrap(), b"secret level layout");
}

/// T2: a server swaps, truncates or replays objects.
#[test]
fn t2_swapped_or_truncated_objects_are_detected() {
    let data: Vec<u8> = (0..CHUNK_SIZE * 2 + 5).map(|i| (i % 253) as u8).collect();
    let (_d, dir, k) = vault_with(&data);
    let objs = objects(&dir);
    assert!(objs.len() >= 4, "3 chunks + manifest");
    let (a, b) = (fs::read(&objs[0]).unwrap(), fs::read(&objs[1]).unwrap());
    fs::write(&objs[0], &b).unwrap();
    fs::write(&objs[1], &a).unwrap();
    assert!(matches!(get(&dir, &k), Err(VaultError::Corrupt(_))));
    fs::write(&objs[0], &a).unwrap();
    fs::write(&objs[1], &b).unwrap();
    fs::write(&objs[0], &a[..a.len() / 2]).unwrap();
    assert!(matches!(get(&dir, &k), Err(VaultError::Corrupt(_))));
    fs::write(&objs[0], &a).unwrap();
    assert_eq!(get(&dir, &k).unwrap(), data);
}

/// T3: a server sends a huge object to exhaust client memory.
#[test]
fn t3_oversized_object_is_refused_without_reading_it_all() {
    let data = vec![1u8; 10];
    let (_d, dir, k) = vault_with(&data);
    // The smaller object is the data chunk; the manifest is larger JSON.
    let mut objs = objects(&dir);
    objs.sort_by_key(|p| fs::metadata(p).unwrap().len());
    fs::write(&objs[0], vec![0u8; CHUNK_SIZE + 4096]).unwrap();
    assert!(matches!(get(&dir, &k), Err(VaultError::Corrupt(_))));
}

/// T4: the wrong key, or a doctored header, never opens a vault.
#[test]
fn t4_wrong_key_and_forged_header() {
    let (_d, dir, _k) = vault_with(b"x");
    let other = Key::generate().unwrap();
    assert!(matches!(
        Vault::open(&dir, &other),
        Err(VaultError::WrongKey)
    ));
    // An attacker who rewrites vault.json for their own key still cannot read
    // objects sealed under the real one.
    let attacker = Key::generate().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    Vault::init(&tmp.path().join("a"), &attacker).unwrap();
    fs::copy(tmp.path().join("a/vault.json"), dir.join("vault.json")).unwrap();
    let v = Vault::open(&dir, &attacker).unwrap();
    assert!(v.get("e", Vec::new()).is_err());
}

/// T5: a server rolls the index back to an older version. The counter
/// drops, and a handle that saw the higher one refuses the older index.
#[test]
fn t5_index_rollback_is_visible_through_the_counter() {
    let (_d, dir, k) = vault_with(b"v1");
    let v = Vault::open(&dir, &k).unwrap();
    let old_index = fs::read(dir.join("index")).unwrap();
    let seen = v.put("e", &b"v2"[..]).unwrap();
    fs::write(dir.join("index"), old_index).unwrap();
    let fresh = Vault::open(&dir, &k).unwrap();
    assert!(
        fresh.counter().unwrap() < seen,
        "rollback must lower the counter"
    );
    assert!(
        rolled_back(v.counter()),
        "the handle that saw it must refuse"
    );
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

fn rolled_back<T>(r: Result<T, VaultError>) -> bool {
    matches!(r, Err(VaultError::RolledBack { .. }))
}

/// T5: a client that remembers counters catches a rolled-back index in a
/// later session, including the index from just before its own last write.
#[test]
fn t5_rollback_is_caught_across_sessions() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("client").join("seen");
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    let before_last_write = fs::read(dir.join("index")).unwrap();
    v.put("e", &b"v2"[..]).unwrap();
    drop(v);
    fs::write(dir.join("index"), &before_last_write).unwrap();
    // A fresh handle in a new session: only the file remembers.
    let r = Vault::open(&dir, &k).unwrap().remember_in(&seen);
    assert!(
        rolled_back(r),
        "the index from before the last write passed"
    );
    // Without the file nothing is remembered, as before.
    assert!(Vault::open(&dir, &k).unwrap().counter().is_ok());
}

/// T5: the whole vault directory swapped for an older copy (header, index
/// and objects together) is caught too: the id comes from the data key,
/// which the copy shares.
#[test]
fn t5_whole_vault_rollback_is_caught() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let old = d.path().join("old-copy");
    copy_tree(&dir, &old);
    let v = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    v.put("e", &b"v2"[..]).unwrap();
    v.put("f", &b"new"[..]).unwrap();
    drop(v);
    fs::remove_dir_all(&dir).unwrap();
    copy_tree(&old, &dir);
    let r = Vault::open(&dir, &k).unwrap().remember_in(&seen);
    assert!(rolled_back(r));
}

/// T5: a handle with no file still catches a rollback between its own
/// reads, and refuses to write over it.
#[test]
fn t5_one_handle_catches_rollback_between_reads() {
    let (_d, dir, k) = vault_with(b"v1");
    let v = Vault::open(&dir, &k).unwrap();
    let old = fs::read(dir.join("index")).unwrap();
    v.put("e", &b"v2"[..]).unwrap();
    fs::write(dir.join("index"), old).unwrap();
    assert!(rolled_back(v.get("e", Vec::new())));
    assert!(rolled_back(v.put("g", &b"x"[..])), "wrote over a rollback");
    assert!(rolled_back(v.list()));
}

/// T5: legitimate use raises no alarm: two clients sharing one counter
/// file and writing in turn, many threads reading while others write, a
/// rotation, and a second vault tracked in the same file.
#[test]
fn t5_no_false_alarm_for_concurrent_writers_or_rotation() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let a = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    let b = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
    std::thread::scope(|s| {
        for w in [&a, &b] {
            s.spawn(move || {
                for i in 0..20 {
                    w.put(&format!("k{i}"), &b"x"[..]).unwrap();
                }
            });
        }
        for _ in 0..4 {
            s.spawn(|| {
                let r = Vault::open(&dir, &k).unwrap().remember_in(&seen).unwrap();
                for _ in 0..40 {
                    r.list().unwrap();
                    r.get("e", Vec::new()).unwrap();
                }
            });
        }
    });
    let (other_d, other, ok) = vault_with(b"o");
    let o = Vault::open(&other, &ok)
        .unwrap()
        .remember_in(&seen)
        .unwrap();
    o.put("e", &b"o2"[..]).unwrap();
    drop(other_d);
    let (nk, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    let (rotated, _) = a.rotate(&nk, Some(&nr)).unwrap();
    rotated.put("after", &b"y"[..]).unwrap();
    let again = Vault::open(&dir, &nk).unwrap().remember_in(&seen).unwrap();
    assert_eq!(again.list().unwrap().len(), 22);
}

/// T5: through the CLI. The counter file sits next to the key file by
/// default, so a rolled-back vault is refused on the next command.
#[cfg(unix)]
#[test]
fn t5_cli_refuses_a_rolled_back_vault() {
    let d = tempfile::tempdir().unwrap();
    let (vd, kf) = cli_vault(d.path(), b"secret");
    let env = [
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ];
    let old = fs::read(vd.join("index")).unwrap();
    let put = sc_cmd(&env)
        .args(["vault", "put", "s"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert!(put.status.success());
    assert!(d.path().join("vault.key.seen").is_file());
    fs::write(vd.join("index"), old).unwrap();
    let out = sc_cmd(&env).args(["vault", "get", "s"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("went back in time"), "{err}");
    assert!(
        err.contains("vault.key.seen"),
        "names the file to edit: {err}"
    );
}

/// T6: entry names that look like paths never touch the file system.
#[test]
fn t6_path_like_names_stay_inside_the_vault() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let k = Key::generate().unwrap();
    let v = Vault::init(&dir, &k).unwrap();
    for name in [
        "../../escape",
        "/etc/passwd",
        "..\\..\\win",
        "objects/aa/bb",
    ] {
        v.put(name, &b"x"[..]).unwrap();
    }
    assert!(!d.path().join("escape").exists());
    // Everything is inside the vault, except its lock, which sits next to
    // it under a fixed name that no entry name changes (format 3, RV-17).
    let lock = d.path().join("v.lock");
    let all = files(d.path());
    assert!(
        all.iter().all(|p| p.starts_with(&dir) || *p == lock),
        "{all:?}"
    );
    assert_eq!(v.list().unwrap().len(), 4);
}

/// T7: a policy file tries to publish keys and env files.
#[test]
fn t7_policy_cannot_publish_hard_never_paths() {
    let p =
        Policy::parse("public **\npublic .env\npublic **/*.pem\npublic secrets/id_rsa\n").unwrap();
    for path in [
        ".env",
        "a/b/.env.production",
        "certs/server.pem",
        "secrets/id_rsa",
        "x/.ENV",
    ] {
        assert_eq!(p.classify(path), Class::Never, "{path}");
    }
}

/// T8: a public file hides a secret in ways the scanner should still catch.
#[test]
fn t8_secret_shapes_in_public_files_block() {
    let p = Policy::parse("public **").unwrap();
    let tok = format!("gh{}_{}", "p", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2Yz");
    let cases = [
        format!("const T: &str = \"{tok}\";"),
        format!("// leaked: {tok}"),
        format!("{{\"token\":\"{tok}\"}}"),
        format!("x\r\n{tok}\r\n"),
    ];
    for c in cases {
        assert_eq!(
            check_file(&p, "a.rs", Some(c.as_bytes())).verdict,
            Verdict::Block,
            "{c:?}"
        );
    }
}

/// T9: unknown or malformed policy lines fail closed (error), not open.
#[test]
fn t9_bad_policy_is_an_error() {
    assert!(Policy::parse("pubic **").is_err());
    assert!(Policy::parse("public [").is_err());
}

// ---------------------------------------------------------------------------
// Red-team pass 2026-12-02. Report: docs/security/redteam/2026-12-02-initial.md
// A test that FAILS demonstrates a CONFIRMED finding. A test that passes is a
// regression test for an attack that was tried and REFUTED.
// Every fake credential is assembled at run time so this file does not look
// like it holds secrets to scanners (including our own).
// ---------------------------------------------------------------------------

use sc::policy::{check_tree, summarize};
use sc::scan::{self, Severity};

/// Deterministic fake token body of `n` characters from `alphabet`.
fn fake_body(n: usize, seed: u64, alphabet: &[u8]) -> String {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            alphabet[(x % alphabet.len() as u64) as usize] as char
        })
        .collect()
}

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn chunk_objects(dir: &Path) -> Vec<PathBuf> {
    // Sealed chunk of a short entry: the smallest object (the manifest is JSON).
    let mut objs = objects(dir);
    objs.sort_by_key(|p| fs::metadata(p).unwrap().len());
    objs
}

/// RT-1: `verify` only looks at files that exist; it never checks that the
/// objects the index points to are present. A server that deletes objects
/// gets "all objects verified".
#[test]
fn rt_verify_misses_deleted_objects() {
    let (_d, dir, k) = vault_with(b"level 3 boss layout");
    let chunk = chunk_objects(&dir).remove(0);
    fs::remove_file(&chunk).unwrap();
    assert!(get(&dir, &k).is_err(), "entry is now unreadable");
    let bad = Vault::open(&dir, &k).unwrap().verify().unwrap();
    assert!(
        !bad.is_empty(),
        "verify reported a clean vault although an indexed object is missing"
    );
}

/// RT-2: `verify` skips a shard directory that is a symlink (file_type does
/// not follow links) while `get` reads through it, so corruption behind a
/// symlinked shard is invisible to verify.
#[cfg(unix)]
#[test]
fn rt_verify_skips_symlinked_shard() {
    let (d, dir, k) = vault_with(b"level 4 boss layout");
    let chunk = chunk_objects(&dir).remove(0);
    let shard = chunk.parent().unwrap().to_path_buf();
    let elsewhere = d.path().join("elsewhere");
    fs::rename(&shard, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &shard).unwrap();
    let moved = elsewhere.join(chunk.file_name().unwrap());
    let mut bytes = fs::read(&moved).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&moved, &bytes).unwrap();
    assert!(matches!(get(&dir, &k), Err(VaultError::Corrupt(_))));
    let bad = Vault::open(&dir, &k).unwrap().verify().unwrap();
    assert!(
        !bad.is_empty(),
        "verify reported a clean vault although an object behind a symlinked shard is corrupt"
    );
}

/// RT-3: `put` deduplicates on `path.exists()` without checking the existing
/// object. If the server (or disk) corrupted a chunk, storing the same
/// content again reports success but the new entry is unreadable.
#[test]
fn rt_put_dedup_trusts_corrupt_existing_object() {
    let data = b"unreleased character sheet v7";
    let (_d, dir, k) = vault_with(data);
    for obj in objects(&dir) {
        let mut b = fs::read(&obj).unwrap();
        b[30] ^= 0x40;
        fs::write(&obj, &b).unwrap();
    }
    let v = Vault::open(&dir, &k).unwrap();
    v.put("again", &data[..])
        .expect("put reports success after re-storing the same content");
    let mut out = Vec::new();
    let r = v.get("again", &mut out);
    assert!(
        r.is_ok(),
        "put returned Ok but the entry it wrote cannot be read back: {r:?}"
    );
}

/// RT-4: data-placement.md says the server sees "sizes rounded to chunks".
/// Chunks are not padded: a sealed object is exactly plaintext + 41 bytes,
/// so the server learns the exact length of every private file and secret.
#[test]
fn rt_object_size_reveals_exact_plaintext_length() {
    let secret = fake_body(23, 4, ALNUM);
    let (_d, dir, _k) = vault_with(secret.as_bytes());
    let sizes: Vec<u64> = objects(&dir)
        .iter()
        .map(|p| fs::metadata(p).unwrap().len())
        .collect();
    let exact = (secret.len() + sc::crypto::SEAL_OVERHEAD) as u64;
    assert!(
        !sizes.contains(&exact),
        "an object of exactly {exact} bytes reveals the {}-byte secret length",
        secret.len()
    );
}

/// RT-5 (refuted): oversized vault.json is refused without reading it all.
#[test]
fn rt_oversized_vault_json_is_refused() {
    let (_d, dir, k) = vault_with(b"x");
    let mut big = b"{\"format\":1,\"key_check\":\"".to_vec();
    big.extend(std::iter::repeat_n(b'a', 8 << 20));
    big.extend_from_slice(b"\"}");
    fs::write(dir.join("vault.json"), &big).unwrap();
    assert!(matches!(Vault::open(&dir, &k), Err(VaultError::Corrupt(_))));
}

/// RT-6 (refuted): many writers in parallel. Every write that returns Ok is
/// in the final index, never a lost update. (Since format 3 writers wait for
/// the lock, so all of them succeed; `Locked` only after `SC_LOCK_WAIT`.)
#[test]
fn rt_parallel_writers_never_lose_acknowledged_writes() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let k = Key::generate().unwrap();
    Vault::init(&dir, &k).unwrap();
    let ok: Vec<String> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..16)
            .map(|i| {
                let (dir, k) = (dir.clone(), k.clone());
                s.spawn(move || {
                    let v = Vault::open(&dir, &k).unwrap();
                    let name = format!("w{i}");
                    for _ in 0..2000 {
                        match v.put(&name, &b"data"[..]) {
                            Ok(_) => return Some(name),
                            Err(VaultError::Locked(_)) => std::thread::yield_now(),
                            Err(e) => panic!("{e}"),
                        }
                    }
                    None
                })
            })
            .collect();
        hs.into_iter().filter_map(|h| h.join().unwrap()).collect()
    });
    let v = Vault::open(&dir, &k).unwrap();
    let names: Vec<String> = v.list().unwrap().into_iter().map(|e| e.name).collect();
    for n in &ok {
        assert!(names.contains(n), "acknowledged write {n} was lost");
    }
    assert_eq!(v.counter().unwrap(), ok.len() as u64);
    assert_eq!(ok.len(), 16, "every writer waits its turn and succeeds");
}

/// RT-7: entry names may contain bidi overrides and other invisible format
/// characters (only Cc controls are refused), so `sc vault list` can show a
/// name that reads differently from what it is.
#[test]
fn rt_vault_names_reject_bidi_and_invisible_characters() {
    let d = tempfile::tempdir().unwrap();
    let v = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
    for name in ["prod\u{202E}gnits", "api\u{200B}key"] {
        assert!(
            matches!(v.put(name, &b"x"[..]), Err(VaultError::BadName)),
            "{name:?} was accepted"
        );
    }
}

/// RT-8: user rules are case-sensitive while the filesystem on macOS and
/// Windows is not. `private Design/**` does not cover `design/plot.md`, so
/// the file falls through to `public **`.
#[test]
fn rt_user_glob_case_mismatch_publishes_private_file() {
    let p = Policy::parse("public **\nprivate Design/**\n").unwrap();
    assert_eq!(p.classify("design/plot.md"), Class::Private);
}

/// RT-9: a rule written in NFC does not match the NFD name macOS (HFS+)
/// reports, so the file falls through to `public **`.
#[test]
fn rt_user_glob_unicode_normalisation_publishes_private_file() {
    let p = Policy::parse("public **\nprivate caf\u{e9}/**\n").unwrap();
    assert_eq!(p.classify("cafe\u{301}/menu.md"), Class::Private);
}

/// RT-10: gitignore-style rules silently match nothing: `design/` and
/// `/design/**` never match the relative paths `classify` receives. The
/// rule fails open to the earlier `public **`.
#[test]
fn rt_gitignore_style_directory_rules_fail_open() {
    for rule in ["private design/", "private /design/**"] {
        let p = Policy::parse(&format!("public **\n{rule}\n")).unwrap();
        assert_eq!(p.classify("design/plot.md"), Class::Private, "{rule}");
    }
}

/// RT-11: `*` in user globs crosses `/` (globset default), so
/// `public docs/*.md` also publishes `docs/internal/plan.md`.
#[test]
fn rt_star_in_user_glob_crosses_directories() {
    let p = Policy::parse("private **\npublic docs/*.md\n").unwrap();
    assert_eq!(p.classify("docs/README.md"), Class::Public);
    assert_eq!(p.classify("docs/internal/plan.md"), Class::Private);
}

/// RT-12: the built-in never-list misses common credential files.
#[test]
fn rt_hard_never_misses_common_credential_files() {
    let p = Policy::parse("public **").unwrap();
    for path in [
        "deploy/prod.env",
        ".envrc",
        ".netrc",
        ".git-credentials",
        ".aws/credentials",
        ".npmrc",
        "keys/server.ppk",
    ] {
        assert_eq!(p.classify(path), Class::Never, "{path}");
    }
}

/// RT-13: a copy of the vault key file under a name not on the never-list
/// (here `config/sc-vault-key`) passes the check as "public, no secrets
/// found": 64 hex characters match no scanner rule.
#[test]
fn rt_vault_key_contents_in_public_file_pass_check() {
    let d = tempfile::tempdir().unwrap();
    let key_path = d.path().join("k");
    sc::config::write_new_key(&key_path).unwrap();
    let key_text = fs::read(&key_path).unwrap();
    let p = Policy::parse("public **").unwrap();
    let r = check_file(&p, "config/sc-vault-key", Some(&key_text));
    assert_ne!(
        r.verdict,
        Verdict::Ok,
        "vault master key would be published: {}",
        r.reason
    );
}

/// RT-14: `\b` before keywords means `DB_PASSWORD=...`, `POSTGRES_PASSWORD:`
/// and `AWS_SECRET_ACCESS_KEY=...` (the usual env/compose shape) never match
/// the assigned-secret rule, and an AWS secret key has no shape rule.
#[test]
fn rt_scanner_misses_prefixed_secret_names() {
    let p = Policy::parse("public **").unwrap();
    let pw = format!("{}{}", "k9#Fq2!z", "Lp0@xW7v");
    let aws = fake_body(
        40,
        9,
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    );
    let cases = [
        format!("DB_{}={pw}", "PASSWORD"),
        format!("    POSTGRES_{}: \"{pw}\"", "PASSWORD"),
        format!("AWS_{}_ACCESS_KEY={aws}", "SECRET"),
    ];
    for c in cases {
        assert_eq!(
            check_file(&p, "docker-compose.yml", Some(c.as_bytes())).verdict,
            Verdict::Block,
            "{c:?}"
        );
    }
}

/// RT-15: the fixed 3.5 bits/char entropy floor is above what most random
/// 12-13 character passwords reach (a single repeated character drops a
/// 12-char value to ~3.42), so they are not reported.
#[test]
fn rt_scanner_misses_short_random_passwords() {
    let line = format!("password = \"{}{}\"", "k9Fq2zLp", "0xWk");
    let f = scan::scan_text(&line);
    assert!(
        f.iter().any(|f| f.severity == Severity::Block),
        "12-char random password not detected"
    );
}

/// RT-16: one NUL byte in the first 8 KiB turns a text file into "binary",
/// which is only checked for PEM keys: a known token shape gets Review, not
/// Block, and `sc check` without `--strict` exits 0.
#[test]
fn rt_nul_byte_downgrades_known_secret_from_block_to_review() {
    let p = Policy::parse("public **").unwrap();
    let tok = format!(
        "AKIA{}",
        fake_body(16, 3, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0234567")
    );
    let data = format!("\0\naws_key_id = {tok}\n");
    assert_eq!(
        check_file(&p, "notes.txt", Some(data.as_bytes())).verdict,
        Verdict::Block
    );
}

/// RT-17: server details other than IPv4 are never flagged (IPv6 here; a
/// unique-local address, not a real host).
#[test]
fn rt_scanner_ignores_ipv6_server_addresses() {
    let line = format!("server = \"[{}:3456:789a::10]:7000\"", "fd12");
    assert!(
        !scan::scan_text(&line).is_empty(),
        "IPv6 server address not flagged"
    );
}

/// RT-18: directories named `target` or `node_modules` are skipped at any
/// depth, so `sc check` never scans or counts files under e.g.
/// `docs/target/`. A secret there is reported nowhere.
#[test]
fn rt_check_skips_nested_target_dirs() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    fs::create_dir_all(root.join("docs/target")).unwrap();
    let tok = format!(
        "AKIA{}",
        fake_body(16, 5, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0234567")
    );
    fs::write(root.join("docs/target/audience.md"), format!("key {tok}\n")).unwrap();
    let pol = Policy::load(root).unwrap();
    let s = summarize(&check_tree(root, &pol).unwrap());
    assert!(
        s.blocked >= 1,
        "secret under docs/target/ was not checked: {s:?}"
    );
}

/// RT-19 (refuted): a symlink in a public area is not followed; it is
/// reported for review rather than passed as OK.
#[cfg(unix)]
#[test]
fn rt_check_reports_symlink_for_review() {
    let d = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let tok = format!(
        "AKIA{}",
        fake_body(16, 6, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0234567")
    );
    fs::write(outside.path().join("creds"), tok).unwrap();
    fs::write(d.path().join(".sc-visibility"), "public **\n").unwrap();
    std::os::unix::fs::symlink(outside.path().join("creds"), d.path().join("notes.txt")).unwrap();
    let pol = Policy::load(d.path()).unwrap();
    let r = check_tree(d.path(), &pol).unwrap();
    let n = r.iter().find(|r| r.path == "notes.txt").unwrap();
    assert_eq!(n.verdict, Verdict::Review);
}

/// RT-20: the report escapes markup but leaves bidi overrides, so a file
/// name can display as something else in the report (`.env` look-alike
/// rows, reversed extensions).
#[test]
fn rt_report_neutralises_bidi_overrides_in_paths() {
    let p = Policy::parse("public **").unwrap();
    let r = vec![check_file(&p, "docs/read\u{202E}dm.vne", Some(b"x"))];
    let html = sc::report::render("t", &r, &summarize(&r));
    assert!(!html.contains('\u{202E}'), "raw RLO in report");
}

/// RT-21 (refuted): HTML injection through the report title and paths.
#[test]
fn rt_report_escapes_title_and_attribute_breakouts() {
    let p = Policy::parse("public **").unwrap();
    let r = vec![check_file(
        &p,
        "a\" onmouseover=\"alert(1)<img src=x onerror=alert(1)>",
        Some(b"x"),
    )];
    let html = sc::report::render("</title><script>alert(1)</script>", &r, &summarize(&r));
    assert!(!html.contains("<img"));
    assert!(!html.contains("</title><script>"));
    assert!(!html.contains("\" onmouseover"));
    assert_eq!(html.matches("<script").count(), 1, "only the pinned script");
}

/// RT-22: `unhex` accepts a `+` sign (from_str_radix allows it), so "+f"
/// parses as 0x0f. Key files and object ids are parsed leniently.
#[test]
fn rt_unhex_rejects_sign_characters() {
    assert!(sc::crypto::unhex("+f").is_none());
    assert!(sc::crypto::unhex(&"+a".repeat(32)).is_none());
}

/// RT-23: `Decoder` doc says it buffers at most one header plus one maximum
/// payload, but `feed` appends without limit.
#[test]
fn rt_decoder_buffer_is_bounded() {
    use sc::packet::{Decoder, HEADER_LEN, MAX_PAYLOAD};
    let mut d = Decoder::new();
    assert!(d.feed(&vec![0x53; 3 * MAX_PAYLOAD]).is_err());
    assert!(
        d.pending() <= HEADER_LEN + MAX_PAYLOAD,
        "decoder holds {} bytes",
        d.pending()
    );
}

// Only the unix-only CLI tests use it; without this, clippy fails on Windows.
#[cfg(unix)]
fn sc_cmd(env: &[(&str, &Path)]) -> std::process::Command {
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sc"));
    for (k, v) in env {
        c.env(k, v);
    }
    c
}

/// Sets up a vault through the CLI holding `secret` under "s".
#[cfg(unix)]
fn cli_vault(d: &Path, secret: &[u8]) -> (PathBuf, PathBuf) {
    let (vd, kf) = (d.join("vault"), d.join("vault.key"));
    let env = [
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ];
    assert!(
        sc_cmd(&env)
            .args(["key", "new"])
            .arg(&kf)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        sc_cmd(&env)
            .args(["vault", "init", "--recovery-out"])
            .arg(d.join("recovery.key"))
            .status()
            .unwrap()
            .success()
    );
    let src = d.join("src");
    fs::write(&src, secret).unwrap();
    assert!(
        sc_cmd(&env)
            .args(["vault", "put", "s"])
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    fs::remove_file(&src).unwrap();
    (vd, kf)
}

/// RT-24: `sc vault get --out FILE` sets 0600 only when it creates the file.
/// An existing world-readable file keeps its mode, so the decrypted secret
/// becomes readable by every local user.
#[cfg(unix)]
#[test]
fn rt_cli_get_out_keeps_existing_world_readable_mode() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let secret = fake_body(32, 11, ALNUM);
    let (vd, kf) = cli_vault(d.path(), secret.as_bytes());
    let out = d.path().join("out.txt");
    fs::write(&out, b"old").unwrap();
    fs::set_permissions(&out, fs::Permissions::from_mode(0o644)).unwrap();
    let env = [
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ];
    assert!(
        sc_cmd(&env)
            .args(["vault", "get", "s", "--out"])
            .arg(&out)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(fs::read(&out).unwrap(), secret.as_bytes());
    let mode = fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode & 0o077,
        0,
        "plaintext secret written with mode {mode:o}"
    );
}

/// RT-25: `sc vault get --out PATH` follows a symlink at PATH and truncates
/// and overwrites its target.
#[cfg(unix)]
#[test]
fn rt_cli_get_out_follows_symlink() {
    let d = tempfile::tempdir().unwrap();
    let secret = fake_body(32, 12, ALNUM);
    let (vd, kf) = cli_vault(d.path(), secret.as_bytes());
    let victim = d.path().join("victim.txt");
    fs::write(&victim, b"precious").unwrap();
    let out = d.path().join("out.txt");
    std::os::unix::fs::symlink(&victim, &out).unwrap();
    let env = [
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ];
    let _ = sc_cmd(&env)
        .args(["vault", "get", "s", "--out"])
        .arg(&out)
        .status()
        .unwrap();
    assert_eq!(
        fs::read(&victim).unwrap(),
        b"precious",
        "symlink target was overwritten with the decrypted secret"
    );
}

/// RT-26 (refuted for EKU-restricted certs): an agent certificate from the
/// shared CA that names the server host but carries only the clientAuth EKU
/// cannot impersonate the server.
#[tokio::test]
async fn rt_client_auth_cert_cannot_act_as_server() {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use sc::transport;
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
    let ca_der = ca.as_ref().der().clone();
    let kp = KeyPair::generate().unwrap();
    let mut lp = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    lp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = lp.signed_by(&kp, &ca).unwrap();
    let scfg = transport::server_config(
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
        None,
    )
    .unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let _ = transport::accept(tcp, scfg).await;
    });
    let ccfg = transport::client_config(transport::roots(&[ca_der]).unwrap(), None).unwrap();
    assert!(transport::connect(&addr, "localhost", ccfg).await.is_err());
}

// ---------------------------------------------------------------------------
// Key recovery (docs/security/research/key-recovery.md), threats T30-T33.
// ---------------------------------------------------------------------------

fn recoverable() -> (tempfile::TempDir, PathBuf, Key, Key) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let (p, r) = (Key::generate().unwrap(), Key::generate().unwrap());
    Vault::init_with_recovery(&dir, &p, &r)
        .unwrap()
        .put("e", &b"plot twist"[..])
        .unwrap();
    (d, dir, p, r)
}

/// T30: after recovery, the lost (possibly found-by-someone-else) old key no
/// longer opens the vault, and the data is intact under the new key.
#[test]
fn t30_recover_revokes_old_primary() {
    use sc::vault::Slot;
    let (_d, dir, old, rec) = recoverable();
    let v = Vault::open(&dir, &rec).unwrap();
    assert_eq!(v.opened_with(), Slot::Recovery);
    let new = Key::generate().unwrap();
    v.set_key(Slot::Primary, &new).unwrap();
    assert!(matches!(Vault::open(&dir, &old), Err(VaultError::WrongKey)));
    assert_eq!(get(&dir, &new).unwrap(), b"plot twist");
    assert_eq!(get(&dir, &rec).unwrap(), b"plot twist");
}

/// T31: wrapped keys can't be moved between slots or edited.
#[test]
fn t31_slot_records_cannot_be_swapped_or_edited() {
    let (_d, dir, p, r) = recoverable();
    let raw = fs::read_to_string(dir.join("vault.json")).unwrap();
    let mut h: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let slots = h["slots"].as_array_mut().unwrap();
    let (a, b) = (slots[0]["wrapped"].clone(), slots[1]["wrapped"].clone());
    slots[0]["wrapped"] = b;
    slots[1]["wrapped"] = a;
    fs::write(dir.join("vault.json"), serde_json::to_vec(&h).unwrap()).unwrap();
    assert!(matches!(Vault::open(&dir, &p), Err(VaultError::WrongKey)));
    assert!(matches!(Vault::open(&dir, &r), Err(VaultError::WrongKey)));
    // An edited name that is not primary/recovery is never trusted, and the
    // rename itself is caught by the MAC over the slot names (RK-3).
    fs::write(
        dir.join("vault.json"),
        raw.replace("\"recovery\"", "\"admin\""),
    )
    .unwrap();
    assert!(matches!(Vault::open(&dir, &r), Err(VaultError::WrongKey)));
    assert!(matches!(Vault::open(&dir, &p), Err(VaultError::Corrupt(_))));
}

/// T32: rotation (for a leaked key) moves all data to a new data key: the old
/// keys open nothing in the new vault, ciphertext differs, and the old vault
/// is kept, not deleted.
#[test]
fn t32_rotate_re_encrypts_and_keeps_old_vault() {
    let (_d, dir, p, r) = recoverable();
    let big: Vec<u8> = (0..CHUNK_SIZE + 99).map(|i| (i % 241) as u8).collect();
    Vault::open(&dir, &p).unwrap().put("big", &big[..]).unwrap();
    let old_objs: Vec<Vec<u8>> = objects(&dir).iter().map(|o| fs::read(o).unwrap()).collect();
    let old_counter = Vault::open(&dir, &p).unwrap().counter().unwrap();
    let (np, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    let (v, retired) = Vault::open(&dir, &p)
        .unwrap()
        .rotate(&np, Some(&nr))
        .unwrap();
    assert!(
        v.counter().unwrap() > old_counter,
        "counter must keep rising"
    );
    for k in [&p, &r] {
        assert!(matches!(Vault::open(&dir, k), Err(VaultError::WrongKey)));
    }
    let mut out = Vec::new();
    Vault::open(&dir, &nr)
        .unwrap()
        .get("big", &mut out)
        .unwrap();
    assert_eq!(out, big);
    for o in objects(&dir) {
        assert!(
            !old_objs.contains(&fs::read(&o).unwrap()),
            "object reused after rotation"
        );
    }
    assert_eq!(get(&retired, &p).unwrap(), b"plot twist");
    // The rotation's lock was released, not left held on the retired copy
    // (format 3 keeps the lock file; what matters is that nobody holds it).
    assert!(
        sc::lockfile::lock(
            &sc::vault::lock_path(&retired).unwrap(),
            std::time::Duration::ZERO
        )
        .unwrap()
        .is_some(),
        "the retired vault is still locked"
    );
}

/// T33: primary and recovery must be different keys, or "recovery" is an
/// illusion.
#[test]
fn t33_recovery_key_must_differ() {
    use sc::vault::Slot;
    let d = tempfile::tempdir().unwrap();
    let k = Key::generate().unwrap();
    assert!(Vault::init_with_recovery(&d.path().join("a"), &k, &k).is_err());
    let r = Key::generate().unwrap();
    let v = Vault::init_with_recovery(&d.path().join("b"), &k, &r).unwrap();
    assert!(v.set_key(Slot::Primary, &r).is_err());
}

/// T34: the CLI recovery flow end to end, and recovery keys are blocked by
/// the scanner like everyday keys.
#[cfg(unix)]
#[test]
fn t34_cli_recover_flow() {
    let d = tempfile::tempdir().unwrap();
    let (vd, kf) = cli_vault(d.path(), b"secret");
    let rk = d.path().join("recovery.key");
    let nk = d.path().join("new.key");
    let env = [("SC_VAULT_DIR", vd.as_path())];
    let ok = sc_cmd(&env)
        .args(["vault", "recover", "--recovery-key"])
        .arg(&rk)
        .arg("--new-key-out")
        .arg(&nk)
        .status()
        .unwrap();
    assert!(ok.success());
    let out = sc_cmd(&[
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", nk.as_path()),
    ])
    .args(["vault", "get", "s"])
    .output()
    .unwrap();
    assert_eq!(out.stdout, b"secret");
    let old = sc_cmd(&[
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ])
    .args(["vault", "get", "s"])
    .output()
    .unwrap();
    assert!(!old.status.success(), "old key still works");
    let p = Policy::parse("public **").unwrap();
    let text = fs::read(&rk).unwrap();
    assert_eq!(
        check_file(&p, "notes.txt", Some(&text)).verdict,
        Verdict::Block
    );
}

/// T35: a key can come from SC_VAULT_KEY (for example the Bitwarden CLI)
/// without touching disk; setting both sources is refused so it is always
/// clear which key is used.
#[cfg(unix)]
#[test]
fn t35_key_from_env_text_and_ambiguity_refused() {
    let d = tempfile::tempdir().unwrap();
    let (vd, kf) = cli_vault(d.path(), b"secret");
    let text = fs::read_to_string(&kf).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .env("SC_VAULT_DIR", &vd)
        .env("SC_VAULT_KEY", text.trim())
        // No key file, so the counter file would go to the home directory.
        .env("SC_VAULT_SEEN", d.path().join("seen"))
        .args(["vault", "get", "s"])
        .output()
        .unwrap();
    assert_eq!(out.stdout, b"secret");
    let both = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .env("SC_VAULT_DIR", &vd)
        .env("SC_VAULT_KEY", text.trim())
        .env("SC_VAULT_KEY_FILE", &kf)
        .args(["vault", "get", "s"])
        .output()
        .unwrap();
    assert!(!both.status.success());
    assert!(
        !String::from_utf8_lossy(&both.stderr).contains(text.trim()),
        "key echoed in error"
    );
}

// ---------------------------------------------------------------------------
// Red-team pass 2026-12-02 on key recovery (docs/security/redteam/2026-12-02-key-recovery.md).
// ---------------------------------------------------------------------------

fn get_named(dir: &Path, k: &Key, name: &str) -> Result<Vec<u8>, VaultError> {
    let mut out = Vec::new();
    Vault::open(dir, k)?.get(name, &mut out)?;
    Ok(out)
}

fn edit_slots(dir: &Path, f: impl FnOnce(&mut Vec<serde_json::Value>)) {
    let raw = fs::read_to_string(dir.join("vault.json")).unwrap();
    let mut h: serde_json::Value = serde_json::from_str(&raw).unwrap();
    f(h["slots"].as_array_mut().unwrap());
    fs::write(dir.join("vault.json"), serde_json::to_vec(&h).unwrap()).unwrap();
}

/// RK-1: the key-slot change rewrote vault.json (`key_check` -> `slots`)
/// without bumping FORMAT or migrating. A vault made by the previous build is
/// reported as "corrupt or tampered" and cannot be opened with its own key.
#[test]
fn rt2_vault_created_before_key_slots_still_opens() {
    use sc::crypto;
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    fs::create_dir_all(dir.join("objects")).unwrap();
    let master = Key::generate().unwrap();
    // Exactly what `Vault::init` wrote before commit b170084.
    let check = crypto::hex(&crypto::private_id(
        &master.derive("vault key check"),
        b"sc-vault",
    ));
    let header = serde_json::json!({ "format": 1, "key_check": check });
    fs::write(
        dir.join("vault.json"),
        serde_json::to_vec_pretty(&header).unwrap(),
    )
    .unwrap();
    let idx = serde_json::to_vec(&serde_json::json!({ "counter": 3, "entries": {} })).unwrap();
    let sealed = crypto::seal(
        &master.derive("vault object encryption"),
        b"sc-index-v1",
        &idx,
    )
    .unwrap();
    fs::write(dir.join("index"), sealed).unwrap();
    let r = Vault::open(&dir, &master).and_then(|v| v.counter());
    assert!(
        matches!(r, Ok(3)),
        "vault from the previous build is unreadable: {:?}",
        r.err()
    );
}

/// RK-2: `recover` only replaces the primary slot; the data key is unchanged.
/// Anyone holding the old key and any older copy of vault.json (the server,
/// a backup, Git history of a public repo) still unwraps the data key and
/// reads data written *after* recovery. The CLI says "the old one no longer
/// opens this vault". Partly inherent to slot-only revocation (LUKS has the
/// same limit); the bug is claiming revocation for a key someone else found.
#[test]
fn rt2_recover_revocation_undone_by_old_vault_json() {
    use sc::vault::Slot;
    let (_d, dir, old, rec) = recoverable();
    let before = fs::read(dir.join("vault.json")).unwrap();
    let new = Key::generate().unwrap();
    Vault::open(&dir, &rec)
        .unwrap()
        .set_key(Slot::Primary, &new)
        .unwrap();
    Vault::open(&dir, &new)
        .unwrap()
        .put("after", &b"written after recovery"[..])
        .unwrap();
    // Server (or anyone with history) serves / keeps the pre-recovery header.
    fs::write(dir.join("vault.json"), &before).unwrap();
    assert!(
        get_named(&dir, &old, "after").is_err(),
        "revoked key reads data written after recovery"
    );
}

/// RK-3: the slot list is not authenticated. A server deletes the recovery
/// slot; the vault keeps opening with the primary key with no error or
/// warning, and the user only learns recovery is gone when they need it.
#[test]
fn rt2_server_can_strip_recovery_slot_silently() {
    let (_d, dir, p, _r) = recoverable();
    edit_slots(&dir, |s| s.retain(|x| x["name"] != "recovery"));
    assert!(
        Vault::open(&dir, &p).is_err(),
        "removed recovery slot went unnoticed"
    );
}

/// RK-4: `has_recovery` (and so `sc vault status`) only checks that a slot is
/// *named* "recovery". A damaged or replaced recovery slot is reported as
/// "set" while the recovery key no longer opens the vault.
#[test]
fn rt2_status_reports_broken_recovery_slot_as_set() {
    let (_d, dir, p, r) = recoverable();
    let junk = sc::crypto::seal(&Key::generate().unwrap(), b"x", &[0u8; 32]).unwrap();
    edit_slots(&dir, |s| {
        for x in s.iter_mut().filter(|x| x["name"] == "recovery") {
            x["wrapped"] = serde_json::Value::String(sc::crypto::hex(&junk));
        }
    });
    let says_set = Vault::open(&dir, &p).unwrap().has_recovery().unwrap();
    let works = Vault::open(&dir, &r).is_ok();
    assert!(
        !says_set || works,
        "status says recovery is set but the recovery key no longer opens the vault"
    );
}

/// RK-5: a handle opened before a rotation (for example `sc vault recover`
/// racing `sc vault rotate`) still holds the OLD data key. After the rename,
/// its `set_key` takes the lock in the NEW directory (rotate's lock moved
/// with the old one) and writes a primary slot wrapping the old data key into
/// the new vault. The new "everyday key" then opens to an unreadable index.
#[test]
fn rt2_set_key_after_concurrent_rotate_breaks_new_vault() {
    use sc::vault::Slot;
    let (_d, dir, p, r) = recoverable();
    let stale = Vault::open(&dir, &r).unwrap();
    let (np, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    Vault::open(&dir, &p)
        .unwrap()
        .rotate(&np, Some(&nr))
        .unwrap();
    let nk = Key::generate().unwrap();
    let res = stale.set_key(Slot::Primary, &nk);
    let readable = Vault::open(&dir, &nk).and_then(|v| v.list()).is_ok();
    assert!(
        res.is_err() || readable,
        "set_key from a stale handle installed a key that opens to garbage"
    );
}

/// RK-6: `sc vault rotate` accepts --new-key-out / --recovery-out inside
/// SC_VAULT_DIR. The key files are written into the old vault directory,
/// which is then renamed to `<vault>.retired-<time>`; the printed paths no
/// longer exist, and the advice "delete the old vault" deletes both new keys
/// (data loss). Keys inside the vault dir would also be copied to the server
/// in plaintext.
#[cfg(unix)]
#[test]
fn rt2_cli_rotate_moves_new_keys_into_retired_dir() {
    let d = tempfile::tempdir().unwrap();
    let (vd, kf) = cli_vault(d.path(), b"secret");
    let (nk, nr) = (vd.join("new.key"), vd.join("new-recovery.key"));
    let st = sc_cmd(&[
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ])
    .args(["vault", "rotate", "--new-key-out"])
    .arg(&nk)
    .arg("--recovery-out")
    .arg(&nr)
    .output()
    .unwrap();
    assert!(
        !st.status.success() || (nk.exists() && nr.exists()),
        "rotate reported success but the new key files are gone from the printed paths"
    );
}

/// RK-7: rotating a vault whose path is a symlink renames the symlink, not the
/// directory. The new vault lands next to the symlink (possibly another disk
/// or an unsynced folder) and the real directory keeps the old vault.
#[cfg(unix)]
#[test]
fn rt2_rotate_through_symlinked_vault_dir() {
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("store").join("v");
    fs::create_dir_all(&real).unwrap();
    let link = d.path().join("v");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (p, r) = (Key::generate().unwrap(), Key::generate().unwrap());
    Vault::init_with_recovery(&link, &p, &r)
        .unwrap()
        .put("e", &b"x"[..])
        .unwrap();
    let (np, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    let res = Vault::open(&link, &p).unwrap().rotate(&np, Some(&nr));
    assert!(
        res.is_err() || Vault::open(&real, &np).is_ok(),
        "rotated vault is not where the symlink pointed; {} is now a plain dir: {}",
        link.display(),
        !fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// RK-8: two rotations in the same second pick the same `<vault>.retired-<secs>`
/// name; the rename fails after the whole vault was copied, and the
/// `.rotating` copy is left behind, blocking every later rotation until a
/// person deletes it. (Extra retired dirs for the next seconds only keep the
/// test deterministic.)
#[test]
fn rt2_rotate_twice_in_one_second() {
    let (_d, dir, p, _r) = recoverable();
    let (np, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    let (v, retired) = Vault::open(&dir, &p)
        .unwrap()
        .rotate(&np, Some(&nr))
        .unwrap();
    let name = retired.file_name().unwrap().to_string_lossy().into_owned();
    let stamp: u64 = name.rsplit('-').next().unwrap().parse().unwrap();
    for s in stamp + 1..=stamp + 5 {
        let x = dir.with_file_name(format!("v.retired-{s}"));
        fs::create_dir_all(&x).unwrap();
        fs::write(x.join("keep"), b"x").unwrap();
    }
    let (np2, nr2) = (Key::generate().unwrap(), Key::generate().unwrap());
    let res = v.rotate(&np2, Some(&nr2));
    assert!(res.is_ok(), "second rotation failed: {:?}", res.err());
}

/// RK-9: a rotation that fails part way (here: one damaged object) leaves the
/// partly-filled `<vault>.rotating` directory behind. The CLI then deletes the
/// new key files, so that copy is unreadable junk that blocks every later
/// rotation (of a possibly leaked key) until a person deletes it.
#[test]
fn rt2_failed_rotate_leaves_rotating_dir() {
    let (_d, dir, p, _r) = recoverable();
    Vault::open(&dir, &p)
        .unwrap()
        .put("f", &b"second"[..])
        .unwrap();
    let objs = objects(&dir);
    fs::write(objs.last().unwrap(), b"damaged").unwrap();
    let (np, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    assert!(
        Vault::open(&dir, &p)
            .unwrap()
            .rotate(&np, Some(&nr))
            .is_err()
    );
    assert!(
        !dir.with_file_name("v.rotating").exists(),
        "failed rotation left v.rotating behind"
    );
}

/// RK-10 (refuted): a pre-planted dangling `<vault>.rotating` symlink is not
/// followed; rotation fails and nothing is written outside.
#[cfg(unix)]
#[test]
fn rt2_planted_rotating_symlink_is_not_followed() {
    let (d, dir, p, _r) = recoverable();
    let outside = d.path().join("outside");
    std::os::unix::fs::symlink(&outside, dir.with_file_name("v.rotating")).unwrap();
    let (np, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    assert!(
        Vault::open(&dir, &p)
            .unwrap()
            .rotate(&np, Some(&nr))
            .is_err()
    );
    assert!(!outside.exists());
    assert_eq!(get(&dir, &p).unwrap(), b"plot twist");
}

/// RK-11 (refuted): rotation while another writer holds the lock creates
/// nothing until that writer is done (format 3: it waits for the lock
/// instead of failing), then rotates. A stale `index.lock` file left by a
/// crashed writer of the old format does not count as held.
#[test]
fn rt2_rotate_waits_while_locked() {
    let (_d, dir, p, _r) = recoverable();
    let held = sc::lockfile::lock(
        &sc::vault::lock_path(&dir).unwrap(),
        std::time::Duration::ZERO,
    )
    .unwrap()
    .unwrap();
    let (np, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    let v = Vault::open(&dir, &p).unwrap();
    let rotating = dir.with_file_name("v.rotating");
    let watcher = {
        let rotating = rotating.clone();
        std::thread::spawn(move || {
            // While the lock is held, the rotation must not have started.
            std::thread::sleep(std::time::Duration::from_millis(250));
            let early = rotating.exists();
            drop(held);
            early
        })
    };
    v.rotate(&np, Some(&nr)).unwrap();
    assert!(!watcher.join().unwrap(), "rotation started while locked");
    assert_eq!(get(&dir, &nr).unwrap(), b"plot twist");
    // A leftover lock file from a crashed writer is not a held lock.
    fs::write(dir.join("index.lock"), b"pid 999999\n").unwrap();
    let v = Vault::open(&dir, &np).unwrap();
    v.put("after", &b"x"[..]).unwrap();
}

/// RK-12 (refuted): set_key refuses a new recovery key equal to the primary.
#[test]
fn rt2_set_recovery_equal_to_primary_refused() {
    use sc::vault::Slot;
    let (_d, dir, p, _r) = recoverable();
    let v = Vault::open(&dir, &p).unwrap();
    assert!(v.set_key(Slot::Recovery, &p).is_err());
    assert_eq!(get(&dir, &p).unwrap(), b"plot twist");
}

/// RK-13 (refuted): the everyday key relabelled as a recovery key is refused by
/// `recover` (opened via primary), the vault is unchanged and no new key file
/// is left behind.
#[cfg(unix)]
#[test]
fn rt2_cli_recover_refuses_relabelled_primary_key() {
    use sc::config::{KEY_PREFIX, RECOVERY_PREFIX};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let d = tempfile::tempdir().unwrap();
    let (vd, kf) = cli_vault(d.path(), b"secret");
    let text = fs::read_to_string(&kf)
        .unwrap()
        .replace(KEY_PREFIX, RECOVERY_PREFIX);
    let fake = d.path().join("fake-recovery.key");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&fake)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    let nk = d.path().join("new.key");
    let out = sc_cmd(&[("SC_VAULT_DIR", vd.as_path())])
        .args(["vault", "recover", "--recovery-key"])
        .arg(&fake)
        .arg("--new-key-out")
        .arg(&nk)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!nk.exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains(text.trim()), "key echoed");
    let ok = sc_cmd(&[
        ("SC_VAULT_DIR", vd.as_path()),
        ("SC_VAULT_KEY_FILE", kf.as_path()),
    ])
    .args(["vault", "get", "s"])
    .output()
    .unwrap();
    assert_eq!(ok.stdout, b"secret");
}

/// RK-14 (refuted): a recovery key in SC_VAULT_KEY is refused for everyday
/// commands and not echoed.
#[cfg(unix)]
#[test]
fn rt2_recovery_key_in_env_refused_not_echoed() {
    let d = tempfile::tempdir().unwrap();
    let (vd, _kf) = cli_vault(d.path(), b"secret");
    let rk = fs::read_to_string(d.path().join("recovery.key")).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .env_remove("SC_VAULT_KEY_FILE")
        .env("SC_VAULT_DIR", &vd)
        .env("SC_VAULT_KEY", rk.trim())
        .args(["vault", "get", "s"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains(rk.trim()));
}

/// RK-5 follow-up: a handle opened before a rotation cannot write or delete
/// in the rotated vault, and an intact recovery slot is reported as set.
#[test]
fn rt2_stale_handle_cannot_write_after_rotate() {
    let (_d, dir, p, r) = recoverable();
    let stale = Vault::open(&dir, &r).unwrap();
    assert!(stale.has_recovery().unwrap());
    let (np, nr) = (Key::generate().unwrap(), Key::generate().unwrap());
    Vault::open(&dir, &p)
        .unwrap()
        .rotate(&np, Some(&nr))
        .unwrap();
    assert!(stale.put("x", &b"stale"[..]).is_err());
    assert!(stale.remove("e").is_err());
    let v = Vault::open(&dir, &np).unwrap();
    assert!(v.has_recovery().unwrap());
    assert_eq!(v.list().unwrap().len(), 1);
}
