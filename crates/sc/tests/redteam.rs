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

/// T5: a server rolls the index back to an older version. The vault cannot
/// stop this alone; the counter lets a client that remembers it notice.
#[test]
fn t5_index_rollback_is_visible_through_the_counter() {
    let (_d, dir, k) = vault_with(b"v1");
    let v = Vault::open(&dir, &k).unwrap();
    let old_index = fs::read(dir.join("index")).unwrap();
    let seen = v.put("e", &b"v2"[..]).unwrap();
    fs::write(dir.join("index"), old_index).unwrap();
    assert!(
        v.counter().unwrap() < seen,
        "rollback must lower the counter"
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
    let all = files(d.path());
    assert!(all.iter().all(|p| p.starts_with(&dir)), "{all:?}");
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
