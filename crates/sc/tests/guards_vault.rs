//! Guards of the vault and its key files (T3, T4, T9, T21, T27, T31, T39)
//! that no other test noticed when they were taken out.

use sc::crypto::{self, Key};
use sc::policy::{Class, Policy};
use sc::vault::{Vault, VaultError};
use std::fs;
use std::path::{Path, PathBuf};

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

/// Every stored object, smallest first.
fn objects(v: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(v.join("objects"))
        .unwrap()
        .flat_map(|s| fs::read_dir(s.unwrap().path()).unwrap())
        .map(|e| e.unwrap().path())
        .collect();
    out.sort_by_key(|p| fs::metadata(p).unwrap().len());
    out
}

/// Puts a pipe at `p` that never stops sending, up to `most` bytes, while
/// `f` runs; how many it could send.
#[cfg(unix)]
fn endless(p: &Path, most: usize, f: impl FnOnce()) -> usize {
    use std::io::Write;
    fs::remove_file(p).unwrap();
    let made = std::process::Command::new("mkfifo").arg(p).status();
    assert!(made.unwrap().success());
    std::thread::scope(|s| {
        let sent = s.spawn(|| {
            let mut w = fs::File::options().write(true).open(p).unwrap();
            let part = [b' '; 4096];
            let mut n = 0;
            while n < most && w.write_all(&part).is_ok() {
                n += part.len();
            }
            n
        });
        f();
        sent.join().unwrap()
    })
}

/// T3: an endless header or chunk is given up on, not read into memory.
#[cfg(unix)]
#[test]
fn t3_reading_stops_at_the_limit() {
    // A pipe holds up to 1 MiB of its own that nobody read.
    const PIPE: usize = 1 << 20;
    use sc::vault::CHUNK_SIZE;
    let (_d, dir, k) = vault_with(b"x");
    let sent = endless(&dir.join("vault.json"), 8 << 20, || {
        assert!(matches!(Vault::open(&dir, &k), Err(VaultError::Corrupt(_))));
    });
    assert!(sent <= 4096 + PIPE, "{sent}");

    // A chunk stops at a chunk's size, not at the limit for metadata.
    let data = vec![1u8; CHUNK_SIZE];
    let (_d, dir, k) = vault_with(&data);
    let chunk = objects(&dir).pop().unwrap();
    let v = Vault::open(&dir, &k).unwrap();
    let sent = endless(&chunk, 8 << 20, || {
        assert!(matches!(
            v.get("e", Vec::new()),
            Err(VaultError::Corrupt(_))
        ));
    });
    assert!(sent <= CHUNK_SIZE * 5 / 4 + PIPE, "{sent}");
}

/// T4: a vault from before key slots checks its key too.
#[test]
fn t4_a_format_1_vault_refuses_another_key() {
    let d = tempfile::tempdir().unwrap();
    let key = Key::generate().unwrap();
    let check = crypto::private_id(&key.derive("vault key check"), b"sc-vault");
    let header = serde_json::json!({ "format": 1, "key_check": crypto::hex(&check) });
    fs::write(d.path().join("vault.json"), header.to_string()).unwrap();
    assert!(Vault::open(d.path(), &key).is_ok());
    assert!(matches!(
        Vault::open(d.path(), &Key::generate().unwrap()),
        Err(VaultError::WrongKey)
    ));
}

/// T9: a rules file that is not text is an error, not "no rules".
#[test]
fn t9_a_rules_file_that_cannot_be_read_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(
        Policy::load(d.path()).unwrap().classify("a"),
        Class::Private
    );
    fs::write(d.path().join(".sc-visibility"), b"never plans/**\n\xff").unwrap();
    assert!(Policy::load(d.path()).is_err());
}

/// T21: short secrets of any length look the same from outside.
#[test]
fn t21_short_secrets_have_one_size() {
    let sizes = |n: usize| -> Vec<u64> {
        let (_d, dir, _k) = vault_with(&vec![b'a'; n]);
        let size = |p: &PathBuf| fs::metadata(p).unwrap().len();
        objects(&dir).iter().map(size).collect()
    };
    let one = sizes(1);
    assert_eq!(one.len(), 2, "a chunk and its manifest");
    for n in [8, 20, 64, 200] {
        assert_eq!(sizes(n), one, "{n} bytes");
    }
}

/// T27: an object or its folder swapped for a link is refused, even when
/// what it leads to is right today.
#[cfg(unix)]
#[test]
fn t27_an_object_behind_a_link_is_not_read() {
    let (d, dir, k) = vault_with(b"plot twist");
    let obj = objects(&dir).remove(0);
    let shard = obj.parent().unwrap().to_path_buf();
    for p in [obj, shard] {
        let away = d.path().join("elsewhere");
        fs::rename(&p, &away).unwrap();
        std::os::unix::fs::symlink(&away, &p).unwrap();
        assert!(matches!(get(&dir, &k), Err(VaultError::Corrupt(_))));
        fs::remove_file(&p).unwrap();
        fs::rename(&away, &p).unwrap();
        assert_eq!(get(&dir, &k).unwrap(), b"plot twist");
    }
}

/// T27: `verify` reports what no entry leads to as well.
#[test]
fn t27_verify_reports_what_no_entry_uses() {
    let (_d, dir, k) = vault_with(b"old");
    let old = objects(&dir);
    let v = Vault::open(&dir, &k).unwrap();
    v.put("e", &b"new"[..]).unwrap();
    assert!(v.verify().unwrap().is_empty());

    // A damaged object only a removed entry used.
    let whole = fs::read(&old[0]).unwrap();
    fs::write(&old[0], &whole[..whole.len() - 1]).unwrap();
    assert_eq!(v.verify().unwrap().len(), 1);
    fs::write(&old[0], &whole).unwrap();
    // A file where a folder of objects goes, and a folder where an object
    // goes.
    fs::write(dir.join("objects/zz"), "x").unwrap();
    assert_eq!(v.verify().unwrap(), ["objects/zz: not a plain directory"]);
    fs::remove_file(dir.join("objects/zz")).unwrap();
    fs::create_dir_all(dir.join("objects/zz/sub")).unwrap();
    assert_eq!(v.verify().unwrap(), ["objects/zz/sub: not a plain file"]);
}

/// T31: a slot whose own check was edited does not open, though its key
/// still fits.
#[test]
fn t31_an_edited_slot_check_is_refused() {
    let (_d, dir, k) = vault_with(b"x");
    let path = dir.join("vault.json");
    let mut h: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    h["slots"][0]["check"] = "0".repeat(64).into();
    fs::write(&path, h.to_string()).unwrap();
    assert!(matches!(Vault::open(&dir, &k), Err(VaultError::Corrupt(_))));
}

/// T29: names are checked when many entries are written at once too, before
/// any of them is.
#[test]
fn t29_a_bad_name_among_many_stops_them_all() {
    let (_d, dir, k) = vault_with(b"x");
    let v = Vault::open(&dir, &k).unwrap();
    for bad in ["", "a\nb", "a\u{202e}b"] {
        let items = [("good".to_string(), &b"1"[..]), (bad.to_string(), b"2")];
        assert!(matches!(v.put_many(&items), Err(VaultError::BadName)));
    }
    assert_eq!(v.list().unwrap().len(), 1);
}

/// T39: what an unfinished rotation left may be the only copy under the new
/// keys. The next rotation refuses and leaves it alone.
#[test]
fn t39_an_unfinished_rotation_is_not_deleted() {
    let (_d, dir, k) = vault_with(b"x");
    let left = dir.with_file_name("v.rotating");
    fs::create_dir(&left).unwrap();
    fs::write(left.join("vault.json"), "the new copy").unwrap();
    let new = Key::generate().unwrap();
    assert!(Vault::open(&dir, &k).unwrap().rotate(&new, None).is_err());
    assert_eq!(
        fs::read_to_string(left.join("vault.json")).unwrap(),
        "the new copy"
    );
    assert_eq!(get(&dir, &k).unwrap(), b"x");
}
