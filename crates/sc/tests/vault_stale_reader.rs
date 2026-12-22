//! Issue #93 (T142): a vault handle that is still open when the vault's keys
//! change says so, instead of reporting tampering. Real damage still reads
//! as tampering, and nothing here ever returns data in place of an error.

use sc::crypto::Key;
use sc::vault::{CHUNK_SIZE, Slot, Vault, VaultError};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

struct Lab {
    _d: tempfile::TempDir,
    dir: PathBuf,
    primary: Key,
    recovery: Key,
}

/// A vault with a small entry, `a`.
fn lab() -> Lab {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let (primary, recovery) = (Key::generate().unwrap(), Key::generate().unwrap());
    let v = Vault::init_with_recovery(&dir, &primary, &recovery).unwrap();
    v.put("a", &b"1"[..]).unwrap();
    Lab {
        _d: d,
        dir,
        primary,
        recovery,
    }
}

impl Lab {
    fn open(&self, key: &Key) -> Vault {
        Vault::open(&self.dir, key).unwrap()
    }
}

/// Every way to change a vault's keys; each returns the old copy's path.
type Change = fn(&Lab) -> PathBuf;
const CHANGES: [(&str, Change); 3] = [
    ("rotate", |l| {
        let (p, r) = (Key::generate().unwrap(), Key::generate().unwrap());
        l.open(&l.primary).rotate(&p, Some(&r)).unwrap().1
    }),
    ("set_key primary", |l| {
        let new = Key::generate().unwrap();
        l.open(&l.recovery).set_key(Slot::Primary, &new).unwrap()
    }),
    ("set_key recovery", |l| {
        let new = Key::generate().unwrap();
        l.open(&l.primary).set_key(Slot::Recovery, &new).unwrap()
    }),
];

fn says_changed<T>(what: &str, r: Result<T, VaultError>) {
    let e = r.err().unwrap_or_else(|| panic!("{what}: no error"));
    let m = e.to_string();
    assert!(
        matches!(e, VaultError::Setup(_)) && m.contains("changed (rotated or re-keyed)"),
        "{what}: {m}"
    );
    // The storage can choose this message, so it must not say all is well.
    assert!(m.contains("treat it as tampered with"), "{what}: {m}");
}

fn says_tampering<T>(what: &str, r: Result<T, VaultError>) {
    let e = r.err().unwrap_or_else(|| panic!("{what}: no error"));
    assert!(matches!(e, VaultError::Corrupt(_)), "{what}: {e}");
}

/// Every read through the index.
fn read_all(v: &Vault, check: impl Fn(&str, Result<(), VaultError>)) {
    let mut out = Vec::new();
    check("get", v.get("a", &mut out).map(drop));
    assert_eq!(out, b"", "get wrote data and failed");
    check("list", v.list().map(drop));
    check("contains", v.contains("a").map(drop));
    check("counter", v.counter().map(drop));
    check("verify", v.verify().map(drop));
}

#[test]
fn i93_a_reader_open_during_a_key_change_is_told_so() {
    for (name, change) in CHANGES {
        let l = lab();
        let handles = [l.open(&l.primary), l.open(&l.recovery)];
        change(&l);
        for v in &handles {
            read_all(v, |what, r| says_changed(&format!("{name}, {what}"), r));
            // As a writer is, with the same words.
            says_changed(name, v.put("b", &b"2"[..]));
        }
    }
}

/// Calls `then` once, after the first chunk is written.
struct AfterFirst<'a> {
    got: Vec<u8>,
    then: Option<Box<dyn FnOnce() + 'a>>,
}

impl Write for AfterFirst<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.got.extend_from_slice(buf);
        if let Some(f) = self.then.take() {
            f();
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn objects(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir.join("objects"))
        .unwrap()
        .flat_map(|s| fs::read_dir(s.unwrap().path()).unwrap())
        .map(|o| o.unwrap().path())
        .collect()
}

/// The keys change after a reader read the index and before it reads an
/// object, which is then missing; or, with `junk`, there but unreadable.
#[test]
fn i93_a_key_change_between_the_index_and_an_object_is_told_so() {
    for (name, change) in CHANGES {
        for junk in [false, true] {
            let l = lab();
            let v = l.open(&l.primary);
            // Two chunks, so two objects.
            v.put("big", &[0u8; CHUNK_SIZE + 1][..]).unwrap();
            let mut out = AfterFirst {
                got: Vec::new(),
                then: Some(Box::new(|| {
                    let old = change(&l);
                    for o in objects(&old).iter().filter(|_| junk) {
                        let to = l.dir.join(o.strip_prefix(&old).unwrap());
                        fs::create_dir_all(to.parent().unwrap()).unwrap();
                        fs::write(to, [7u8; 400]).unwrap();
                    }
                })),
            };
            says_changed(&format!("{name}, junk {junk}"), v.get("big", &mut out));
            // Only what was checked before the change came out.
            assert_eq!(out.got, vec![0u8; CHUNK_SIZE]);
        }
    }
}

/// `verify` meets the same moment: the index opens with the old key and the
/// objects are gone. That is one error, not a list of damaged entries.
#[test]
fn i93_verify_during_a_key_change_does_not_list_damage() {
    let l = lab();
    let v = l.open(&l.primary);
    let old = CHANGES[0].1(&l);
    fs::copy(old.join("index"), l.dir.join("index")).unwrap();
    says_changed("verify", v.verify());
    says_changed("list", v.list());
}

/// Damage with the keys unchanged is still called tampering.
#[test]
fn i93_a_damaged_vault_still_reads_as_tampering() {
    let l = lab();
    let v = l.open(&l.primary);
    let index = l.dir.join("index");
    let good = fs::read(&index).unwrap();
    let mut flipped = good.clone();
    flipped[good.len() / 2] ^= 1;
    let other = lab();
    let foreign = fs::read(other.dir.join("index")).unwrap();
    for bad in [
        &flipped,
        &good[..good.len() - 1].to_vec(),
        &vec![],
        &foreign,
    ] {
        fs::write(&index, bad).unwrap();
        read_all(&v, says_tampering);
    }
    fs::remove_file(&index).unwrap();
    assert!(matches!(v.list(), Err(VaultError::Io(_))));
    fs::write(&index, &good).unwrap();

    let saved: Vec<_> = objects(&l.dir)
        .into_iter()
        .map(|o| (fs::read(&o).unwrap(), o))
        .collect();
    for (_, o) in &saved {
        fs::write(o, [7u8; 400]).unwrap();
    }
    says_tampering("get", v.get("a", Vec::new()));
    says_tampering("list", v.list());
    assert!(!v.verify().unwrap().is_empty());
    for (_, o) in &saved {
        fs::remove_file(o).unwrap();
    }
    assert!(matches!(v.get("a", Vec::new()), Err(VaultError::Io(_))));
    assert!(!v.verify().unwrap().is_empty());
    for (data, o) in &saved {
        fs::write(o, data).unwrap();
    }
    assert_eq!(v.verify().unwrap(), Vec::<String>::new());
}

/// Damaging `vault.json` as well does not turn tampering into a key change:
/// only a `vault.json` that is whole and holds another key does.
#[test]
fn i93_a_damaged_header_does_not_hide_a_damaged_index() {
    let l = lab();
    let v = l.open(&l.primary);
    let header = l.dir.join("vault.json");
    let good = fs::read_to_string(&header).unwrap();
    let mut no_recovery: serde_json::Value = serde_json::from_str(&good).unwrap();
    no_recovery["slots"].as_array_mut().unwrap().pop();
    fs::write(l.dir.join("index"), b"junk").unwrap();
    for bad in ["", "{}", "junk", &no_recovery.to_string()] {
        fs::write(&header, bad).unwrap();
        read_all(&v, says_tampering);
    }
    fs::remove_file(&header).unwrap();
    read_all(&v, says_tampering);
}

/// What an attacker who controls the storage gets by swapping `vault.json`
/// too: the milder message, and still an error for every read and write.
#[test]
fn i93_a_swapped_vault_json_gives_an_error_and_never_data() {
    let l = lab();
    let v = l.open(&l.primary);
    let other = lab();
    // Another vault's header, over a damaged index.
    fs::copy(other.dir.join("vault.json"), l.dir.join("vault.json")).unwrap();
    fs::write(l.dir.join("index"), b"junk").unwrap();
    read_all(&v, says_changed);
    says_changed("put", v.put("b", &b"2"[..]));
    // Opening it again, as the message says, fails too.
    assert!(matches!(
        Vault::open(&l.dir, &l.primary),
        Err(VaultError::WrongKey)
    ));

    // A whole other vault in its place.
    fs::remove_dir_all(&l.dir).unwrap();
    fs::rename(&other.dir, &l.dir).unwrap();
    read_all(&v, says_changed);

    // The copy from before a key change, served to a handle opened after it.
    let l = lab();
    let old = CHANGES[1].1(&l);
    let v = l.open(&l.recovery);
    v.put("a", &b"new"[..]).unwrap();
    fs::remove_dir_all(&l.dir).unwrap();
    fs::rename(&old, &l.dir).unwrap();
    read_all(&v, says_changed);
}

/// Review of #95 (RV95-1): `verify` while a rotation is between its two
/// renames, when the objects it listed and `vault.json` are both gone, is an
/// error and not a list of damage.
#[test]
fn i93_verify_in_the_gap_of_a_rotation_does_not_list_damage() {
    let l = lab();
    let v = l.open(&l.primary);
    for o in objects(&l.dir) {
        fs::remove_file(o).unwrap();
    }
    fs::remove_file(l.dir.join("vault.json")).unwrap();
    let r = v.verify();
    assert!(r.is_err(), "listed as damage: {r:?}");
}
