//! Red team for the #37 review-notes change: `seen::refuse_inside` now also
//! checks a symlinked counter file's target (RB-9, RB-10), and rotation's
//! counter uses `next_counter` (RB-21). See
//! docs/security/redteam/2026-12-12-vault-review-notes.md. A failing test
//! is a confirmed finding; a passing one says "refuted" or "by design".
//! Threat model: the attacker is the vault's storage (T5). It controls the
//! vault directory and its `<vault>.*` siblings, not the client's own files.

#[cfg(unix)]
use sc::crypto::Key;
#[cfg(unix)]
use sc::vault::{Vault, VaultError};
use std::fs;
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
fn vault_with(data: &[u8]) -> (tempfile::TempDir, PathBuf, Key) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let k = Key::generate().unwrap();
    Vault::init(&dir, &k).unwrap().put("e", data).unwrap();
    (d, dir, k)
}

#[cfg(unix)]
fn rolled_back<T>(r: Result<T, VaultError>) -> bool {
    matches!(r, Err(VaultError::RolledBack { .. }))
}

#[cfg(unix)]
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

#[cfg(unix)]
fn setup_err<T>(r: Result<T, VaultError>) -> bool {
    matches!(r, Err(VaultError::Setup(_)))
}

/// RN-1: two dangling links. `link1 -> link2 -> <vault>/new`. The check
/// resolves one hop of a dangling link, sees `link2` (outside the vault) and
/// passes. Once `<vault>/new` exists, the chain resolves into the vault.
/// CONFIRMED (check gap, low); RN-2 shows it cannot be used in practice.
#[cfg(unix)]
#[test]
fn rn_1_two_hop_dangling_chain_into_the_vault_is_refused() {
    let (d, dir, k) = vault_with(b"v1");
    let link2 = d.path().join("link2");
    let link1 = d.path().join("link1");
    std::os::unix::fs::symlink(dir.join("new"), &link2).unwrap();
    std::os::unix::fs::symlink(&link2, &link1).unwrap();
    let r = Vault::open(&dir, &k).unwrap().remember_in(&link1);
    assert!(setup_err(r), "chain into the vault was accepted");
}

/// RN-2 (refuted): use RN-1. The chain passes the check on a fresh vault
/// (counter 0, nothing written at open), then the storage could create
/// `<vault>/new`. But a dangling link is not followed by updates (the target
/// is only resolved when it exists), so the first counter write renames a
/// regular file over `link1` and the chain is gone. Only a storage that
/// creates `new` between the check and that first write, within one open,
/// gets the file into the vault, and the next open refuses it (fail closed).
///
/// Build stage: since the RN-1 fix follows every hop of the chain, the
/// chain is refused at open, before any write.
#[cfg(unix)]
#[test]
fn rn_2_storage_creates_the_chain_target_after_open() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("v");
    let k = Key::generate().unwrap();
    Vault::init(&dir, &k).unwrap();
    let link2 = d.path().join("link2");
    let link1 = d.path().join("link1");
    std::os::unix::fs::symlink(dir.join("new"), &link2).unwrap();
    std::os::unix::fs::symlink(&link2, &link1).unwrap();
    let r = Vault::open(&dir, &k).unwrap().remember_in(&link1);
    assert!(setup_err(r), "chain into the vault was accepted");
    assert!(!dir.join("new").exists(), "counter file ended in the vault");
}

/// RN-3 (refuted): the folder above the file is a symlink to the vault.
#[cfg(unix)]
#[test]
fn rn_3_directory_symlink_above_the_file_is_refused() {
    let (d, dir, k) = vault_with(b"v1");
    let ld = d.path().join("ld");
    std::os::unix::fs::symlink(&dir, &ld).unwrap();
    let r = Vault::open(&dir, &k)
        .unwrap()
        .remember_in(&ld.join("some/deeper/seen"));
    assert!(setup_err(r));
    // And to a `<vault>.*` sibling.
    let sib = d.path().join("v.retired-1");
    fs::create_dir(&sib).unwrap();
    let ls = d.path().join("ls");
    std::os::unix::fs::symlink(&sib, &ls).unwrap();
    let r = Vault::open(&dir, &k).unwrap().remember_in(&ls.join("seen"));
    assert!(setup_err(r));
}

/// RN-4 (refuted): relative link targets, existing and not yet existing,
/// with `..` through real directories.
#[cfg(unix)]
#[test]
fn rn_4_relative_link_targets_into_the_vault_are_refused() {
    let (d, dir, k) = vault_with(b"v1");
    fs::create_dir(d.path().join("sub")).unwrap();
    let l1 = d.path().join("sub/l1");
    std::os::unix::fs::symlink("../v/seen", &l1).unwrap(); // dangling
    assert!(setup_err(Vault::open(&dir, &k).unwrap().remember_in(&l1)));
    fs::write(dir.join("exists"), b"x").unwrap();
    let l2 = d.path().join("sub/l2");
    std::os::unix::fs::symlink("../v/exists", &l2).unwrap();
    assert!(setup_err(Vault::open(&dir, &k).unwrap().remember_in(&l2)));
}

/// RN-5 (refuted): a chain of existing links ending in the vault; canonicalize
/// resolves every hop.
#[cfg(unix)]
#[test]
fn rn_5_chain_of_existing_links_into_the_vault_is_refused() {
    let (d, dir, k) = vault_with(b"v1");
    fs::write(dir.join("ctr"), b"x").unwrap();
    let a = d.path().join("a");
    let b = d.path().join("b");
    let c = d.path().join("c");
    std::os::unix::fs::symlink(dir.join("ctr"), &a).unwrap();
    std::os::unix::fs::symlink(&a, &b).unwrap();
    std::os::unix::fs::symlink("b", &c).unwrap();
    assert!(setup_err(Vault::open(&dir, &k).unwrap().remember_in(&c)));
}

/// RN-6 (refuted): a link whose target is the vault directory itself, or a
/// `<vault>.*` sibling directory. The path check lets it through (the
/// directory's own name is not checked) but opening fails closed because it
/// is not a plain file; nothing is written into the vault.
#[cfg(unix)]
#[test]
fn rn_6_link_to_the_vault_directory_itself_fails_closed() {
    let (d, dir, k) = vault_with(b"v1");
    let l = d.path().join("l");
    std::os::unix::fs::symlink(&dir, &l).unwrap();
    assert!(Vault::open(&dir, &k).unwrap().remember_in(&l).is_err());
    let sib = d.path().join("v.retired-1");
    fs::create_dir(&sib).unwrap();
    let l2 = d.path().join("l2");
    std::os::unix::fs::symlink(&sib, &l2).unwrap();
    assert!(Vault::open(&dir, &k).unwrap().remember_in(&l2).is_err());
    assert!(fs::read_dir(&sib).unwrap().next().is_none());
}

/// RN-7: `..` after a directory that does not exist yet. The check walks up
/// to the deepest existing folder lexically and ignores the `..`, but
/// `create_dir_all` then makes the missing folder and the write lands in the
/// vault. The path comes from the client's own environment, not from the
/// storage, so this is a hole in the RB-9 check, not in T5 itself.
/// CONFIRMED (low).
#[cfg(unix)]
#[test]
fn rn_7_dotdot_after_a_missing_folder_reaches_the_vault() {
    let (d, dir, k) = vault_with(b"v1");
    let p = d.path().join("missing/../v/ctr");
    let r = Vault::open(&dir, &k).unwrap().remember_in(&p);
    assert!(setup_err(r), "counter file written inside the vault");
}

/// RN-8: hard link. `seen` and `<vault>/ctr` are one file, so the storage
/// can empty it in place (a rename would not reach `seen`) and then serve
/// an old copy of the vault. Neither `refuse_inside` check can see a hard
/// link. Needs the client to hard-link its own counter file into the vault
/// directory, and the first counter raise replaces the link, so it holds only
/// until the next write. CONFIRMED (low).
///
/// Build stage: a counter file with a second hard link is refused at open
/// (`rn_8b`). What remains is this test's window: the storage acts after
/// the client made the link and before the client opens the vault again.
#[cfg(unix)]
#[test]
#[ignore = "accepted limit (RN-8): a hard link the client makes itself is refused at its next open (rn_8b); the storage acting before that open is not detectable"]
fn rn_8_hard_linked_counter_file_lets_storage_empty_it() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    let snap = d.path().join("snap");
    copy_tree(&dir, &snap);
    Vault::open(&dir, &k)
        .unwrap()
        .remember_in(&seen)
        .unwrap()
        .put("e", &b"v2"[..])
        .unwrap();
    // The client links its up-to-date counter file into the vault folder.
    fs::hard_link(&seen, dir.join("ctr")).unwrap();
    // Storage: empty it in place, then serve the old copy (keeping `ctr`).
    fs::write(dir.join("ctr"), b"").unwrap();
    fs::remove_dir_all(&dir).unwrap();
    copy_tree(&snap, &dir);
    let r = Vault::open(&dir, &k).unwrap().remember_in(&seen);
    assert!(
        rolled_back(r),
        "rollback missed: the hard-linked counter file was emptied from the vault"
    );
}

/// RN-9 (refuted as out of model): swapping a link's target after the check.
/// It needs write access to the client's own folder; the storage has only
/// the vault folder, so it cannot change the link. The check runs once at
/// open, so a client that retargets its own link later is not re-checked;
/// that is the local user, outside T5. Shown: the storage's writes in the
/// vault leave the link and its target alone.
#[cfg(unix)]
#[test]
fn rn_9_retargeting_after_open_is_only_possible_for_the_client() {
    let (d, dir, k) = vault_with(b"v1");
    let out = d.path().join("elsewhere");
    fs::write(&out, b"").unwrap();
    let l = d.path().join("l");
    std::os::unix::fs::symlink(&out, &l).unwrap();
    let v = Vault::open(&dir, &k).unwrap().remember_in(&l).unwrap();
    fs::write(dir.join("l"), b"x").unwrap();
    fs::remove_file(dir.join("l")).unwrap();
    assert_eq!(fs::read_link(&l).unwrap(), out);
    v.put("e", &b"v2"[..]).unwrap();
    assert!(
        fs::read_to_string(&out)
            .unwrap()
            .starts_with("sc-vault-seen")
    );
}

/// RN-10 (by design): a counter file that is a plain file named like a
/// sibling (`<vault>.key.seen`, the default layout) is accepted: only the
/// folder above is checked, never the file's own name. If the storage
/// controls the folder holding the vault it controls this file too; the
/// docs name the default as safe because the key file sits there.
#[cfg(unix)]
#[test]
fn rn_10_file_named_like_a_sibling_is_accepted_by_design() {
    let (d, dir, k) = vault_with(b"v1");
    let p = d.path().join("v.key.seen");
    assert!(Vault::open(&dir, &k).unwrap().remember_in(&p).is_ok());
}

/// RN-11 (refuted): a rolled-back vault is still caught when the counter
/// file is a valid link to a file outside the vault (the new check does not
/// break the main check).
#[cfg(unix)]
#[test]
fn rn_11_link_outside_the_vault_still_detects_rollback() {
    let (d, dir, k) = vault_with(b"v1");
    let real = d.path().join("store/seen");
    fs::create_dir(d.path().join("store")).unwrap();
    fs::write(&real, b"").unwrap();
    let l = d.path().join("l");
    std::os::unix::fs::symlink(&real, &l).unwrap();
    let snap = d.path().join("snap");
    Vault::open(&dir, &k).unwrap().remember_in(&l).unwrap();
    copy_tree(&dir, &snap);
    Vault::open(&dir, &k)
        .unwrap()
        .remember_in(&l)
        .unwrap()
        .put("e", &b"v2"[..])
        .unwrap();
    fs::remove_dir_all(&dir).unwrap();
    copy_tree(&snap, &dir);
    assert!(rolled_back(Vault::open(&dir, &k).unwrap().remember_in(&l)));
    assert!(fs::symlink_metadata(&l).unwrap().file_type().is_symlink());
}

/// RN-12 (refuted): no counter in the library is raised with a bare `+`.
/// Source scan, since a counter at the maximum cannot be set from outside
/// the crate (needs the data key); the unit test covers rotation itself.
#[test]
fn rn_12_no_unchecked_counter_increment_remains() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src];
    while let Some(p) = stack.pop() {
        for e in fs::read_dir(&p).unwrap() {
            let e = e.unwrap().path();
            if e.is_dir() {
                stack.push(e);
            } else if e.extension().is_some_and(|x| x == "rs") {
                let t = fs::read_to_string(&e).unwrap();
                for (n, l) in t.lines().enumerate() {
                    let l = l.trim();
                    if l.starts_with("//") || !l.contains("counter") {
                        continue;
                    }
                    let bad = l.contains("counter += ")
                        || l.contains("counter + ")
                        || l.contains("counter.wrapping_add")
                        || l.contains("counter.saturating_add")
                        || l.contains("counter) + 1");
                    assert!(!bad, "{}:{}: {l}", e.display(), n + 1);
                }
            }
        }
    }
}

/// RN-13: a counter file in a `<vault>.*` sibling folder that does not exist
/// yet (`v.rotating/`, `v.retired-x/`). The check looks at folders that
/// exist, so a missing sibling passes; the client then creates it and puts the
/// file there. Rotation later refuses to run over it (fail closed), but the
/// counter file sits where the storage's siblings are. The path comes
/// from the client's own environment. CONFIRMED (low).
#[cfg(unix)]
#[test]
fn rn_13_counter_file_in_a_sibling_folder_that_does_not_exist_yet() {
    let (d, dir, k) = vault_with(b"v1");
    let p = d.path().join("v.rotating/seen");
    let r = Vault::open(&dir, &k).unwrap().remember_in(&p);
    assert!(setup_err(r), "counter file accepted in a sibling folder");
}

/// RN-8 fix: a counter file with a second hard link is refused at open.
#[cfg(unix)]
#[test]
fn rn_8b_hard_linked_counter_file_is_refused_at_open() {
    let (d, dir, k) = vault_with(b"v1");
    let seen = d.path().join("seen");
    Vault::open(&dir, &k)
        .unwrap()
        .remember_in(&seen)
        .unwrap()
        .put("e", &b"v2"[..])
        .unwrap();
    fs::hard_link(&seen, dir.join("ctr")).unwrap();
    let r = Vault::open(&dir, &k).unwrap().remember_in(&seen);
    assert!(setup_err(r), "a hard-linked counter file was accepted");
}
