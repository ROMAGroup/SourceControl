//! A client that cheats, for tests of what a shared remote does about it
//! (T55): a merge in progress that `sc merge` did not leave, taken by `sc
//! commit` all the same because its seal is forged too. A real client's
//! person can write both; who can write only in the project cannot (T221).
//! With a state but no seal the commit is refused, and such a test would say
//! nothing about the remote.

use std::path::Path;

/// Writes `state` as the merge in progress in the repository at `root`.
pub fn merge(root: &Path, state: &str) {
    let dir = root.join(".sc");
    std::fs::write(dir.join("local/merge.json"), state).unwrap();
    let at = std::fs::canonicalize(&dir).unwrap();
    let name = blake3::hash(at.as_os_str().as_encoded_bytes()).to_hex();
    let seals = sc::access::home().unwrap().join("merges");
    std::fs::create_dir_all(&seals).unwrap();
    let seal = format!("{}\n{}\n", at.display(), blake3::hash(state.as_bytes()));
    std::fs::write(seals.join(&name[..32]), seal).unwrap();
}
