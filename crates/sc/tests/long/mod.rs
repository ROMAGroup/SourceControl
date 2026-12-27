//! A long history, for tests of what comes after it. Its commits are written
//! as the objects that `sc commit` makes, without what that asks and flushes
//! for every one.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

/// Adds `n` commits to the branch that `root` is on and gives their ids. Each
/// changes `file` and is like the newest one there in all else. The working
/// folder is left as the last of them has it.
pub fn history(root: &Path, file: &str, n: usize) -> Vec<String> {
    let at = root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
    let on = refs["head"].as_str().unwrap().to_string();
    let mut tip = refs["branches"][&on].as_str().unwrap().to_string();
    let mut commit = read(root, "commit", &tip);
    let mut tree = read(root, "tree", commit["tree"].as_str().unwrap());
    let mut ids = Vec::new();
    for i in 0..n {
        let blob = write(root, "blob", format!("line {i}\n").as_bytes());
        tree["files"][file] = blob.into();
        commit["tree"] = write(root, "tree", tree.to_string().as_bytes()).into();
        commit["parents"] = [tip].as_slice().into();
        commit["message"] = format!("c{i}").into();
        tip = write(root, "commit", commit.to_string().as_bytes());
        ids.push(tip.clone());
    }
    fs::write(root.join(file), format!("line {}\n", n - 1)).unwrap();
    refs["branches"][&on] = tip.into();
    fs::write(&at, refs.to_string()).unwrap();
    ids
}

fn place(root: &Path, id: &str) -> PathBuf {
    root.join(".sc/objects").join(&id[..2]).join(&id[2..])
}

fn read(root: &Path, kind: &str, id: &str) -> serde_json::Value {
    let raw = fs::read(place(root, id)).unwrap();
    serde_json::from_slice(raw.strip_prefix(format!("sc-{kind}\n").as_bytes()).unwrap()).unwrap()
}

fn write(root: &Path, kind: &str, data: &[u8]) -> String {
    let full = [format!("sc-{kind}\n").as_bytes(), data].concat();
    let id = sc::crypto::hex(blake3::hash(&full).as_bytes());
    let p = place(root, &id);
    if !p.exists() {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, full).unwrap();
    }
    id
}
