//! Commits as an older `sc` would write them, object by object: one that does
//! not know the shape of a secret, or that rules which open wait for a yes.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Made up, and never whole in this file.
pub fn secret() -> String {
    let v = ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ3bC5"].concat();
    format!("TOKEN = \"{v}\"\n")
}

fn object(root: &Path, kind: &str, data: &[u8]) -> String {
    let mut full = format!("sc-{kind}\n").into_bytes();
    full.extend_from_slice(data);
    let id = sc::crypto::hex(blake3::hash(&full).as_bytes());
    let p = root.join(".sc/objects").join(&id[..2]);
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join(&id[2..]), full).unwrap();
    id
}

fn tree(root: &Path, files: &BTreeMap<String, String>) -> String {
    let mut here = BTreeMap::new();
    let mut subs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (p, text) in files {
        match p.split_once('/') {
            None => {
                here.insert(p.clone(), object(root, "blob", text.as_bytes()));
            }
            Some((d, rest)) => {
                let d = subs.entry(d.into()).or_default();
                d.insert(rest.into(), text.clone());
            }
        }
    }
    let dirs: BTreeMap<_, _> = subs.iter().map(|(d, f)| (d, tree(root, f))).collect();
    let t = serde_json::json!({ "files": here, "dirs": dirs }).to_string();
    object(root, "tree", t.as_bytes())
}

/// Puts `branch` of `root` at a new commit with these files.
pub fn commit(
    root: &Path,
    branch: &str,
    parents: &[&str],
    files: &BTreeMap<String, String>,
    message: &str,
) -> String {
    let t = tree(root, files);
    let c = serde_json::json!({ "format": 2, "parents": parents, "tree": t,
        "message": message, "by": {"person": "ann"}, "time": 9 });
    let id = object(root, "commit", c.to_string().as_bytes());
    let p = root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"][branch] = id.clone().into();
    fs::write(&p, refs.to_string()).unwrap();
    id
}
