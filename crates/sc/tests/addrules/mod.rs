//! Shared by the tests of issue #44 (a branch's own rules file adds to
//! `main`'s).

use std::fs;
use std::path::Path;

/// Runs `f` with `main` hidden from this repository's branches, then puts it
/// back: work made by an `sc` from before issue #44 was built, or by a client
/// that skips its own checks (T55), where a branch's own rules file is all
/// that binds it. The journal keeps `main`, as it would then.
pub fn as_older_sc<T>(root: &Path, f: impl FnOnce() -> T) -> T {
    let p = root.join(".sc/refs.json");
    let read = || -> serde_json::Value { serde_json::from_slice(&fs::read(&p).unwrap()).unwrap() };
    let mut refs = read();
    let main = refs["branches"]
        .as_object_mut()
        .unwrap()
        .remove("main")
        .unwrap();
    fs::write(&p, refs.to_string()).unwrap();
    let out = f();
    let mut refs = read();
    refs["branches"]["main"] = main;
    fs::write(&p, refs.to_string()).unwrap();
    out
}
