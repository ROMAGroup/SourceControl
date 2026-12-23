//! From the third review (a4427f8): a branch undone down to no commit at all.
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn sc(top: &Path, d: &Path, a: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
    for (k, _) in std::env::vars().filter(|(k, _)| k.starts_with("SC_")) {
        c.env_remove(k);
    }
    c.args(a)
        .current_dir(d)
        .env("HOME", top)
        .env("SC_PERSON", "pat")
        .output()
        .unwrap()
}
fn ok(top: &Path, d: &Path, a: &[&str]) {
    let o = sc(top, d, a);
    assert!(
        o.status.success(),
        "{a:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A person closed `p`. An agent undoes all there is (in a fresh clone that is
/// one step) and makes a "first" commit with open rules: nobody was asked.
#[test]
fn hole_a_first_commit_after_undoing_everything() {
    for clone in [false, true] {
        let t = tempfile::tempdir().unwrap();
        let (top, mut d) = (t.path(), t.path().join("r"));
        ok(top, top, &["init", "r"]);
        fs::write(d.join("x"), "1\n").unwrap();
        fs::write(d.join(".sc-visibility"), "public **\nprivate p/**\n").unwrap();
        ok(top, &d, &["commit", "-m", "a person closes p"]);
        if clone {
            ok(top, top, &["clone", "r", "c"]);
            d = top.join("c");
        }
        sc(top, &d, &["--agent", "bot", "undo"]);
        fs::write(d.join(".sc-visibility"), "public **\n").unwrap();
        let o = sc(top, &d, &["--agent", "bot", "commit", "-m", "first"]);
        assert!(
            !o.status.success(),
            "clone {clone}: opened, and nobody was asked"
        );
        // The closed rules go through, and so does a person who agrees.
        ok(top, &d, &["commit", "-m", "first", "--allow-exposure"]);
    }
}
