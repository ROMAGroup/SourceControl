//! Thirteenth review of PR #51 (reviewer session_01DUMY7ryQwbJFbfP3Hhe9B4).
//! The twelfth fix protects a Python script's directory when its name ends
//! in `.py`/`.pyw`. A Python script with no extension, run through its
//! shebang (`#!/usr/bin/env python3`), still has its directory first on
//! Python's search path. Checked with Python 3.13 on Linux: an unchanged
//! `tools/runner` that imports json and exits 1 exited 0 with a planted
//! `tools/json.py`, and exited 1 again under `PYTHONSAFEPATH=1`.

fn protects(cmd: &str, path: &str) -> bool {
    sc::gov::Governance::parse(&format!("audit a block=never timeout=60 {cmd}\n"))
        .unwrap()
        .is_check_script(path)
}

/// A path run with no extension may be a Python script (shebang): its
/// directory's Python files must be protected like `./tools/runner.py`'s.
#[test]
fn review51m_extensionless_script_directory() {
    for c in ["./tools/runner", "tools/runner", "bin/audit --strict"] {
        let dir = if c.starts_with("bin") { "bin" } else { "tools" };
        for f in ["json.py", "json/__init__.py", "helpers.py"] {
            let p = format!("{dir}/{f}");
            assert!(protects(c, &p), "{c} -> {p}");
        }
    }
}

// Author's guards for the thirteenth fix.

/// A file with some other ending run by path may also be Python through
/// its shebang; a known script ending stays precise.
#[test]
fn review51m_other_endings() {
    assert!(protects("tools/runner.local", "tools/json.py"));
    assert!(!protects("./tools/run.sh", "tools/json.py"));
    // A bare name is looked up on PATH, not run from here.
    assert!(!protects("runner", "json.py"));
}
