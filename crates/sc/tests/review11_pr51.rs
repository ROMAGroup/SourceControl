//! Eleventh review of PR #51 (reviewer session_01DUMY7pwMbxoPcvxARi4DsF).
//! The tenth fix protects standard-library names beside `python -m` only.
//! The same trick works on the plain script form: Python puts the script's
//! own directory first on the search path, so when the audit script runs
//! `import json`, a planted `tools/json.py` loads instead of the standard
//! library. Checked with Python 3.11, 3.12 and 3.13 on Linux: an unchanged
//! `tools/runner.py` that imports json and exits 1 exited 0 with a planted
//! `tools/json.py`, under both `python tools/runner.py` and
//! `cd tools && python -m runner`. The tenth fix's note that the script form
//! loads none of the standard library from the script's directory is true
//! of Python's start-up only, not of the script's own imports.
//! Separately, a launcher in front of `python -m` (`uv run`, `poetry run`)
//! leaves the module itself unprotected, so the audit script can be edited.

fn protects(cmd: &str, path: &str) -> bool {
    sc::gov::Governance::parse(&format!("check c {cmd}\n"))
        .unwrap()
        .is_check_script(path)
}

/// A standard-library name beside a script run by path shadows the
/// script's own imports, exactly as beside `python -m`.
#[test]
fn review51k_script_form_stdlib_beside_script() {
    for f in [
        "tools/json.py",
        "tools/json.pyc",
        "tools/json/__init__.py",
        "tools/subprocess.py",
        "tools/pathlib.py",
    ] {
        assert!(protects("python tools/runner.py", f), "{f}");
        assert!(protects("python3 tools/runner.py", f), "{f}");
    }
}

/// Names added after 3.13 (3.14's `compression`, `annotationlib`) are on
/// the search path the same way; a fixed list goes stale with each release.
#[test]
fn review51k_names_newer_than_the_list() {
    for f in ["compression/__init__.py", "annotationlib.py"] {
        assert!(protects("python3 -m runner", f), "{f}");
    }
    assert!(protects(
        "python3 tools/runner.py",
        "tools/compression/__init__.py"
    ));
}

/// A launcher in front of `python -m` must not drop the module's own
/// protection: otherwise the audit script itself can be rewritten.
#[test]
fn review51k_launcher_before_python_m() {
    for c in [
        "uv run python -m runner",
        "uv run -m runner",
        "poetry run python -m runner",
        "pipenv run python -m runner",
    ] {
        assert!(protects(c, "runner.py"), "{c}");
    }
}

/// Guard: a file in another directory stays unprotected.
#[test]
fn review51k_other_directories_stay_precise() {
    assert!(!protects("python tools/runner.py", "docs/json.py"));
}
