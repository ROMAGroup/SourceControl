//! Tenth review of PR #51 (reviewer session_01DUMY7ry1PKgwq1dcgpeVWS).
//! The ninth fix protects every form of the module `python -m` names, but
//! `-m` puts the command's directory first on Python's search path before
//! Python's own module runner imports its helpers. A standard-library name
//! planted there runs before the module, with the module unchanged.
//! Checked with Python 3.11, 3.12 and 3.13 on Linux: a planted types.py,
//! importlib.py, importlib/__init__.py or sourceless types.pyc beside an
//! unchanged runner.py ran first under `python -m runner` and could exit 0
//! (a clean audit). 3.11 and 3.12 also load warnings, functools,
//! collections, threading, operator, keyword, reprlib, _weakrefset (3.11:
//! contextlib) this way. The plain script form (`python tools/runner.py`)
//! loaded none of the standard library from tools/ on any of the three.

fn protects(cmd: &str, path: &str) -> bool {
    sc::gov::Governance::parse(&format!("check c {cmd}\n"))
        .unwrap()
        .is_check_script(path)
}

/// Python's module runner imports `types` and `importlib` after the
/// command's directory is first on the search path (3.11 to 3.13).
#[test]
fn review51j_runner_helpers_beside_module() {
    for f in [
        "types.py",
        "types.pyc",
        "types/__init__.py",
        "importlib.py",
        "importlib/__init__.py",
        "importlib/util.py",
    ] {
        assert!(protects("python -m runner", f), "{f}");
        assert!(protects("python3 -m pkg.runner", f), "{f}");
    }
}

/// Older versions load more of the standard library at that point; the
/// list differs by version, so a fixed short list misses some.
#[test]
fn review51j_older_versions_load_more() {
    for f in ["warnings.py", "functools.py", "collections/__init__.py"] {
        assert!(protects("python3.11 -m runner", f), "{f}");
    }
}

/// The same holds in every directory the command can run in.
#[test]
fn review51j_follows_directory_moves() {
    assert!(protects("cd tools && python -m runner", "tools/types.py"));
}

/// Guard: a name that is not the standard library's stays unprotected.
#[test]
fn review51j_other_names_stay_precise() {
    assert!(!protects("python -m runner", "helpers.py"));
}
