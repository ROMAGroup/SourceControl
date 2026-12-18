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

// Author's guards for the eleventh fix.

/// The whole script directory counts, but only files Python can import,
/// and only at that level or as a package's `__init__`.
#[test]
fn review51k_script_dir_is_python_files_only() {
    let c = "python tools/runner.py";
    for f in [
        "tools/helpers.py",
        "tools/yaml.py",
        "tools/fast.cpython-313-x86_64-linux-gnu.so",
        "tools/fast.cp313-win_amd64.pyd",
        "tools/__pycache__/helpers.cpython-313.pyc",
        "tools/lib/__init__.py",
        "tools/lib/__pycache__/__init__.cpython-313.pyc",
    ] {
        assert!(protects(c, f), "{f}");
    }
    for f in [
        "tools/README.md",
        "tools/data.json",
        "tools/lib/other.py",
        "x.py",
    ] {
        assert!(!protects(c, f), "{f}");
    }
    // A script at the top: its directory is the top.
    assert!(protects("python runner.py", "json.py"));
    assert!(!protects("python runner.py", "tools/json.py"));
}

/// A launcher's own flags and config: a value before the command, and the
/// files that can name scripts or set the path.
#[test]
fn review51k_launcher_flags_and_config() {
    assert!(protects(
        "uv run --with requests python -m runner",
        "runner.py"
    ));
    assert!(protects(
        "poetry run python tools/runner.py",
        "tools/json.py"
    ));
    assert!(protects("uv run -m runner", "pyproject.toml"));
    assert!(protects("pdm run python -m runner", "tools/pyproject.toml"));
    // Not a launcher's `run`: nothing extra.
    assert!(!protects("python -m runner", "pyproject.toml"));
}
