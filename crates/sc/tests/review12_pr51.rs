//! Twelfth review of PR #51 (reviewer session_01DUMY7rUdKirPmTJb3pGsMV).
//! The eleventh fix protects a Python script's whole directory, but only
//! when the command's program word is `python`/`py`. The same script run
//! any other way still has its directory first on Python's search path,
//! so a planted `tools/json.py` still runs first. Checked with Python 3.13
//! and uv on Linux: an unchanged `tools/runner.py` (shebang
//! `#!/usr/bin/env python3`) that imports json and exits 1 exited 0 with
//! a planted `tools/json.py` under `./tools/runner.py`,
//! `uv run tools/runner.py` and `uv run --no-project tools/runner.py`.
//! Separately, `uvx` (`uv tool run`) and `pipx run` are launchers too.

fn protects(cmd: &str, path: &str) -> bool {
    sc::gov::Governance::parse(&format!("check c {cmd}\n"))
        .unwrap()
        .is_check_script(path)
}

/// A Python script run without the word `python` in front: directly
/// (shebang), through a launcher's `run`, or by another Python.
#[test]
fn review51l_python_script_without_python_word() {
    for c in [
        "./tools/runner.py",
        "tools/runner.py",
        "uv run tools/runner.py",
        "uv run --no-project tools/runner.py",
        "pdm run tools/runner.py",
        "poetry run ./tools/runner.py",
        "pypy3 tools/runner.py",
    ] {
        for f in [
            "tools/json.py",
            "tools/json/__init__.py",
            "tools/helpers.py",
        ] {
            assert!(protects(c, f), "{c} -> {f}");
        }
    }
}

/// `uvx` is `uv tool run`, which is already read through; `pipx run` is
/// the same kind of launcher. Their config must not be left editable.
#[test]
fn review51l_uvx_and_pipx_are_launchers() {
    assert!(protects("uv tool run --from . audit", "pyproject.toml"));
    assert!(protects("uvx --from . audit", "pyproject.toml"));
    assert!(protects("pipx run --spec . audit", "pyproject.toml"));
}

/// Guard: a shell script's directory gets no Python protection.
#[test]
fn review51l_shell_scripts_stay_precise() {
    assert!(!protects("./tools/run.sh", "tools/json.py"));
    assert!(!protects("bash tools/run.sh", "tools/json.py"));
}

/// Separate, older gap (suggested as an issue, not blocking this PR):
/// `python DIR` runs `DIR/__main__.py` with `DIR` first on the path, and
/// neither is protected today.
#[test]
#[ignore = "separate gap: python run on a directory or zip; file as an issue"]
fn review51l_python_run_on_a_directory() {
    assert!(protects("python tools/audit", "tools/audit/__main__.py"));
    assert!(protects("python tools/audit", "tools/audit/json.py"));
}

// Author's guards for the twelfth fix.

/// A launcher's lock file picks what each import installs from.
#[test]
fn review51l_launcher_lock_files() {
    assert!(protects("uv run -m runner", "uv.lock"));
    assert!(protects("poetry run ./tools/runner.py", "poetry.lock"));
    assert!(protects("uvx --from . audit", "uv.lock"));
}

/// `python -m` still names its module only, not its whole directory: the
/// earlier reviews' precision guards hold.
#[test]
fn review51l_module_form_unchanged() {
    assert!(protects("python -m runner", "runner.py"));
    assert!(!protects("python -m runner", "helpers.py"));
    assert!(protects("pypy3 -m runner", "runner.py"));
}
