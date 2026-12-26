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

/// `python DIR` runs `DIR/__main__.py` with `DIR` first on the path (issue
/// #66).
#[test]
fn review51l_python_run_on_a_directory() {
    assert!(protects("python tools/audit", "tools/audit/__main__.py"));
    assert!(protects("python tools/audit", "tools/audit/json.py"));
}

/// The same however it is written, compiled, or as a zip file; and no more.
#[test]
fn t130_python_run_on_a_directory_however_it_is_written() {
    for c in [
        "python3.12 -B tools/audit",
        "python tools/audit/ --fast",
        "python -W error tools\\audit",
        "cd tools && python audit",
        "uv run tools/audit",
        "env python ./tools/audit",
    ] {
        for f in [
            "tools/audit/__main__.py",
            "tools/audit/__main__.pyc",
            "tools/audit/__pycache__/__main__.cpython-313.pyc",
            "tools/audit/json/__init__.py",
            "tools/audit",
        ] {
            assert!(protects(c, f), "{c} -> {f}");
        }
        assert!(!protects(c, "src/app.py"), "{c}");
        assert!(!protects(c, "tools/audit/notes.txt"), "{c}");
    }
    assert!(protects("python .", "__main__.py"));
    assert!(protects("python tools/audit.pyz", "tools/audit.pyz"));
    assert!(!protects("python tools/x.py", "tools/x.py/json.py"));
}

/// `python -c` runs what its code imports (issue #67).
#[test]
fn t130_python_code_on_the_command_line() {
    for (c, f) in [
        ("python -c 'import tools.runner'", "tools/runner.py"),
        ("python -c 'import tools.runner'", "tools/__init__.py"),
        (
            "python -c 'import tools.runner'",
            "tools/runner.cpython-313.so",
        ),
        ("python -c 'import tools.runner'", "json.py"),
        ("python -c 'import tools.runner'", "json/__init__.py"),
        ("python -c'import tools.runner'", "tools/runner.py"),
        ("python -Bc 'import tools.runner'", "tools/runner.py"),
        (
            "python -W error -c 'import tools.runner'",
            "tools/runner.py",
        ),
        (
            "python -c \"import os, tools.runner as r; r.main()\"",
            "tools/runner.py",
        ),
        (
            "python -c 'from tools import a, runner as r'",
            "tools/runner.py",
        ),
        (
            "python -c 'from tools.runner import main'",
            "tools/runner.py",
        ),
        (
            "python -c 'from tools import (a,\u{a0}runner)'",
            "tools/runner.py",
        ),
        ("python -c 'x = 1; import tools.runner'", "tools/runner.py"),
        (
            "python -c '__import__(\"tools.runner\")'",
            "tools/runner.py",
        ),
        (
            "python -c 'import importlib; importlib.import_module(\"tools.runner\")'",
            "tools/runner.py",
        ),
        (
            "python -c 'import runpy; runpy.run_path(\"tools/x.py\")'",
            "tools/x.py",
        ),
        (
            "python -c 'exec(open(\"tools/x.py\").read())'",
            "tools/x.py",
        ),
        (
            "python -c 'import sys; sys.path.insert(0,\"tools\"); import runner'",
            "tools/runner.py",
        ),
        (
            "python -c 'import os; os.chdir(\"tools\"); import runner'",
            "tools/runner.py",
        ),
        ("cd tools && python -c 'import runner'", "tools/runner.py"),
        ("uv run python -c 'import tools.runner'", "tools/runner.py"),
        (
            "sh -c \"python -c 'import tools.runner'\"",
            "tools/runner.py",
        ),
    ] {
        assert!(protects(c, f), "{c} -> {f}");
    }
    let c = "python -c 'import tools.runner; tools.runner.main()'";
    for f in ["tools/other.py", "src/runner.py", "src/json.py", "main.rs"] {
        assert!(!protects(c, f), "{c} -> {f}");
    }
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
