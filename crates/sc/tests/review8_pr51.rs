//! Eighth review of PR #51 (reviewer session_01DUMY7ri6CUYcDMPqWRqhrc).
//! The seventh fix reads `NAME=value` search-path settings, but only in
//! that exact spelling and case, and `python -m` only as `-m NAME`.
//! Each case below runs a file other than the one the reader protects.
//! Every assertion fails at 5dfaaa3.

fn protects(cmd: &str, path: &str) -> bool {
    sc::gov::Governance::parse(&format!("check c {cmd}\n"))
        .unwrap()
        .is_check_script(path)
}

/// Windows environment names ignore case: cmd's `set pythonpath=tools`
/// and a `PythonPath=` setting both set PYTHONPATH.
#[test]
fn review51h_setting_name_in_any_case() {
    assert!(protects(
        "set pythonpath=tools&& python -m runner",
        "tools/runner.py"
    ));
    assert!(protects(
        "PythonPath=tools python -m runner",
        "tools/runner.py"
    ));
}

/// PowerShell sets the environment through `$env:` and the env: drive.
#[test]
fn review51h_powershell_env() {
    assert!(protects(
        "$env:PYTHONPATH='tools'; python -m runner",
        "tools/runner.py"
    ));
    assert!(protects(
        "$env:PYTHONPATH = 'tools'; python -m runner",
        "tools/runner.py"
    ));
    assert!(protects(
        "Set-Item env:PYTHONPATH tools; python -m runner",
        "tools/runner.py"
    ));
}

/// bash's `+=` appends to a setting: `NAME+=value cmd` and `export NAME+=`.
#[test]
fn review51h_append_setting() {
    assert!(protects(
        "PYTHONPATH+=tools python -m runner",
        "tools/runner.py"
    ));
    assert!(protects(
        "export PYTHONPATH+=tools; python -m runner",
        "tools/runner.py"
    ));
    assert!(protects("export PATH+=:tools; a.sh", "tools/a.sh"));
}

/// `-m` joined to its value or grouped with other flags: runner.py runs
/// (checked with Python 3.13: `python3 -mrunner`, `python3 -Bm runner`).
#[test]
fn review51h_joined_or_grouped_m() {
    assert!(protects("python -mrunner", "runner.py"));
    assert!(protects("python -Bm runner", "runner.py"));
}

/// Importing `pkg.runner` runs pkg/__init__.py first.
#[test]
fn review51h_parent_package_init() {
    assert!(protects("python -m pkg.runner", "pkg/__init__.py"));
}

/// A compiled `__pycache__/runner.cpython-*.pyc` made with
/// `py_compile --invalidation-mode unchecked-hash` is loaded by
/// `python -m runner` without looking at runner.py (checked with Python
/// 3.13: an unchanged runner.py, a planted .pyc, the .pyc's code ran).
#[test]
fn review51h_unchecked_bytecode() {
    assert!(protects(
        "python -m runner",
        "__pycache__/runner.cpython-313.pyc"
    ));
    assert!(protects(
        "python -m pkg.runner",
        "pkg/__pycache__/runner.cpython-313.pyc"
    ));
}
