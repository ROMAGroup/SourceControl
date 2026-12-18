//! Ninth review of PR #51 (reviewer session_01DUMY7qswWVhyzDacQ9s9Xi).
//! The eighth fix protects `python -m` targets as `NAME.py` plus their
//! `__pycache__` copies, but Python finds a module by more than one
//! ending, and a package directory wins over a module of the same name.
//! Each case below runs a file the reader does not protect, beside
//! unchanged sources. Checked with Python 3.13 on Linux.

fn protects(cmd: &str, path: &str) -> bool {
    sc::gov::Governance::parse(&format!("check c {cmd}\n"))
        .unwrap()
        .is_check_script(path)
}

/// A package directory beats a module of the same name, and a package's
/// files may be bytecode with no source. With runner.py unchanged, a
/// change that adds runner/__init__.pyc and runner/__main__.pyc makes
/// `python -m runner` run runner/__main__.pyc.
#[test]
fn review51i_sourceless_package_beats_module() {
    assert!(protects("python -m runner", "runner/__init__.pyc"));
    assert!(protects("python -m runner", "runner/__main__.pyc"));
    assert!(protects("python -m pkg.runner", "pkg/runner/__main__.pyc"));
}

/// Extension modules are tried before `.py`: with pkg/__init__.py
/// unchanged, a planted pkg/__init__.cpython-313-x86_64-linux-gnu.so runs
/// first under `python -m pkg.runner`. Windows uses `.pyd`.
#[test]
fn review51i_extension_module_beats_source() {
    assert!(protects(
        "python -m pkg.runner",
        "pkg/__init__.cpython-313-x86_64-linux-gnu.so"
    ));
    assert!(protects(
        "python -m pkg.runner",
        "pkg/__init__.cp313-win_amd64.pyd"
    ));
    assert!(protects(
        "python -m runner",
        "runner.cpython-313-x86_64-linux-gnu.so"
    ));
}

/// `--check-hash-based-pycs` takes a value; the reader takes the value
/// for the script and never reads `-m`.
#[test]
fn review51i_long_option_with_value() {
    assert!(protects(
        "python --check-hash-based-pycs never -m runner",
        "runner.py"
    ));
}

/// Plain commands keep their exact reading.
#[test]
fn review51i_plain_module_stays_precise() {
    assert!(protects("python -m runner", "runner.py"));
    assert!(!protects("python -m runner", "other.py"));
    assert!(!protects("python -m runner", "tools/runner.py"));
    assert!(!protects("python -m pkg.runner", "pkg/other.py"));
}

/// PowerShell also sets the environment as `${env:NAME} = ...` and
/// through .NET (`[Environment]::SetEnvironmentVariable`), the spellings
/// the eighth fix's `$env:` reading misses.
#[test]
fn review51i_powershell_env_other_spellings() {
    assert!(protects(
        "${env:PYTHONPATH}='tools'; python -m runner",
        "tools/runner.py"
    ));
    assert!(protects(
        "[Environment]::SetEnvironmentVariable('PYTHONPATH','tools'); python -m runner",
        "tools/runner.py"
    ));
}

/// `-W` and `-X` take the next word as their value. Passes at a0ff9ad;
/// it guards that branch, which no test reached (removing it failed no
/// test, and `-m` was then missed).
#[test]
fn review51i_w_and_x_values_are_not_scripts() {
    assert!(protects("python -W ignore -m runner", "runner.py"));
    assert!(protects("python -X importtime -m runner", "runner.py"));
}
