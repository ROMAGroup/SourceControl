//! Seventh review of PR #51 (reviewer session_01DUMY7q1E2jCdf7brT2xEoD).
//! A setting in the command that changes where a named script is looked
//! up (`PYTHONPATH` for `python -m`, `PATH` for a bare script name)
//! moves the script that runs as surely as a `cd`, but the reader still
//! protects it only at the top.

fn protects(cmd: &str, path: &str) -> bool {
    sc::gov::Governance::parse(&format!("check c {cmd}\n"))
        .unwrap()
        .is_check_script(path)
}

/// `python -m runner` finds runner.py through PYTHONPATH first.
#[test]
fn review51g_pythonpath_moves_a_module() {
    assert!(protects(
        "PYTHONPATH=tools python -m runner",
        "tools/runner.py"
    ));
    assert!(protects(
        "env PYTHONPATH=tools python -m runner",
        "tools/runner.py"
    ));
    assert!(protects(
        "export PYTHONPATH=tools && python -m runner",
        "tools/runner.py"
    ));
}

/// sh runs a bare `a.sh` from PATH, never from the current directory.
#[test]
fn review51g_path_moves_a_bare_script() {
    assert!(protects("PATH=tools:$PATH a.sh", "tools/a.sh"));
    assert!(protects("export PATH=tools:$PATH; a.sh", "tools/a.sh"));
}

/// Guards the sixth fix's `-m` branch (removing it broke no test).
/// Passes at 184fb5a.
#[test]
fn review51g_module_given_a_script() {
    assert!(protects("python -m each ./a.sh", "tools/sub/a.sh"));
}

/// Precision without a search-path setting.
#[test]
fn review51g_plain_module_stays_precise() {
    assert!(!protects("python -m runner", "tools/runner.py"));
    assert!(!protects("RUST_LOG=debug ./a.sh", "tools/a.sh"));
}

// Added by the author: the non-blocking cases from the seventh review.

/// cmd and PowerShell try their own endings on a name that already has a
/// dot, and PATHEXT picks which.
#[test]
fn review51g_name_with_other_ending() {
    assert!(protects(r"tools\setup.local & python a.py", "tools/a.py"));
    assert!(protects("set PATHEXT=.X&& a & python a.py", "tools/a.py"));
}
