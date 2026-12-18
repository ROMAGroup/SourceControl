//! Sixth review of PR #51 (reviewer session_01DUMY7q1E2jCdf7brT2xEoD).
//! The fifth fix keys "this can move the shell" on the exact words it
//! was shown. The same moves written another common way still leave the
//! next script protected only at the top, so a change can rewrite the
//! one that runs.

fn protects(cmd: &str, path: &str) -> bool {
    sc::gov::Governance::parse(&format!("check c {cmd}\n"))
        .unwrap()
        .is_check_script(path)
}

/// `sudo -D tools` is caught, but sudo (getopt) also takes the value
/// joined to the flag: `sudo -Dtools`.
#[test]
fn review51f_joined_wrapper_flag_value() {
    assert!(protects("sudo -Dtools ./a.sh", "tools/a.sh"));
    assert!(protects("sudo -Dtools python a.py", "tools/a.py"));
}

/// A script run in the same shell without its extension: PowerShell runs
/// `./setup` as setup.ps1 and keeps its Set-Location; cmd (which `sc`
/// uses on Windows) runs `tools\setup` as setup.bat and keeps its `cd`.
#[test]
fn review51f_same_shell_scripts_without_extension() {
    assert!(protects(r#"pwsh -c "./setup; python a.py""#, "tools/a.py"));
    assert!(protects(r"tools\setup & python a.py", "tools/a.py"));
}

/// An interpreter or shell handed a second script can run it anywhere,
/// like `find -execdir`. `sh -c 'tools/each.sh ./a.sh'` already fails
/// closed; the same command without `sh -c` does not.
#[test]
fn review51f_script_given_a_script() {
    assert!(protects("sh -c 'tools/each.sh ./a.sh'", "tools/sub/a.sh"));
    assert!(protects("bash tools/each.sh ./a.sh", "tools/sub/a.sh"));
    assert!(protects("python tools/each.py ./a.sh", "tools/sub/a.sh"));
    assert!(protects("node tools/each.js ./a.sh", "tools/sub/a.sh"));
}

/// bash sources `$BASH_ENV` before a non-interactive command, in the same
/// shell, so a `cd` there moves what follows.
#[test]
fn review51f_startup_file_settings() {
    assert!(protects("BASH_ENV=env.sh bash -c ./a.sh", "tools/a.sh"));
    assert!(protects("env BASH_ENV=env.sh bash -c ./a.sh", "tools/a.sh"));
}

/// Guards the run-together cmd spellings with a script that is not
/// itself a batch file (the fifth review's cases all end in `a.bat`,
/// which now fails closed on its own, so they pass without the fix).
/// Passes at 82eb9b1; fails if `cd_spelling`'s `cd/` loop is removed.
#[test]
fn review51f_cmd_cd_spellings_with_python() {
    assert!(protects("cd/d tools & python a.py", "tools/a.py"));
    assert!(protects("chdir/d tools & python a.py", "tools/a.py"));
    assert!(protects(
        r"cd tools\sub & cd..\other & python a.py",
        "tools/other/a.py"
    ));
}

/// Precision where nothing can move the script.
#[test]
fn review51f_plain_commands_stay_precise() {
    assert!(!protects("python tools/run.py --fast", "x/tools/run.py"));
    assert!(!protects("bash tools/run.sh -v", "x/tools/run.sh"));
    assert!(!protects("cargo build && ./a.sh", "tools/a.sh"));
    assert!(!protects("nice -n10 ./a.sh", "tools/a.sh"));
}

// Added by the author for the sixth review's sabotage runs: each fails if
// the code it names is removed.

/// `names_a_script`'s command-string branch.
#[test]
fn review51f_command_string_given_to_unknown_program() {
    assert!(protects(
        r#"git submodule foreach "./a.sh --fast""#,
        "tools/a.sh"
    ));
}

/// `names_a_script`'s `--flag=value` branch.
#[test]
fn review51f_script_as_flag_value() {
    assert!(protects("runner --script=./a.sh", "tools/a.sh"));
}

/// `. file` and `source file` protect the file even when its name does
/// not look like a script.
#[test]
fn review51f_sourced_file_is_protected() {
    assert!(protects("source ci/setup.rc && cargo test", "ci/setup.rc"));
    assert!(protects(". ci/setup.rc && cargo test", "ci/setup.rc"));
}

/// sudo's login shell starts in the home directory.
#[test]
fn review51f_sudo_login_shell() {
    assert!(protects("sudo -i ./a.sh", "tools/a.sh"));
}
