//! Fifth review of PR #51 (reviewer session_01DUMY7qCm4dLNNvK7YnfeDZ).
//! Directories now fail closed for every move the reader recognises, but
//! it is still sure of a script's directory when something it does not
//! recognise can move it: a script run in the same shell, a program that
//! picks the directory its argument runs in, a wrapper flag it skips, or
//! cmd's and sh's other spellings of `cd`. Each case below protects the
//! script only at the top, so a change can rewrite the one that runs.

fn protects(cmd: &str, path: &str) -> bool {
    sc::gov::Governance::parse(&format!("check c {cmd}\n"))
        .unwrap()
        .is_check_script(path)
}

/// A script sourced, `call`ed or run in the same PowerShell session can
/// change directory for everything after it (`env.sh` here does `cd tools`).
#[test]
fn review51e_same_shell_scripts_can_move() {
    assert!(protects(". ./env.sh && ./a.sh", "tools/a.sh"));
    assert!(protects("source scripts/env.sh; ./a.sh", "tools/a.sh"));
    assert!(protects("call setup.bat & a.bat", "tools/a.bat"));
    assert!(protects(r#"pwsh -c "./setup.ps1; ./a.ps1""#, "tools/a.ps1"));
}

/// A program the reader does not know, or a wrapper flag it skips, can
/// choose the directory the script it is given runs in.
#[test]
fn review51e_program_picks_the_directory() {
    assert!(protects(
        "find tools -name '*.x' -execdir ./a.sh {} +",
        "tools/a.sh"
    ));
    assert!(protects("git submodule foreach ./a.sh", "lib/a.sh"));
    assert!(protects("start /D tools a.bat", "tools/a.bat"));
    assert!(protects("sudo -D tools ./a.sh", "tools/a.sh"));
}

/// cmd reads `cd/d`, `chdir/d` and `cd..\x` as `cd`; sh reads `c\d` as `cd`.
#[test]
fn review51e_other_cd_spellings() {
    assert!(protects("cd/d tools & a.bat", "tools/a.bat"));
    assert!(protects("chdir/d tools & a.bat", "tools/a.bat"));
    assert!(protects(
        r"cd tools\sub & cd..\other & a.bat",
        "tools/other/a.bat"
    ));
    assert!(protects(r"c\d tools && ./a.sh", "tools/a.sh"));
}

/// The fix should stay precise where nothing can move the script.
#[test]
fn review51e_plain_commands_stay_precise() {
    assert!(!protects("./ci.sh", "tools/ci.sh"));
    assert!(!protects("cargo build && ./a.sh", "tools/a.sh"));
    assert!(!protects("timeout 300 ./a.sh", "tools/a.sh"));
    assert!(!protects("./a.sh && ./b.sh", "tools/b.sh"));
}

/// A command nested deeper than the reader follows still protects the
/// scripts it names, wherever a file of that name sits; with the depth
/// guard turned off the script would be found only at the top.
#[test]
fn review51e_too_deep_fails_closed() {
    let mut cmd = String::from("./a.sh");
    for _ in 0..9 {
        cmd = format!(
            "sh -c \"{}\"",
            cmd.replace('\\', "\\\\").replace('"', "\\\"")
        );
    }
    assert!(protects(&cmd, "tools/a.sh"), "{cmd}");
    assert!(protects(&cmd, "deep/down/a.sh"), "{cmd}");
    assert!(sc::gov::command_scripts(&cmd).contains(&"*/a.sh".to_string()));
}
