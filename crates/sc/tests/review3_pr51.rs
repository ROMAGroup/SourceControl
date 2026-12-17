//! Third review of PR #51 (reviewer session_01DUMY7oFCr3k4ZVKf42zVLQ).
//! Quoted command strings are now read, but the reader still loses track
//! of the directory a command moves to when it is written the usual
//! Windows or PowerShell way, so the script after it is protected at the
//! wrong path. On Windows `sc` runs every command through `cmd /C`, where
//! `cd /d dir` is the common spelling (handbook defect-patterns: test
//! every way to write the same thing).

fn has(cmd: &str, path: &str) -> bool {
    sc::gov::command_scripts(cmd).contains(&path.to_string())
}

#[test]
fn review51c_cmd_cd_d_and_chdir() {
    assert!(has(r#"cd /d tools && a.bat"#, "tools/a.bat"));
    assert!(has(r#"cmd /c "cd /D tools & python a.py""#, "tools/a.py"));
    assert!(has(r#"chdir tools && a.bat"#, "tools/a.bat"));
}

#[test]
fn review51c_shell_cd_with_flags() {
    assert!(has("cd -- tools && ./a.sh", "tools/a.sh"));
    assert!(has("cd -P tools && ./a.sh", "tools/a.sh"));
}

#[test]
fn review51c_powershell_set_location() {
    assert!(has(
        r#"pwsh -c "Set-Location tools; ./a.ps1""#,
        "tools/a.ps1"
    ));
    assert!(has(
        r#"pwsh -c "Set-Location -Path tools; ./a.ps1""#,
        "tools/a.ps1"
    ));
    assert!(has(r#"pwsh -c "sl tools; ./a.ps1""#, "tools/a.ps1"));
    assert!(has(
        r#"pwsh -c "Push-Location tools; ./a.ps1""#,
        "tools/a.ps1"
    ));
}
