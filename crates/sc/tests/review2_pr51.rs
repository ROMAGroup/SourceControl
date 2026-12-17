//! Second review of PR #51 (reviewer session_01DUMY7phMk4U5RSGjQLxNrx).
//! The fix for the first review protects scripts behind `sh -c '...'`
//! spellings, and says "any word that names a script by path counts,
//! wherever it stands". A command string given to another interpreter
//! (`cmd /c "..."`, `pwsh -Command "..."`) still hides the script: the
//! whole string is taken as one path. These are the Windows forms of the
//! `sh -c` spellings the first review asked for.

fn has(cmd: &str, path: &str) -> bool {
    sc::gov::command_scripts(cmd).contains(&path.to_string())
}

#[test]
fn review51b_cmd_c_command_string() {
    assert!(has(r#"cmd /c "python tools\a.py""#, "tools/a.py"));
    assert!(has(r#"cmd /c "tools\a.bat --fast""#, "tools/a.bat"));
    assert!(has(r#"cmd.exe /d /c "cd tools && a.bat""#, "tools/a.bat"));
}

#[test]
fn review51b_powershell_command_string() {
    assert!(has(r#"pwsh -Command "./tools/a.ps1 -Fast""#, "tools/a.ps1"));
    assert!(has(r#"pwsh -c "python tools/a.py""#, "tools/a.py"));
    assert!(has(
        r#"powershell -NoProfile -Command "& ./tools/a.ps1""#,
        "tools/a.ps1"
    ));
}
