//! Fourth review of PR #51 (reviewer session_01DUMY7owCuJ8Qq1c5ccwGUw).
//! The usual `cd` spellings are now followed, but a few common ways to
//! change directory still leave the script after them protected at the
//! wrong path, so a change can edit the real script unchecked. Where the
//! reader cannot tell which directory a script runs in, it should protect
//! it in each one it could be (fail closed), never pick one.

fn has(cmd: &str, path: &str) -> bool {
    sc::gov::command_scripts(cmd).contains(&path.to_string())
}

/// GNU `env -C DIR` / `--chdir=DIR` runs the command in DIR.
#[test]
fn review51d_env_chdir() {
    assert!(has("env -C tools ./a.sh", "tools/a.sh"));
    assert!(has("env --chdir=tools sh run.sh", "tools/run.sh"));
    assert!(has("env --chdir tools ./a.sh", "tools/a.sh"));
}

/// A shell keyword or group in front of `cd` does not hide the move.
#[test]
fn review51d_shell_keywords_before_cd() {
    assert!(has("{ cd tools; ./a.sh; }", "tools/a.sh"));
    assert!(has("if cd tools; then ./a.sh; fi", "tools/a.sh"));
    assert!(has("! cd tools || ./a.sh", "tools/a.sh"));
    assert!(has("while cd tools; do ./a.sh; break; done", "tools/a.sh"));
}

/// `pwsh -WorkingDirectory DIR` (`-wd`) starts in DIR.
#[test]
fn review51d_pwsh_working_directory() {
    assert!(has(
        "pwsh -WorkingDirectory tools -File a.ps1",
        "tools/a.ps1"
    ));
    assert!(has(r#"pwsh -wd tools -c "./a.ps1""#, "tools/a.ps1"));
}

/// On Windows `sc` runs every command through `cmd /C`, where `( )` only
/// groups and a `cd` inside it stays in force afterwards; under `sh` it
/// ends with the subshell. Protect the script in both places.
#[test]
fn review51d_group_cd_on_both_shells() {
    assert!(has("(cd tools && a.bat) & b.bat", "tools/b.bat"));
    assert!(has("(cd tools && a.bat) & b.bat", "b.bat"));
    assert!(has("(cd tools) && a.bat", "tools/a.bat"));
}
