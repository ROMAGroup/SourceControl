//! From the review of #77 (AgentEvals #177), re-committed by the author of
//! #77: a path that reaches the repository through a linked folder must name
//! the private file even when the folder it ends in does not exist yet.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::Path;

#[cfg(unix)]
fn sc(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .current_dir(dir)
        .env_remove("SC_VAULT_KEY")
        .env_remove("SC_VAULT_KEY_FILE")
        .env_remove("SC_VAULT_DIR")
        .args(args)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `alias` links to the repository; `secret/new/` does not exist. `sc why`
/// and `sc rules` must not answer Public for a file under `secret/`.
#[cfg(unix)]
#[test]
fn rv77_1_linked_folder_to_a_folder_not_made_yet_reads_private() {
    let d = tempfile::tempdir().unwrap();
    let top = fs::canonicalize(d.path()).unwrap();
    let root = top.join("repo");
    fs::create_dir(&root).unwrap();
    sc(&root, &["init"]);
    fs::write(
        root.join(".sc-visibility"),
        "public **\nprivate secret/**\n",
    )
    .unwrap();
    fs::create_dir(root.join("secret")).unwrap();
    std::os::unix::fs::symlink(&root, top.join("alias")).unwrap();
    let abs = top.join("alias/secret/new/plan.txt");
    let abs = abs.to_str().unwrap();
    let deep = top.join("alias/secret/a/b/plan.txt");
    let deep = deep.to_str().unwrap();
    let mut wrong = Vec::new();
    for p in [abs, deep, "../alias/secret/new/plan.txt"] {
        for cmd in ["why", "rules"] {
            let out = sc(&root, &[cmd, p]);
            if out.contains("Public") || !out.contains("Private") {
                wrong.push(format!("`sc {cmd} {p}`: {out}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
