//! From the review of #79 (AgentEvals #192), written by the author of #79:
//! T137 says a path names the file the operating system would open, links
//! included, and that a path outside the repository is refused. These hold
//! `sc why` and `sc rules` to both.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Output;

#[cfg(unix)]
fn sc(dir: &Path, args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .current_dir(dir)
        .env_remove("SC_VAULT_KEY")
        .env_remove("SC_VAULT_KEY_FILE")
        .env_remove("SC_VAULT_DIR")
        .args(args)
        .output()
        .unwrap()
}

/// A repository in `<tmp>/repo` where everything is public except
/// `secret/`, which holds `plan.txt` and an empty `inner/` folder.
#[cfg(unix)]
fn repo() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(d.path()).unwrap().join("repo");
    fs::create_dir(&root).unwrap();
    assert!(sc(&root, &["init"]).status.success());
    fs::write(
        root.join(".sc-visibility"),
        "public **\nprivate secret/**\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("secret/inner")).unwrap();
    fs::create_dir(root.join("docs")).unwrap();
    fs::write(root.join("secret/plan.txt"), "p").unwrap();
    (d, root)
}

/// Links inside the repository: `docs/k` to `secret`, `docs/deep` to
/// `secret/inner`. Each path below reaches a file under `secret/`, so both
/// commands must call it private.
#[cfg(unix)]
#[test]
fn rv79_1_a_link_inside_the_repository_into_a_private_folder_reads_private() {
    let (_d, root) = repo();
    std::os::unix::fs::symlink("../secret", root.join("docs/k")).unwrap();
    std::os::unix::fs::symlink("../secret/inner", root.join("docs/deep")).unwrap();
    let mut wrong = Vec::new();
    for p in [
        "docs/k/plan.txt",
        "docs/k/not-yet/plan.txt",
        "docs/deep/../plan.txt",
        "./docs/k/./inner/../plan.txt",
    ] {
        for cmd in ["why", "rules"] {
            let out = String::from_utf8_lossy(&sc(&root, &[cmd, p]).stdout).into_owned();
            if !out.contains("Private") || out.contains("Public") {
                wrong.push(format!("`sc {cmd} {p}`: {out}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Paths outside the repository get no class: a file beside it, named
/// absolute and relative, and a path through a link beside it to a folder
/// beside it. Each command says the path is outside and fails.
#[cfg(unix)]
#[test]
fn rv79_2_a_path_outside_the_repository_is_refused() {
    let (_d, root) = repo();
    let top = root.parent().unwrap().to_path_buf();
    fs::write(top.join("beside.txt"), "b").unwrap();
    fs::create_dir(top.join("near")).unwrap();
    std::os::unix::fs::symlink(top.join("near"), top.join("via")).unwrap();
    let abs = top.join("beside.txt");
    let mut wrong = Vec::new();
    for p in [abs.to_str().unwrap(), "../beside.txt", "../via/plan.txt"] {
        for cmd in ["why", "rules"] {
            let o = sc(&root, &[cmd, p]);
            let out = String::from_utf8_lossy(&o.stdout).into_owned();
            if o.status.success() || out.contains("Public") || !out.contains("outside") {
                wrong.push(format!("`sc {cmd} {p}` ({}): {out}", o.status));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A link whose folder is not made yet, inside the repository or beside
/// it, that points into `secret/`: a path through it is the private file it
/// will be once the folder is made.
#[cfg(unix)]
#[test]
fn rv79_3_a_dangling_link_into_the_repository_reads_private() {
    let (_d, root) = repo();
    let top = root.parent().unwrap().to_path_buf();
    std::os::unix::fs::symlink(root.join("secret/later"), root.join("docs/soon")).unwrap();
    std::os::unix::fs::symlink(root.join("secret/later"), top.join("loose")).unwrap();
    for p in ["docs/soon/plan.txt", "../loose/plan.txt"] {
        for cmd in ["why", "rules"] {
            let out = String::from_utf8_lossy(&sc(&root, &[cmd, p]).stdout).into_owned();
            assert!(
                out.contains("secret/later/plan.txt") && out.contains("Private"),
                "`sc {cmd} {p}`: {out}"
            );
        }
    }
}

/// From the second review of #79 (AgentEvals #197): a folder that does not
/// exist, then `..`, then a link. `docs/nothere/..` is `docs`, so the link
/// after it must still be followed into `secret/`.
#[cfg(unix)]
#[test]
fn rv79_4_a_missing_folder_then_dotdot_then_a_link_reads_private() {
    let (_d, root) = repo();
    std::os::unix::fs::symlink("../secret", root.join("docs/k")).unwrap();
    let mut wrong = Vec::new();
    for p in [
        "docs/nothere/../k/plan.txt",
        "docs/a/b/../../k/plan.txt",
        "nothere/../docs/k/inner/../plan.txt",
    ] {
        for cmd in ["why", "rules"] {
            let out = String::from_utf8_lossy(&sc(&root, &[cmd, p]).stdout).into_owned();
            if !out.contains("secret/") || !out.contains("Private") || out.contains("Public") {
                wrong.push(format!("`sc {cmd} {p}`: {out}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Links that loop (one to itself, two to each other) inside `secret/`:
/// each command must finish with an answer, not crash, and the path is
/// still private.
#[cfg(unix)]
#[test]
fn rv79_5_a_link_loop_ends_with_an_answer() {
    let (_d, root) = repo();
    std::os::unix::fs::symlink("me", root.join("secret/me")).unwrap();
    std::os::unix::fs::symlink("two", root.join("secret/one")).unwrap();
    std::os::unix::fs::symlink("one", root.join("secret/two")).unwrap();
    std::os::unix::fs::symlink("../secret", root.join("docs/k")).unwrap();
    let mut wrong = Vec::new();
    for p in [
        "docs/k/me/plan.txt",
        "docs/k/one/plan.txt",
        "secret/two/../plan.txt",
    ] {
        for cmd in ["why", "rules"] {
            let o = sc(&root, &[cmd, p]);
            let out = String::from_utf8_lossy(&o.stdout).into_owned();
            if o.status.code().is_none() || !out.contains("Private") || out.contains("Public") {
                wrong.push(format!("`sc {cmd} {p}` ({}): {out}", o.status));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// From the third review of #79 (AgentEvals #213): a link whose own target
/// passes through a folder that does not exist and back out
/// (`docs/hop -> gone/../real`) lands on the real `docs/real`, and a link
/// after it (`docs/real/k -> ../../secret`) must still be followed. Typed
/// out the same way, the path reads private too.
#[cfg(unix)]
#[test]
fn rv79_6_a_link_through_a_missing_folder_then_a_link_reads_private() {
    let (_d, root) = repo();
    fs::create_dir(root.join("docs/real")).unwrap();
    std::os::unix::fs::symlink("gone/../real", root.join("docs/hop")).unwrap();
    std::os::unix::fs::symlink("../../secret", root.join("docs/real/k")).unwrap();
    let mut wrong = Vec::new();
    for p in ["docs/hop/k/plan.txt", "docs/gone/../real/k/plan.txt"] {
        for cmd in ["why", "rules"] {
            let out = String::from_utf8_lossy(&sc(&root, &[cmd, p]).stdout).into_owned();
            if !out.contains("secret/plan.txt")
                || !out.contains("Private")
                || out.contains("Public")
            {
                wrong.push(format!("`sc {cmd} {p}`: {out}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
