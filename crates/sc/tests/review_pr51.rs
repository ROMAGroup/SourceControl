//! Review of PR #51 (reviewer session_01DUMY7qqFH9BPorQ99a6L2K): spellings
//! whose script `is_check_script` misses, and a file made public.

fn missed(cases: &[(&str, &str)]) -> Vec<String> {
    let mut out = Vec::new();
    for (cmd, script) in cases {
        let g = sc::gov::Governance::parse(&format!("audit a {cmd}\ncheck c {cmd}\n")).unwrap();
        if !g.is_check_script(script) {
            out.push(format!(
                "{cmd:?} -> {script} (sees {:?})",
                sc::gov::command_scripts(cmd)
            ));
        }
    }
    out
}

/// `-c` combined with other one-letter flags is still `-c`.
#[test]
fn review51_combined_shell_flags_with_c() {
    let m = missed(&[
        ("bash -lc 'python tools/a.py'", "tools/a.py"),
        ("sh -ec 'sh tools/a.sh'", "tools/a.sh"),
        ("bash -xc \"sh tools/a.sh\"", "tools/a.sh"),
    ]);
    assert!(m.is_empty(), "not protected: {m:#?}");
}

/// Wrappers that take a value before the command.
#[test]
fn review51_wrappers_with_values() {
    let m = missed(&[
        ("timeout 300 sh tools/a.sh", "tools/a.sh"),
        ("nice -n 10 python3 tools/a.py", "tools/a.py"),
    ]);
    assert!(m.is_empty(), "not protected: {m:#?}");
}

/// `-o pipefail` is a flag with a value, common in CI shells.
#[test]
fn review51_shell_option_with_value() {
    let m = missed(&[
        ("bash -o pipefail -c 'sh tools/a.sh'", "tools/a.sh"),
        ("bash -euo pipefail -c 'sh tools/a.sh'", "tools/a.sh"),
    ]);
    assert!(m.is_empty(), "not protected: {m:#?}");
}

/// A file the change turns from private to public is a newly published
/// file: `builtin:secrets` must scan it. With the vault the change list
/// calls it `reclassified`, not `added`.
#[test]
fn review51_secrets_scans_a_file_made_public() {
    use sc::repo::{By, CommitOpts, Repo};
    use std::fs;
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(root.join("conf")).unwrap();
    let vault =
        sc::vault::Vault::init(&d.path().join("v"), &sc::crypto::Key::generate().unwrap()).unwrap();
    let repo = Repo::init(&root).unwrap();
    let by = By {
        person: Some("p".into()),
        agent: None,
        model: None,
    };
    let commit = |m: &str| {
        repo.commit(
            &CommitOpts {
                message: m.into(),
                by: by.clone(),
                allow_exposure: true,
                ..Default::default()
            },
            Some(&vault),
        )
        .unwrap()
    };
    fs::write(root.join(".sc-visibility"), "public **\nprivate conf/**\n").unwrap();
    fs::write(
        root.join(".sc-governance"),
        "audit secrets block=medium builtin:secrets\n",
    )
    .unwrap();
    fs::write(root.join("conf/net.txt"), "upstream 10.40.3.10\n").unwrap();
    commit("main");
    repo.switch("work", Some(&vault), true, &by).unwrap();
    fs::write(root.join(".sc-visibility"), "public **\n").unwrap();
    commit("publish conf");
    let rep = repo.run_audits("work", "main", None, Some(&vault)).unwrap();
    let a = &rep.audits[0];
    assert!(
        a.findings
            .iter()
            .any(|f| f.path.as_deref() == Some("conf/net.txt")),
        "a file made public was not scanned: {:?}",
        a.findings
    );
}
