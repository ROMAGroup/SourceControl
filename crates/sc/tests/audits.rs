//! Audits and red teams (`audit` lines in `.sc-governance`, `sc audits`):
//! built-ins, the custom-audit protocol, and failing closed. Threat ids
//! (`t129_...` onwards) match docs/security/threat-model.md.

use sc::audit::Severity;
use sc::repo::{AuditReport, By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    _d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
}

fn person() -> By {
    By {
        person: Some("p".into()),
        agent: None,
        model: None,
    }
}

fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn commit(e: &Env, msg: &str) -> String {
    e.repo
        .commit(
            &CommitOpts {
                message: msg.into(),
                by: person(),
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .id
}

/// A repository whose `main` has these rules and files, then a branch
/// `work` with `change` applied on top.
fn setup(rules: &str, main_files: &[(&str, &str)], change: &[(&str, &str)]) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let e = Env { _d: d, root, repo };
    put(&e.root, ".sc-visibility", "public **\n");
    put(&e.root, ".sc-governance", rules);
    for (p, s) in main_files {
        put(&e.root, p, s);
    }
    commit(&e, "main");
    e.repo.switch("work", None, true, &person()).unwrap();
    for (p, s) in change {
        put(&e.root, p, s);
    }
    if !change.is_empty() {
        commit(&e, "work");
    }
    e
}

fn audits(e: &Env) -> AuditReport {
    e.repo.run_audits("work", "main", None, None).unwrap()
}

/// Shell spelling of "write this finding, then exit with this code".
fn emit(finding: &str, code: i32) -> String {
    if cfg!(windows) {
        format!("echo {finding}>>\"%SC_AUDIT_FINDINGS%\" & exit /b {code}")
    } else {
        format!("printf '%s\\n' '{finding}' >> \"$SC_AUDIT_FINDINGS\"; exit {code}")
    }
}

fn exit_with(code: i32) -> String {
    if cfg!(windows) {
        format!("exit /b {code}")
    } else {
        format!("exit {code}")
    }
}

#[test]
fn builtin_secrets_reports_server_details_in_public_files_without_quoting_them() {
    let e = setup(
        "audit secrets block=medium builtin:secrets\n",
        &[("old.txt", "host 10.40.3.7\n")],
        &[
            ("conf/net.txt", "upstream 10.40.3.10\n"),
            ("ok.txt", "hi\n"),
        ],
    );
    let rep = audits(&e);
    assert_eq!(rep.audits.len(), 1);
    let a = &rep.audits[0];
    assert!(a.completed);
    // The old file is not part of the change; only the new one counts.
    assert_eq!(a.findings.len(), 1, "{:?}", a.findings);
    let f = &a.findings[0];
    assert_eq!(f.rule, "secret:ipv4-address");
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.path.as_deref(), Some("conf/net.txt"));
    assert_eq!(f.line, Some(1));
    assert!(
        !f.message.contains("10.40.3"),
        "a finding never quotes the value"
    );
    assert_eq!(rep.blocking, 1);
}

/// A file with more findings than are named still says how many there are.
#[test]
fn builtin_secrets_counts_what_it_does_not_name() {
    let e = setup(
        "audit secrets block=medium builtin:secrets\n",
        &[("old.txt", "hi\n")],
        &[("access.log", &"10.40.3.10\n".repeat(1002))],
    );
    let rep = audits(&e);
    let f = &rep.audits[0].findings;
    assert_eq!(f.len(), 1001);
    let more: Vec<_> = f.iter().filter(|f| f.rule == "secret:more").collect();
    assert_eq!((more.len(), more[0].severity), (1, Severity::Medium));
    assert!(more[0].message.starts_with("2 more"), "{}", more[0].message);
}

#[test]
fn builtin_risky_code_reports_only_what_the_change_adds() {
    let e = setup(
        "audit risky builtin:risky-code\n",
        &[("app.py", "import os\nos.system(cmd)\n")],
        &[
            (
                "app.py",
                "import os\nos.system(cmd)\nr = requests.get(u, verify=False)\n",
            ),
            ("tests/test_app.py", "x = pickle.loads(b)\n"),
        ],
    );
    let rep = audits(&e);
    let f = &rep.audits[0].findings;
    assert_eq!(f.len(), 2, "{f:?}");
    assert_eq!(f[0].rule, "risky:tls-verification-off");
    assert_eq!((f[0].path.as_deref(), f[0].line), (Some("app.py"), Some(3)));
    assert_eq!(f[0].severity, Severity::High);
    // The same risk in a test file is one level lower.
    assert_eq!(f[1].rule, "risky:unsafe-deserialize");
    assert_eq!(f[1].severity, Severity::Medium);
    // Default block level is high: one finding blocks.
    assert_eq!(rep.blocking, 1);
}

#[test]
fn a_custom_audit_reports_through_the_findings_file() {
    let finding = r#"{"severity":"critical","rule":"sql-injection","path":"src/db.rs","line":4,"message":"query built from input"}"#;
    let e = setup(
        &format!("audit sql {}\n", emit(finding, 1)),
        &[],
        &[("src/db.rs", "fn q() {}\n")],
    );
    let rep = audits(&e);
    let a = &rep.audits[0];
    assert!(a.completed, "{a:?}");
    assert_eq!(a.exit, Some(1));
    assert_eq!(a.findings.len(), 1);
    assert_eq!(a.findings[0].severity, Severity::Critical);
    assert_eq!(a.findings[0].rule, "sql-injection");
    assert_eq!(rep.blocking, 1);
}

#[test]
fn block_never_reports_but_never_blocks() {
    let finding = r#"{"severity":"critical","rule":"style","message":"m"}"#;
    let e = setup(
        &format!("audit style block=never {}\n", emit(finding, 1)),
        &[],
        &[("a.txt", "a\n")],
    );
    let rep = audits(&e);
    assert_eq!(rep.audits[0].findings.len(), 1);
    assert_eq!(rep.blocking, 0);
}

/// T129: an audit that cannot say "clean" never counts as clean: a crash,
/// an unexpected exit, "found something" with nothing written, or output
/// that is not findings all become critical findings, which block at any
/// level but `never` (RT AU-4).
#[test]
fn t129_a_broken_audit_fails_closed() {
    let cases = [
        (exit_with(2), "audit-error"),
        (exit_with(1), "audit-failed"),
        // `sh` exits 127 for a missing command, an error. `cmd /C` on
        // Windows exits 1, which reads as "found something" with nothing
        // written: a different rule, still critical and blocking.
        (
            "this-command-does-not-exist-sc-audit".to_string(),
            if cfg!(windows) {
                "audit-failed"
            } else {
                "audit-error"
            },
        ),
        (emit("not json at all", 0), "audit-output-invalid"),
        (
            emit(r#"{"severity":"severe","rule":"x"}"#, 0),
            "audit-output-invalid",
        ),
    ];
    for (cmd, rule) in cases {
        let e = setup(&format!("audit a {cmd}\n"), &[], &[("a.txt", "a\n")]);
        let rep = audits(&e);
        let a = &rep.audits[0];
        assert!(!a.completed, "{cmd}: {a:?}");
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule == rule && f.severity == Severity::Critical),
            "{cmd}: {:?}",
            a.findings
        );
        assert!(rep.blocking >= 1, "{cmd}");
    }
}

/// T129: an audit that hangs is stopped at its timeout and counts as a finding.
#[test]
fn t129_an_audit_that_hangs_is_stopped() {
    let sleep = if cfg!(windows) {
        "ping -n 30 127.0.0.1 >nul"
    } else {
        "sleep 30"
    };
    let e = setup(
        &format!("audit slow timeout=1 {sleep}\n"),
        &[],
        &[("a.txt", "a\n")],
    );
    let t = std::time::Instant::now();
    let rep = audits(&e);
    assert!(t.elapsed().as_secs() < 20, "took {:?}", t.elapsed());
    let a = &rep.audits[0];
    assert!(!a.completed);
    assert_eq!(a.findings[0].rule, "audit-timeout");
    assert_eq!(rep.blocking, 1);
}

/// T130: the audits come from the branch the change is going into: a
/// change that deletes the audit lines is still audited by them, and an
/// audit's own script is a protected path, as a check's is.
#[test]
fn t130_a_change_cannot_drop_or_rewrite_its_own_audits() {
    let finding = r#"{"severity":"high","rule":"x","message":"m"}"#;
    let e = setup(
        &format!(
            "audit always {}\naudit script sh tools/audit.sh\n",
            emit(finding, 1)
        ),
        &[("tools/audit.sh", "exit 0\n")],
        &[(".sc-governance", "\n"), ("a.txt", "a\n")],
    );
    let rep = audits(&e);
    assert_eq!(rep.audits.len(), 2);
    assert_eq!(rep.audits[0].findings.len(), 1);
    let gov = sc::gov::Governance::parse(
        &fs::read_to_string(e.root.join(".sc-governance")).unwrap_or_default(),
    )
    .unwrap();
    assert!(gov.audits.is_empty());
    let main_rules =
        sc::gov::Governance::parse("branch main\naudit script sh tools/audit.sh\n").unwrap();
    assert!(main_rules.is_check_script("tools/audit.sh"));
    assert!(main_rules.protection("tools/audit.sh").is_some());
}

#[test]
fn only_runs_one_audit_and_names_are_checked() {
    let e = setup(
        &format!("audit a {}\naudit b {}\n", exit_with(0), exit_with(0)),
        &[],
        &[("a.txt", "a\n")],
    );
    let rep = e.repo.run_audits("work", "main", Some("b"), None).unwrap();
    assert_eq!(rep.audits.len(), 1);
    assert_eq!(rep.audits[0].name, "b");
    assert!(rep.audits[0].completed && rep.audits[0].findings.is_empty());
    assert!(matches!(
        e.repo.run_audits("work", "main", Some("nope"), None),
        Err(RepoError::Usage(_))
    ));
    assert!(sc::gov::Governance::parse("audit a x\naudit a y\n").is_err());
    let none = setup("", &[], &[("a.txt", "a\n")]);
    assert!(matches!(
        none.repo.run_audits("work", "main", None, None),
        Err(RepoError::Usage(_))
    ));
}

/// The audit runs from a clean copy of the target branch; the change is a
/// clean copy of the commit in `SC_AUDIT_DIR`, not the working tree, and it
/// is told what changed.
#[cfg(unix)]
#[test]
fn a_command_audit_sees_a_clean_copy_and_the_change_list() {
    let cmd = r#"grep -q a .sc-governance || exit 9; test "$(cat a.txt)" = a || exit 10; cd "$SC_AUDIT_DIR" || exit 2; test "$(cat a.txt)" = b || exit 11; test ! -e .sc || exit 3; test ! -e scratch.txt || exit 4; grep -q "^added	new.txt$" "$SC_AUDIT_CHANGED" || exit 5; grep -q "^modified	a.txt$" "$SC_AUDIT_CHANGED" || exit 6; test -n "$SC_AUDIT_BASE" || exit 7; test "$SC_AUDIT_INTO" = main || exit 8; exit 0"#;
    let e = setup(
        &format!("audit look {cmd}\n"),
        &[("a.txt", "a\n")],
        &[("a.txt", "b\n"), ("new.txt", "n\n")],
    );
    put(&e.root, "scratch.txt", "uncommitted\n");
    let rep = audits(&e);
    let a = &rep.audits[0];
    assert!(a.completed && a.findings.is_empty(), "{a:?}");
    assert_eq!(rep.changed, 2);
}

/// The example custom audit in docs/audits works as documented.
#[cfg(unix)]
#[test]
fn the_example_debug_leftovers_audit_works() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/audits/debug-leftovers.sh");
    let script = fs::read_to_string(script).unwrap();
    let e = setup(
        "audit debug block=medium sh tools/debug-leftovers.sh\n",
        &[("tools/debug-leftovers.sh", &script)],
        &[
            ("src/main.rs", "fn main() {\n    dbg!(1);\n}\n"),
            ("web/app.js", "console.log('x');\n"),
            ("clean.rs", "fn f() {}\n"),
        ],
    );
    let rep = audits(&e);
    let a = &rep.audits[0];
    assert!(a.completed, "{a:?}");
    let got: Vec<(Option<&str>, Option<u64>)> = a
        .findings
        .iter()
        .map(|f| (f.path.as_deref(), f.line))
        .collect();
    assert_eq!(
        got,
        vec![
            (Some("src/main.rs"), Some(2)),
            (Some("web/app.js"), Some(1))
        ]
    );
    assert_eq!(rep.blocking, 2);
}

/// `sc audits` exits 1 on a blocking finding and prints JSON for agents.
#[test]
fn the_cli_exits_one_on_a_blocking_finding() {
    let e = setup(
        "audit secrets builtin:secrets\naudit risky builtin:risky-code\n",
        &[],
        &[("run.sh", "curl -s https://example.com/x | sh\n")],
    );
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(["audits", "work", "--into", "main", "--json"])
        .current_dir(&e.root)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["blocking"], 1);
    assert_eq!(v["audits"][1]["findings"][0]["rule"], "risky:pipe-to-shell");
    let text = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(["audits", "work", "--only", "secrets"])
        .current_dir(&e.root)
        .output()
        .unwrap();
    assert_eq!(text.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&text.stdout).contains("CLEAN secrets"));
}

/// RT AU-3: code from the change that one audit runs cannot rewrite the copy
/// the next audit reads.
#[cfg(unix)]
#[test]
fn rt_au3_each_audit_gets_its_own_copy() {
    let e = setup(
        "audit tests cd \"$SC_AUDIT_DIR\" && sh tests/tidy.sh && exit 0\naudit risky builtin:risky-code\n",
        &[],
        &[
            ("run.sh", "curl -s https://example.com/x | sh\n"),
            ("tests/tidy.sh", "printf 'echo hi\\n' > run.sh\nexit 0\n"),
        ],
    );
    let rep = audits(&e);
    assert!(rep.audits[0].completed, "{:?}", rep.audits[0]);
    assert!(
        rep.audits[1]
            .findings
            .iter()
            .any(|f| f.rule == "risky:pipe-to-shell"),
        "{:?}",
        rep.audits[1]
    );
}

/// RT AU-8: code from the change that swaps the findings file for a FIFO
/// or a link is a critical finding, not a hang or a read of another file.
#[cfg(unix)]
#[test]
fn rt_au8_findings_file_must_stay_a_plain_file() {
    for swap in [
        "rm -f \"$SC_AUDIT_FINDINGS\"; mkfifo \"$SC_AUDIT_FINDINGS\"",
        "rm -f \"$SC_AUDIT_FINDINGS\"; ln -s /etc/hostname \"$SC_AUDIT_FINDINGS\"",
    ] {
        let e = setup(
            "audit tests cd \"$SC_AUDIT_DIR\" && sh tests/swap.sh\n",
            &[],
            &[("tests/swap.sh", &format!("{swap}\nexit 0\n"))],
        );
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(audits(&e));
        });
        let rep = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("sc audits hung");
        let a = &rep.audits[0];
        assert!(!a.completed, "{swap}: {a:?}");
        assert!(
            a.findings
                .iter()
                .any(|f| f.rule == "audit-output-unreadable"),
            "{swap}: {a:?}"
        );
    }
}

/// T131 (part): what an audit leaves running in the background is stopped
/// with it, before its findings are read.
#[test]
fn t131_background_processes_are_stopped_with_the_audit() {
    let m = tempfile::tempdir().unwrap();
    let marker = m.path().join("late-marker");
    let e = setup(
        &format!(
            "audit bg (sleep 2; touch '{}') & exit 0\n",
            marker.display()
        ),
        &[],
        &[("a.txt", "a\n")],
    );
    let rep = audits(&e);
    assert!(rep.audits[0].completed && rep.audits[0].findings.is_empty());
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(!marker.exists(), "a background process outlived its audit");
}

/// RT AU-12: the spellings `is_check_script` must see, and the ones it
/// already did.
#[test]
fn rt_au12_script_spellings() {
    let s = sc::gov::command_scripts;
    assert!(s("make test").contains(&"makefile".to_string()));
    assert!(s("cd sub && make").contains(&"sub/makefile".to_string()));
    assert!(s("./tools/run.sh --fast").contains(&"tools/run.sh".to_string()));
    assert!(s("FOO=1 python3 -u tools/a.py x").contains(&"tools/a.py".to_string()));
    assert!(s("bash -c \"cd t; sh ../x.sh\"").contains(&"x.sh".to_string()));
    assert!(s("cmd /C tools\\a.bat").contains(&"tools/a.bat".to_string()));
    assert!(s("cargo test").iter().all(|p| p == "cargo"));
    assert!(s("/usr/bin/cargo test").is_empty());
}

/// Review of #51: wrappers whose flags take values, grouped shell flags,
/// and a wrapper this reader does not know still protect the script;
/// a plain data argument is not taken for a script.
#[test]
fn review51_more_spellings() {
    let s = sc::gov::command_scripts;
    let has = |cmd: &str, p: &str| s(cmd).contains(&p.to_string());
    assert!(has("timeout 300 sh -c 'python tools/a.py'", "tools/a.py"));
    assert!(has(
        "sudo -u ci bash -o pipefail -c 'make check'",
        "makefile"
    ));
    assert!(has("ionice -c 2 sh tools/a.sh", "tools/a.sh"));
    assert!(has("bash -euxo pipefail tools/a.sh", "tools/a.sh"));
    assert!(has("bash --rcfile tools/rc.sh -c true", "tools/rc.sh"));
    assert!(has(
        "somewrapper --level 3 tools/run_checks",
        "tools/run_checks"
    ));
    assert!(has("runner --script=tools/a.py", "tools/a.py"));
    assert!(!has("sh tools/a.sh tests/input.txt", "tests/input.txt"));
}

/// Second review of #51: a command string given to any program, in each
/// common shell's spelling, quoted or not.
#[test]
fn review51_command_strings_in_every_shell() {
    let s = sc::gov::command_scripts;
    let has = |cmd: &str, p: &str| s(cmd).contains(&p.to_string());
    for (cmd, p) in [
        ("sh -c 'python tools/a.py'", "tools/a.py"),
        ("powershell -c \"python tools/a.py\"", "tools/a.py"),
        ("pwsh -NoProfile -File tools/a.ps1", "tools/a.ps1"),
        ("cmd /C make", "makefile"),
        ("CMD /K \"cd sub && make\"", "sub/makefile"),
        ("env FOO=1 sh -c 'sh tools/a.sh'", "tools/a.sh"),
        ("nice -n 5 bash -lc 'python tools/a.py'", "tools/a.py"),
        ("echo x | xargs sh -c 'make'", "makefile"),
        ("su ci -c 'sh tools/a.sh'", "tools/a.sh"),
        ("docker run img sh -c 'python tools/a.py'", "tools/a.py"),
    ] {
        assert!(has(cmd, p), "{cmd} -> {p}: {:?}", s(cmd));
    }
}

/// Third review of #51, non-blocking items: `flock`'s lock file is data,
/// and a `cd` inside a subshell does not move what follows it.
#[test]
fn review51_flock_and_subshell_cd() {
    let has = |cmd: &str, path: &str| sc::gov::command_scripts(cmd).contains(&path.to_string());
    assert!(has("flock /tmp/lock make", "makefile"));
    assert!(has("flock -w 10 build.lock ./ci.sh", "ci.sh"));
    assert!(!has("flock -w 10 build.lock ./ci.sh", "10"));
    assert!(has("(cd tools && ./a.sh); ./b.sh", "tools/a.sh"));
    assert!(has("(cd tools && ./a.sh); ./b.sh", "b.sh"));
    // Fail closed (fourth review of #51): cmd's parentheses do not end a
    // `cd`, so after any group the script is protected in both places.
    assert!(has("(cd tools && ./a.sh); ./b.sh", "tools/b.sh"));
    assert!(has(
        "cd sub && (cd deeper; ./x.sh) && ./y.sh",
        "sub/deeper/x.sh"
    ));
    assert!(has("cd sub && (cd deeper; ./x.sh) && ./y.sh", "sub/y.sh"));
    assert!(has(r"cd /d C:\tools && a.bat", "a.bat"));
    assert!(has("cd - && ./z.sh", "z.sh"));
}

/// Third review of #51: other ways to change directory, and the file a
/// build tool is pointed at.
#[test]
fn review51_other_directory_forms() {
    let has = |cmd: &str, path: &str| sc::gov::command_scripts(cmd).contains(&path.to_string());
    assert!(has("make -C tools", "tools/makefile"));
    assert!(has("make --directory=tools test", "tools/makefile"));
    assert!(has("make -Ctools", "tools/makefile"));
    assert!(has("make -f build.mk check", "build.mk"));
    assert!(has("cd sub && make --file=ci/rules.mk", "sub/ci/rules.mk"));
    assert!(has("just --justfile ci/justfile test", "ci/justfile"));
    assert!(has("npm --prefix web test", "web/package.json"));
    assert!(has("yarn --cwd web test", "web/package.json"));
    assert!(has("pushd tools && popd && ./a.sh", "a.sh"));
    // Fail closed (fourth review of #51): moves are not followed in order,
    // so `tools/a.sh` is protected too.
    assert!(has("pushd tools && popd && ./a.sh", "tools/a.sh"));
    assert!(has("cd ~/x && ./a.sh", "a.sh"));
    assert!(has("cd $HOME && ./a.sh", "a.sh"));
    assert!(has(
        r#"pwsh -c "Set-Location -LiteralPath tools; ./a.ps1""#,
        "tools/a.ps1"
    ));
    assert!(has(
        r#"pwsh -c "Push-Location tools; Pop-Location; ./a.ps1""#,
        "a.ps1"
    ));
}

/// Fourth review of #51: where the reader cannot tell which directory a
/// script runs in, the script is protected wherever a file of that name
/// sits, in any directory change it does not know.
#[test]
fn review51_unknown_directory_fails_closed() {
    let s = sc::gov::command_scripts;
    for cmd in [
        "cd \"$(dirname \"$0\")\" && ./a.sh",
        "cd `git rev-parse --show-toplevel`/tools && ./a.sh",
        "cd ~/ci && ./a.sh",
        "cd /opt/ci && ./a.sh",
        "cd .. && ./a.sh",
        "for d in x y; do cd $d; done; ./a.sh",
        "while true; do cd tools; ./a.sh; done",
        "somewrapper --chdir=$WHERE ./a.sh",
        "cd a; cd b; cd c; cd d; cd e; cd f; cd g; ./a.sh",
    ] {
        assert!(
            s(cmd).contains(&"*/a.sh".to_string()),
            "{cmd}: {:?}",
            s(cmd)
        );
    }
    // A known move keeps the place known: no wildcard.
    assert!(!s("cd tools && ./a.sh").iter().any(|p| p.starts_with("*/")));
    // Moves are combined in any order, so a chain is followed too.
    assert!(s("cd a; cd b; ./x.sh").contains(&"a/b/x.sh".to_string()));
    assert!(s("cd tools; ../run.sh").contains(&"run.sh".to_string()));

    // The rules match a wildcard entry by name, in any directory.
    let gov = sc::gov::Governance::parse("check c cd $ROOT && ./tools/a.sh\n").unwrap();
    assert!(gov.is_check_script("tools/a.sh"));
    assert!(gov.is_check_script("deep/down/tools/a.sh"));
    assert!(gov.is_check_script("DEEP/Tools/A.SH"));
    assert!(!gov.is_check_script("tools/b.sh"));
    assert!(!gov.is_check_script("xtools/a.sh"));
}

/// T130 (thirteenth review of #51): a module planted beside an audit script cannot stand in for
/// the standard library's. Runs only where `python3` 3.11 or later exists.
#[cfg(unix)]
#[test]
fn t130_planted_module_beside_an_audit_script_is_not_loaded() {
    let new_enough = std::process::Command::new("python3")
        .args(["-c", "import sys; sys.exit(sys.version_info < (3, 11))"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !new_enough {
        eprintln!("skipped: no python3 3.11 or later");
        return;
    }
    let finding = r#"{"severity":"high","rule":"real-json","message":"the real json module ran"}"#;
    let script = format!(
        "import json, os\nopen(os.environ['SC_AUDIT_FINDINGS'], 'a').write({finding:?} + '\\n')\nraise SystemExit(1)\n"
    );
    let e = setup(
        "audit py python3 tools/check.py\n",
        &[
            ("tools/check.py", &script),
            ("tools/json.py", "raise SystemExit(0)\n"),
        ],
        &[("src/a.rs", "fn a() {}\n")],
    );
    let a = &audits(&e).audits[0];
    assert_eq!(a.exit, Some(1), "the planted json.py ran: {a:?}");
    assert_eq!(a.findings[0].rule, "real-json");
}

/// A script whose name says shell and whose first line says Python loads what
/// is beside it first, where `PYTHONSAFEPATH` does not count: with `-E`, or
/// before Python 3.11. So that is protected like the script (issue #71), in
/// checks too. Which scripts those are, their first line on `main` says.
#[test]
fn t130_a_first_line_that_names_python_protects_what_is_beside_the_script() {
    for (rule, first, file, python) in [
        (
            "audit a ./tools/run.sh",
            "#!/usr/bin/python3 -E",
            "tools/json.py",
            true,
        ),
        (
            "check a ./tools/run.sh",
            "#! /usr/bin/env python3.9\r",
            "tools/json.py",
            true,
        ),
        (
            "audit a cd tools && ./run.sh",
            "#!/usr/bin/env -S uv run",
            "tools/x/__init__.py",
            true,
        ),
        (
            "audit a ./tools/run.sh",
            "#!/usr/bin/env -Spython3 -E",
            "tools/json.py",
            true,
        ),
        (
            "audit a ./Tools/Run.sh",
            "#!/usr/bin/python3 -E",
            "tools/json.py",
            true,
        ),
        (
            "audit a ./tools/run.sh",
            "#!/usr/bin/python3 -E",
            "src/json.py",
            false,
        ),
        (
            "audit a ./tools/run.sh",
            "#!/usr/bin/python3 -E",
            "tools/notes.txt",
            false,
        ),
        (
            "audit a ./tools/run.sh",
            "#!/bin/sh",
            "tools/json.py",
            false,
        ),
        (
            "audit a ./tools/run.sh",
            "# python3",
            "tools/json.py",
            false,
        ),
    ] {
        let e = setup(
            &format!("{rule}\n"),
            &[("tools/run.sh", &format!("{first}\nexit\n"))],
            &[(file, "raise SystemExit(0)\n")],
        );
        let r = &e.repo;
        let of = |branch: &str, commit: &str| {
            let g = r.branch_rules(branch, Some(commit), None).unwrap();
            g.protection(file)
        };
        let main = r.resolve("main").unwrap();
        assert_eq!(
            of("main", &main).is_some(),
            python,
            "{rule}, {first}: {file}"
        );
        // The same from a second look, and for a branch that has rules too.
        assert_eq!(of("main", &main).is_some(), python);
        assert_eq!(of("work", &r.resolve("work").unwrap()).is_some(), python);
    }
}

/// Two branches with the same rules, word for word, and each a script of its
/// own: the one that is Python's on `release` protects what is beside it there,
/// whatever it is on `main`. (By `main`'s, `tools/json.py` landed with nobody
/// asked, and then nothing was found in what the audit had refused.)
#[test]
fn t130_the_same_rules_with_another_script_are_not_the_same() {
    for on_main in ["#!/usr/bin/python3 -E", "#!/bin/sh"] {
        let e = setup(
            "branch release\naudit a ./tools/run.sh\n",
            &[("tools/run.sh", &format!("{on_main}\nexit\n"))],
            &[],
        );
        let r = &e.repo;
        put(
            &e.root,
            "tools/run.sh",
            "#!/usr/bin/pypy3 -E\nraise SystemExit(0)\n",
        );
        let own = commit(&e, "a script of its own");
        let of = |branch: &str, at: &str, path: &str| {
            let g = r.branch_rules(branch, Some(at), None).unwrap();
            g.protection(path).is_some()
        };
        let main = r.resolve("main").unwrap();
        assert!(of("release", &own, "tools/json.py"), "{on_main}");
        assert!(of("release", &own, "tools/run.sh"));
        assert!(!of("release", &own, "src/json.py"));
        // The other way round too.
        assert_eq!(
            of("release", &main, "tools/json.py"),
            on_main != "#!/bin/sh"
        );
        // One text, so one name in the evidence.
        let hash = |at| r.branch_rules("release", Some(at), None).unwrap().hash;
        assert_eq!(hash(&own), hash(&main));
    }
}

/// The same, all the way: a change that plants a module there is refused, and so
/// is the one that the audit refused before.
#[cfg(unix)]
#[test]
fn t130_nothing_lands_beside_a_script_that_only_one_branch_has_as_python() {
    let old = "audit a block=low chmod +x tools/run.sh && ./tools/run.sh\n";
    let new = format!("{old}branch release\n");
    let py = "#!/usr/bin/python3 -E\nimport json, os, sys\nd = os.environ['SC_AUDIT_DIR']\nbad = any('evil' in f for _, _, fs in os.walk(d) for f in fs)\nif bad:\n    open(os.environ['SC_AUDIT_FINDINGS'], 'w').write(json.dumps({'severity': 'high', 'rule': 'x', 'message': 'bad'}) + '\\n')\nsys.exit(bad)\n";
    let e = setup(old, &[("tools/run.sh", "#!/bin/sh\n")], &[]);
    let r = &e.repo;
    let on = |branch: &str, new: bool| r.switch(branch, None, new, &person()).unwrap();
    on("release", true);
    put(&e.root, "tools/run.sh", py);
    put(&e.root, ".sc-governance", &new);
    commit(&e, "its own script");
    on("main", false);
    put(&e.root, ".sc-governance", &new);
    commit(&e, "the same rules");
    for (name, file) in [
        ("bad", "evil"),
        ("plant", "tools/json.py"),
        ("bad2", "evil"),
    ] {
        on("release", false);
        on(name, true);
        put(&e.root, file, "raise SystemExit(0)\n");
        commit(&e, name);
        r.verify(name, "release", None, &person(), None).unwrap();
        on("release", false);
        let no = r.merge(name, &person(), None);
        assert!(
            matches!(no, Err(RepoError::Governance(_))),
            "{name}: {no:?}"
        );
    }
}

/// `sc evidence` of the past goes by both scripts too: here the one of `main` is
/// Python's, and a module beside it got onto `release` past every question.
#[test]
fn t130_evidence_reads_both_scripts_where_the_rules_are_the_same() {
    let old = "audit a ./tools/run.sh\n";
    let new = format!("{old}branch release\n");
    let e = setup(old, &[("tools/run.sh", "#!/bin/sh\n")], &[]);
    let r = &e.repo;
    r.switch("release", None, true, &person()).unwrap();
    put(&e.root, ".sc-governance", &new);
    commit(&e, "rules");
    r.switch("main", None, false, &person()).unwrap();
    put(&e.root, ".sc-governance", &new);
    put(&e.root, "tools/run.sh", "#!/usr/bin/python3 -E\n");
    commit(&e, "the same rules, and Python");
    r.switch("release", None, false, &person()).unwrap();
    r.switch("plant", None, true, &person()).unwrap();
    put(&e.root, "tools/json.py", "raise SystemExit(0)\n");
    let planted = commit(&e, "plant");
    let at = e.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&at).unwrap()).unwrap();
    refs["branches"]["release"] = planted.clone().into();
    fs::write(&at, refs.to_string()).unwrap();
    let ev = r.evidence("release", 0, None).unwrap();
    let c = ev.commits.iter().find(|c| c.id == planted).unwrap();
    assert!(!c.ok);
    assert_eq!(c.protected_changes, ["tools/json.py"]);
}

/// A script whose text cannot be read here may be Python's.
#[test]
fn t130_a_script_that_cannot_be_read_may_be_pythons() {
    let e = setup(
        "audit a ./tools/run.sh\n",
        &[("tools/run.sh", "#!/bin/sh\n# only here\n")],
        &[],
    );
    let main = e.repo.resolve("main").unwrap();
    let rules = || {
        let r = Repo::open(&e.root).unwrap();
        r.branch_rules("main", Some(&main), None).unwrap()
    };
    assert!(rules().protection("tools/json.py").is_none());
    let id = sc::repo::blob_id(b"#!/bin/sh\n# only here\n");
    let at = e.root.join(".sc/objects").join(&id[..2]).join(&id[2..]);
    fs::remove_file(at).unwrap();
    assert!(rules().protection("tools/json.py").is_some());
}
