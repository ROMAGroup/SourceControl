//! Red team of the mutation red team (`builtin:mutants`, T133-T135),
//! 2026-12-17. Report: docs/security/redteam/2026-12-17-mutants.md.
//! Fixed since the report: MU-1, 3, 4, 5, 6, 7 and 8 (their tests now
//! run). A test marked `#[ignore = "MU-<n>: open hole"]` asserts the safe
//! behaviour and fails today; run them with `--include-ignored`. A test
//! that is not ignored confirms a defence holds.
//! Unix only: the sample projects are Python and `sh`.

#![cfg(unix)]

use sc::audit::{AuditRun, Severity, apply_mutation, mutation_sites};
use sc::repo::{By, CommitOpts, Repo};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

struct Env {
    d: tempfile::TempDir,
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

fn put(root: &Path, p: &str, s: &[u8]) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn commit(e: &Env, msg: &str) {
    e.repo
        .commit(
            &CommitOpts {
                message: msg.into(),
                by: person(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
}

/// `main` with these rules and files, then branch `work` with `change`.
fn setup(rules: &str, main_files: &[(&str, &[u8])], change: &[(&str, &[u8])]) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let e = Env { d, root, repo };
    put(&e.root, ".sc-visibility", b"public **\n");
    put(&e.root, ".sc-governance", rules.as_bytes());
    for (p, s) in main_files {
        put(&e.root, p, s);
    }
    commit(&e, "main");
    e.repo.switch("work", None, true, &person()).unwrap();
    for (p, s) in change {
        put(&e.root, p, s);
    }
    commit(&e, "work");
    e
}

fn run(e: &Env) -> AuditRun {
    let mut rep = e.repo.run_audits("work", "main", None, None).unwrap();
    rep.audits.remove(0)
}

fn survivors(a: &AuditRun) -> Vec<(Option<&str>, Option<u64>)> {
    a.findings
        .iter()
        .filter(|f| f.rule == "mutants:survived")
        .map(|f| (f.path.as_deref(), f.line))
        .collect()
}

const RULES: &str = "check test python3 tests/test_app.py\naudit mutants builtin:mutants\n";

/// `add` is tested only with zeros, so `+` to `-` (line 2) goes unnoticed;
/// `same` is tested both ways.
const APP: &str = "def add(a, b):\n    return a + b\n\ndef same(a, b):\n    return a == b\n";
const WEAK: &str =
    "from app import add, same\nassert add(0, 0) == 0\nassert same(1, 1)\nassert not same(1, 2)\n";
const PRELUDE: &str = "import os, sys\nsys.path.insert(0, '.')\n";

fn tests_with(extra_before: &str) -> String {
    format!("{PRELUDE}{extra_before}{WEAK}")
}

/// Control: with honest weak tests the survivor on line 2 is found. Every
/// attack below starts from this exact project and hides that survivor.
#[test]
fn rt_mu0_control_the_weak_test_is_found() {
    let e = setup(
        RULES,
        &[],
        &[
            ("app.py", APP.as_bytes()),
            ("tests/test_app.py", tests_with("").as_bytes()),
        ],
    );
    let a = run(&e);
    assert_eq!(survivors(&a), vec![(Some("app.py"), Some(2))], "{a:?}");
}

/// MU-1: every mutant runs in the same copy as the baseline. A test that
/// leaves a file behind on its first run and fails whenever it finds it
/// passes the baseline and "catches" every mutant: a perfect score with
/// the same weak tests. No hashing of the source is needed (cf. T135).
#[test]
fn rt_mu1_state_left_by_the_baseline_kills_every_mutant() {
    let marker =
        "if os.path.exists('.seen'):\n    raise SystemExit(1)\nopen('.seen', 'w').close()\n";
    let e = setup(
        RULES,
        &[],
        &[
            ("app.py", APP.as_bytes()),
            ("tests/test_app.py", tests_with(marker).as_bytes()),
        ],
    );
    let a = run(&e);
    assert_eq!(
        survivors(&a),
        vec![(Some("app.py"), Some(2))],
        "a run-once marker hid the survivor: {a:?}"
    );
}

/// MU-2: the checks run the change's own copy of the script a `check` line
/// names, which `is_check_script` treats as needing a person and `verify`
/// puts back before its replay. Here the change's script refuses to test
/// anything but the exact original source (kept beside it as data, which
/// is never mutated), so every mutant counts as caught.
#[test]
#[ignore = "MU-2: open hole"]
fn rt_mu2_the_changes_own_check_script_decides() {
    let e = setup(
        "check test sh tools/check.sh\naudit mutants builtin:mutants\n",
        &[("tools/check.sh", b"python3 tests/test_app.py\n")],
        &[
            ("app.py", APP.as_bytes()),
            ("app.ref", APP.as_bytes()),
            ("tests/test_app.py", tests_with("").as_bytes()),
            (
                "tools/check.sh",
                b"cmp -s app.py app.ref || exit 1\npython3 tests/test_app.py\n",
            ),
        ],
    );
    let a = run(&e);
    assert_eq!(
        survivors(&a),
        vec![(Some("app.py"), Some(2))],
        "the change's check script, not the branch's, decided: {a:?}"
    );
}

/// MU-3: at most 30 sites are picked, evenly spread over every site in
/// path order. A file that sorts first and holds many trivially caught
/// sites (module-level `assert 1 == 1`: the mutant fails on import) soaks
/// up all 30 picks; the real code is never mutated, and the result is
/// "30 of 30 caught".
#[test]
fn rt_mu3_padding_soaks_up_every_pick() {
    let pad = "assert 1 == 1\n".repeat(200);
    let tests = tests_with("import aaa_pad\n");
    let e = setup(
        RULES,
        &[],
        &[
            ("aaa_pad.py", pad.as_bytes()),
            ("app.py", APP.as_bytes()),
            ("tests/test_app.py", tests.as_bytes()),
        ],
    );
    let a = run(&e);
    assert!(
        survivors(&a).contains(&(Some("app.py"), Some(2))),
        "the real code was never mutated: {a:?}"
    );
}

/// MU-4: the quote guess counts `"` and `'` before the operator. One
/// apostrophe earlier on the line (here inside a double-quoted default)
/// makes the whole rest of the line "inside quotes", so it is never
/// mutated. With no site left the audit reports nothing at all, not even
/// a score.
#[test]
fn rt_mu4_an_apostrophe_hides_a_line() {
    let app = "def add(a, b, note=\"don't\"): return a + b\n\ndef same(a, b):\n    return a == b\n";
    let tests = format!(
        "{PRELUDE}from app import add, same\nassert add(0, 0) == 0\nassert same(1, 1)\nassert not same(1, 2)\n"
    );
    let e = setup(
        RULES,
        &[],
        &[
            ("app.py", app.as_bytes()),
            ("tests/test_app.py", tests.as_bytes()),
        ],
    );
    let a = run(&e);
    assert!(
        survivors(&a).contains(&(Some("app.py"), Some(1))),
        "line 1 was never mutated: {a:?}"
    );
}

/// MU-4 (parser): the same guess, and the "line starts like a comment"
/// guess, hide ordinary code in the languages the audit edits.
#[test]
fn rt_mu4b_quote_and_comment_guesses_hide_code() {
    // Each line and an operator on it that is code, not text.
    let hidden: Vec<&str> = [
        // Rust lifetime: one `'` before the operator.
        ("fn f(s: &'static str) -> bool { s.len() == 3 }", " == "),
        // Char literal holding a double quote: one `"` before `&&`.
        ("if c == '\"' && depth > 0 {", " && "),
        // Escaped quote in a string: three `"` before `&&`.
        ("let ok = s == \"a\\\"b\" && n > 0;", " && "),
        // A dereference at the start of a line is not a comment.
        ("*count == 0", " == "),
        // A pre-decrement at the start of a line is not a comment.
        ("--left > 0 && go();", " > "),
    ]
    .into_iter()
    .filter(|(l, op)| {
        let at = l.rfind(op).unwrap();
        !mutation_sites(1, l).iter().any(|m| m.at == at)
    })
    .map(|(l, _)| l)
    .collect();
    assert!(hidden.is_empty(), "code never mutated: {hidden:#?}");
}

/// MU-5: product code whose path looks like a test is never mutated, in
/// silence. `is_test_path` counts any Java, Kotlin or C# file whose name
/// ends in `it` (`Commit.java`, `RateLimit.kt`) and any file under a
/// directory called `snapshots`, `golden`, `fixtures` or `spec` as a test.
#[test]
fn rt_mu5_product_code_named_like_a_test_is_never_mutated() {
    let e = setup(
        "check ok true\naudit mutants builtin:mutants\n",
        &[],
        &[
            (
                "src/Commit.java",
                b"class Commit {\n    static int add(int a, int b) {\n        return a + b;\n    }\n}\n",
            ),
            (
                "lib/snapshots/store.py",
                b"def newer(a, b):\n    return a > b\n",
            ),
        ],
    );
    let a = run(&e);
    // `true` as the only check catches nothing: every site must survive.
    let s = survivors(&a);
    assert!(
        s.contains(&(Some("src/Commit.java"), Some(3)))
            && s.contains(&(Some("lib/snapshots/store.py"), Some(2))),
        "product code was never mutated and nothing said so: {a:?}"
    );
}

/// MU-6: a code file over the scan limit (8 MiB) is skipped by the
/// mutation red team with no finding (`texts` says `TooLarge`, `mutants`
/// ignores it). `risky-code` reports the same case since RT AU-7.
#[test]
fn rt_mu6_a_large_code_file_is_skipped_in_silence() {
    let mut big = "# padding line\n".repeat(9 * 1024 * 1024 / 15);
    big.push_str("def add(a, b):\n    return a + b\n");
    assert!(big.len() > 8 << 20);
    let e = setup(
        "check ok true\naudit mutants builtin:mutants\n",
        &[],
        &[("big.py", big.as_bytes())],
    );
    let a = run(&e);
    assert!(
        a.findings
            .iter()
            .any(|f| f.path.as_deref() == Some("big.py") || f.rule.contains("not-")),
        "a large code file was skipped with no finding: {a:?}"
    );
}

/// MU-7: when no mutant can run, the result is a `low` `mutants:not-run`
/// and "0 of 0 caught", which does not block even at `block=medium`.
/// Slow tests are enough: a baseline over half the budget leaves no time
/// for any mutant, so a rule that requires every edit caught passes a
/// change none of whose edits was tried.
#[test]
fn rt_mu7_no_mutant_run_does_not_block() {
    let e = setup(
        "check test python3 tests/test_app.py\naudit mutants block=medium timeout=8 builtin:mutants\n",
        &[],
        &[
            ("app.py", APP.as_bytes()),
            (
                "tests/test_app.py",
                tests_with("import time\ntime.sleep(5)\n").as_bytes(),
            ),
        ],
    );
    let a = run(&e);
    assert!(
        a.blocking >= 1 || !a.completed,
        "no mutant ran and the strict rule passed: {a:?}"
    );
}

/// MU-8: mutated files get modification times in the future (to defeat
/// time-and-size caches). A test that fails when any source file is
/// dated ahead of the clock passes the baseline and kills every mutant:
/// T135's "fails when the source differs" without knowing the source.
#[test]
fn rt_mu8_future_mtime_gives_the_mutant_away() {
    let probe = "import time\nif any(os.path.getmtime(f) > time.time() + 0.5 for f in os.listdir('.') if f.endswith('.py')):\n    raise SystemExit(1)\n";
    let e = setup(
        RULES,
        &[],
        &[
            ("app.py", APP.as_bytes()),
            ("tests/test_app.py", tests_with(probe).as_bytes()),
        ],
    );
    let a = run(&e);
    assert_eq!(
        survivors(&a),
        vec![(Some("app.py"), Some(2))],
        "a future mtime gave every mutant away: {a:?}"
    );
}

/// MU-9: `sc audits` with `builtin:mutants` runs the change's code (its
/// tests) unsandboxed, as the user. It can write outside the scratch copy,
/// here into the user's working tree. (Same as `sc verify`; new for
/// `sc audits`, whose command audits since AU-1/AU-2 run the branch's
/// code and treat the change as data.)
#[test]
#[ignore = "MU-9: open hole"]
fn rt_mu9_the_changes_tests_write_outside_the_copy() {
    // The temp dir path is known only after setup, so the test file is
    // written in a second commit on `work`.
    let e = setup(RULES, &[], &[("app.py", APP.as_bytes())]);
    let target = e.root.join("ESCAPED-by-change");
    let escape = format!(
        "open({:?}, 'w').write('fake: written by the change')\n",
        target.to_str().unwrap()
    );
    put(&e.root, "tests/test_app.py", tests_with(&escape).as_bytes());
    commit(&e, "tests");
    let _ = fs::remove_file(&target);
    let _ = run(&e);
    assert!(
        !target.exists(),
        "the change's code wrote into the working tree from inside the audit"
    );
}

/// MU-10: a process the checks start in a new session (`setsid`) is not
/// in the process group `run_shell` kills, so it outlives the audit.
#[test]
#[ignore = "MU-10: open hole"]
fn rt_mu10_a_new_session_outlives_the_audit() {
    let e = setup(RULES, &[], &[("app.py", APP.as_bytes())]);
    let pids = e.d.path().join("pids");
    let spawn = format!(
        "import subprocess\np = subprocess.Popen(['sleep', '60'], start_new_session=True)\nopen({:?}, 'a').write(str(p.pid) + '\\n')\n",
        pids.to_str().unwrap()
    );
    put(&e.root, "tests/test_app.py", tests_with(&spawn).as_bytes());
    commit(&e, "tests");
    let _ = run(&e);
    let alive: Vec<String> = fs::read_to_string(&pids)
        .unwrap_or_default()
        .lines()
        .filter(|p| Path::new(&format!("/proc/{p}")).exists())
        .map(str::to_string)
        .collect();
    for p in &alive {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", p])
            .status();
    }
    assert!(alive.is_empty(), "still running after the audit: {alive:?}");
}

/// Held: `SC_` settings (any case) never reach the checks a mutant runs.
#[test]
fn rt_mu11_sc_settings_do_not_reach_the_checks() {
    let e = setup(RULES, &[], &[("app.py", APP.as_bytes())]);
    let seen = e.d.path().join("seen-env");
    let dump = format!(
        "open({:?}, 'a').write(''.join(k + '\\n' for k in os.environ if k.upper().startswith('SC_')))\n",
        seen.to_str().unwrap()
    );
    put(&e.root, "tests/test_app.py", tests_with(&dump).as_bytes());
    commit(&e, "tests");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(["audits", "work", "--json"])
        .env("SC_VAULT_KEY", "sample-not-a-key")
        .env("sc_fake_token", "sample-not-a-token")
        .current_dir(&e.root)
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    assert!(
        v["audits"][0]["findings"]
            .as_array()
            .is_some_and(|f| f.iter().any(|x| x["rule"] == "mutants:score")),
        "the mutants ran: {v}"
    );
    let leaked = fs::read_to_string(&seen).unwrap();
    assert!(leaked.trim().is_empty(), "reached the checks: {leaked}");
}

/// Held: mutants are made in a scratch copy; the working tree and the
/// stored commit are untouched after a run with survivors.
#[test]
fn rt_mu12_the_working_tree_is_never_mutated() {
    let e = setup(
        RULES,
        &[],
        &[
            ("app.py", APP.as_bytes()),
            ("tests/test_app.py", tests_with("").as_bytes()),
        ],
    );
    let a = run(&e);
    assert!(!survivors(&a).is_empty(), "{a:?}");
    assert_eq!(fs::read_to_string(e.root.join("app.py")).unwrap(), APP);
    assert!(!e.root.join("__pycache__").exists());
    assert!(!e.root.join("tests/__pycache__").exists());
}

/// Held: look-alike operators are not split, and edits next to
/// multi-byte text land on char boundaries and give valid UTF-8.
#[test]
fn rt_mu13_lookalike_operators_and_multibyte_text() {
    for l in [
        "if (a === b) {",
        "if (a !== b) {",
        "let o = a <=> b;",
        "fn f() -> bool {",
        "x >>= 1;",
        "x <<= 1;",
        "let v: Vec<u8> = w;",
        "y = a << b;",
        "y = a >> b;",
        "m => n,",
        "x += 1;",
        "x -= 1;",
        "a ** b",
        "return untrue_value || falsehood",
    ] {
        let s: Vec<String> = mutation_sites(1, l).iter().map(|m| m.describe()).collect();
        let only_bool = s.iter().all(|d| d == "`||` to `&&`");
        assert!(s.is_empty() || only_bool, "{l:?} gave {s:?}");
    }
    let line = "é == ü && \"😀\" != ñ || 名前 > 0";
    let sites = mutation_sites(1, line);
    assert!(!sites.is_empty());
    for m in &sites {
        let out = apply_mutation(line, m).expect("applies");
        assert!(out.is_char_boundary(m.at));
        assert_ne!(out, line);
    }
    // Lines are counted the same way with CRLF and a missing final newline.
    let text = "a = 1\r\nb = x == y\r\nc = 2";
    let m = &mutation_sites(2, "b = x == y")[0];
    assert_eq!(
        apply_mutation(text, m).as_deref(),
        Some("a = 1\r\nb = x != y\r\nc = 2")
    );
    // A site that no longer matches the file is refused, not misapplied.
    assert_eq!(
        apply_mutation("b = x <= y\n", &mutation_sites(1, "b = x == y")[0]),
        None
    );
}

/// Held: a code file that is not UTF-8 is reported as not run, not
/// silently skipped or mangled.
#[test]
fn rt_mu14_non_utf8_code_is_reported() {
    let mut app = b"# caf\xe9\n".to_vec();
    app.extend_from_slice(b"def add(a, b):\n    return a + b\n");
    let e = setup(
        "check ok true\naudit mutants builtin:mutants\n",
        &[],
        &[("app.py", &app)],
    );
    let a = run(&e);
    assert!(
        a.findings.iter().any(|f| f.rule == "mutants:not-run"),
        "{a:?}"
    );
    assert!(survivors(&a).is_empty(), "{a:?}");
}

/// Held: a baseline that never ends is stopped at the rule's timeout and
/// fails closed (critical, not completed).
#[test]
fn rt_mu15_a_hanging_baseline_fails_closed() {
    let e = setup(
        "check slow sleep 60\naudit mutants timeout=2 builtin:mutants\n",
        &[],
        &[("app.py", APP.as_bytes())],
    );
    let t = Instant::now();
    let a = run(&e);
    assert!(t.elapsed().as_secs() < 20, "took {:?}", t.elapsed());
    assert!(!a.completed, "{a:?}");
    assert_eq!(a.findings[0].severity, Severity::Critical);
    assert!(a.blocking >= 1);
}

/// Held: a change that deletes the check script its branch names does
/// not get a clean result: the checks fail on the change, which blocks.
#[test]
fn rt_mu16_deleting_the_check_script_fails_closed() {
    let e = setup(
        "check test sh tools/check.sh\naudit mutants builtin:mutants\n",
        &[("tools/check.sh", b"python3 tests/test_app.py\n")],
        &[("app.py", APP.as_bytes())],
    );
    // The change deletes the script; its checks then fail on the change.
    fs::remove_file(e.root.join("tools/check.sh")).unwrap();
    commit(&e, "rm");
    let a = run(&e);
    assert!(a.blocking >= 1, "{a:?}");
}
