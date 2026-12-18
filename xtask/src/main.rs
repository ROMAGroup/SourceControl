//! Repo tooling for people and agents. Cross-platform (no shell scripts), no
//! dependencies. Every command prints what it ran and a PASS / FAIL / NOT RUN
//! line per step, so an agent can paste the result into a PR honestly.
//!
//!   cargo xtask check     fmt, clippy, all tests (run before every PR)
//!   cargo xtask audit     dependency advisories and licences, secret scan of this repo, unsafe check
//!   cargo xtask redteam   red-team, transport and history suites, then parsers under 20,000 random inputs each
//!   cargo xtask fuzz      only the parsers under random inputs (CI runs this after `check`,
//!                         which already ran the suites, so they don't run twice)
//!   cargo xtask bench     speed benchmark with numbers (release build)
//!   cargo xtask all       check, audit and redteam
//!
//! The summary shows how long each step took, so a step that gets slow is
//! seen the day it happens.

use std::io::{BufRead, BufReader};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

#[derive(PartialEq)]
enum Outcome {
    Pass,
    Fail,
    NotRun(String),
}

struct Step {
    name: &'static str,
    outcome: Outcome,
    /// Whole seconds the step ran; `None` if it never started.
    secs: Option<u64>,
}

fn run(name: &'static str, prog: &str, args: &[&str], env: &[(&str, &str)]) -> Step {
    println!("\n==> {name}: {prog} {}", args.join(" "));
    let mut c = Command::new(prog);
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    let started = Instant::now();
    let outcome = if args.first() == Some(&"test") {
        run_tests(c, prog)
    } else {
        match c.status() {
            Ok(s) if s.success() => Outcome::Pass,
            Ok(_) => Outcome::Fail,
            Err(e) => Outcome::NotRun(format!("could not start {prog}: {e}")),
        }
    };
    let secs = match outcome {
        Outcome::NotRun(_) => None,
        _ => Some(started.elapsed().as_secs()),
    };
    Step {
        name,
        outcome,
        secs,
    }
}

/// Runs `cargo test`, echoing its output, and fails it if a test binary
/// ran nothing because a filter dropped every test. A test name given
/// without `--test` in front is a filter, so every suite ran 0 tests and
/// the step still passed (found 2026-12-12 after a merge).
fn run_tests(mut c: Command, prog: &str) -> Outcome {
    c.stdout(Stdio::piped());
    let mut child = match c.spawn() {
        Ok(child) => child,
        Err(e) => return Outcome::NotRun(format!("could not start {prog}: {e}")),
    };
    let mut emptied = 0;
    if let Some(out) = child.stdout.take() {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            println!("{line}");
            if filtered_to_nothing(&line) {
                emptied += 1;
            }
        }
    }
    match child.wait() {
        Ok(s) if s.success() && emptied == 0 => Outcome::Pass,
        Ok(s) if s.success() => {
            println!(
                "\n{emptied} test binar{} ran no test: every test was filtered out. A name meant as `--test <name>` is missing its `--test`?",
                if emptied == 1 { "y" } else { "ies" }
            );
            Outcome::Fail
        }
        Ok(_) => Outcome::Fail,
        Err(e) => Outcome::NotRun(format!("{prog} did not finish: {e}")),
    }
}

/// A `test result:` line for a binary whose tests were all filtered out.
fn filtered_to_nothing(line: &str) -> bool {
    let Some(rest) = line.trim().strip_prefix("test result: ") else {
        return false;
    };
    let count = |what: &str| -> u64 {
        rest.split(';')
            .find_map(|part| part.trim().strip_suffix(what))
            .and_then(|n| n.trim().rsplit(' ').next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    };
    count("passed") + count("failed") + count("ignored") == 0 && count("filtered out") > 0
}

/// Every test in the workspace, with the test binaries run side by side.
/// `cargo test` runs one binary at a time, so on a 4-core runner most cores
/// sat idle and the step neared the CI budget (handbook speed.md). The same
/// tests run, each binary's output is printed whole when it ends, and the
/// "every test filtered out" check still applies. Doc tests run after.
fn all_tests() -> Step {
    let name = "tests";
    println!("\n==> {name}: cargo test --workspace (test binaries in parallel), then --doc");
    let started = Instant::now();
    let built = Command::new("cargo")
        .args(["test", "--workspace", "--no-run", "--message-format=json"])
        .stderr(Stdio::inherit())
        .output();
    let built = match built {
        Ok(o) => o,
        Err(e) => {
            return Step {
                name,
                outcome: Outcome::NotRun(format!("could not start cargo: {e}")),
                secs: None,
            };
        }
    };
    if !built.status.success() {
        return Step {
            name,
            outcome: Outcome::Fail,
            secs: Some(started.elapsed().as_secs()),
        };
    }
    let bins = test_binaries(&String::from_utf8_lossy(&built.stdout));
    if bins.is_empty() {
        return Step {
            name,
            outcome: Outcome::NotRun("cargo built no test binary".into()),
            secs: None,
        };
    }
    let jobs = std::thread::available_parallelism().map_or(2, |n| n.get());
    let queue = std::sync::Mutex::new(bins.into_iter());
    let failed = std::sync::atomic::AtomicUsize::new(0);
    let emptied = std::sync::atomic::AtomicUsize::new(0);
    let print = std::sync::Mutex::new(());
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                loop {
                    let next = queue.lock().unwrap().next();
                    let Some(bin) = next else { break };
                    let out = Command::new(&bin.exe).current_dir(&bin.dir).output();
                    let _held = print.lock().unwrap();
                    println!("     Running {} ({})", bin.target, bin.exe);
                    match out {
                        Ok(o) => {
                            let text = String::from_utf8_lossy(&o.stdout);
                            for line in text.lines() {
                                println!("{line}");
                                if filtered_to_nothing(line) {
                                    emptied.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                }
                            }
                            eprint!("{}", String::from_utf8_lossy(&o.stderr));
                            if !o.status.success() {
                                failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        Err(e) => {
                            println!("could not start {}: {e}", bin.exe);
                            failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    let failed = failed.into_inner();
    let emptied = emptied.into_inner();
    if failed > 0 {
        println!(
            "\n{failed} test binar{} failed",
            if failed == 1 { "y" } else { "ies" }
        );
    }
    let mut outcome = if failed > 0 {
        Outcome::Fail
    } else if emptied > 0 {
        println!(
            "\n{emptied} test binar{} ran no test: every test was filtered out. A name meant as `--test <name>` is missing its `--test`?",
            if emptied == 1 { "y" } else { "ies" }
        );
        Outcome::Fail
    } else {
        Outcome::Pass
    };
    let mut doc = Command::new("cargo");
    doc.args(["test", "--workspace", "--doc"]);
    let doc = run_tests(doc, "cargo");
    if outcome == Outcome::Pass && doc != Outcome::Pass {
        outcome = doc;
    }
    Step {
        name,
        outcome,
        secs: Some(started.elapsed().as_secs()),
    }
}

/// A test binary cargo built: what it tests, where it is, where to run it
/// (its package's directory, as `cargo test` does).
#[derive(Debug, PartialEq)]
struct TestBinary {
    target: String,
    exe: String,
    dir: std::path::PathBuf,
}

/// The test binaries in `cargo test --no-run --message-format=json` output.
fn test_binaries(json_lines: &str) -> Vec<TestBinary> {
    let mut out: Vec<TestBinary> = json_lines
        .lines()
        .filter(|l| l.contains(r#""reason":"compiler-artifact""#) && test_profile(l))
        .filter_map(|l| {
            let exe = json_str(l, "executable")?;
            let manifest = json_str(l, "manifest_path")?;
            let target = json_str(l, "src_path")?;
            let dir = std::path::Path::new(&manifest).parent()?.to_path_buf();
            Some(TestBinary { target, exe, dir })
        })
        .collect();
    out.sort_by(|a, b| a.exe.cmp(&b.exe));
    out.dedup_by(|a, b| a.exe == b.exe);
    out
}

/// Whether the artifact was built with the test profile: a test binary.
/// The target object has a `"test":true` of its own (the target can be
/// tested), so only the profile counts; the plain `sc` binary has it too.
fn test_profile(line: &str) -> bool {
    line.split_once(r#""profile":{"#)
        .and_then(|(_, rest)| rest.split_once('}'))
        .is_some_and(|(profile, _)| profile.contains(r#""test":true"#))
}

/// The first string value for `key` in one line of cargo's JSON, unescaped.
/// Enough for cargo's own messages; xtask has no dependencies.
fn json_str(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = line.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut chars = line[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

fn cargo_subcommand_installed(sub: &str) -> bool {
    Command::new("cargo")
        .args([sub, "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn optional(name: &'static str, sub: &'static str, args: &[&str]) -> Step {
    if !cargo_subcommand_installed(sub) {
        return Step {
            name,
            outcome: Outcome::NotRun(format!(
                "cargo-{sub} not installed (cargo install --locked cargo-{sub})"
            )),
            secs: None,
        };
    }
    let mut a = vec![sub];
    a.extend_from_slice(args);
    run(name, "cargo", &a, &[])
}

fn check() -> Vec<Step> {
    vec![
        run("format", "cargo", &["fmt", "--all", "--check"], &[]),
        run(
            "lint",
            "cargo",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
            &[],
        ),
        all_tests(),
    ]
}

fn audit() -> Vec<Step> {
    let mut steps = vec![
        optional("advisories", "audit", &[]),
        optional("licences and bans", "deny", &["check"]),
        // Dogfood: the repo itself must pass its own secret scan.
        run(
            "secret scan of this repo",
            "cargo",
            &["run", "-q", "-p", "sc", "--", "check", "."],
            &[],
        ),
    ];
    println!("\n==> unsafe code");
    let lib = std::fs::read_to_string("crates/sc/src/lib.rs").unwrap_or_default();
    steps.push(Step {
        name: "unsafe code forbidden",
        outcome: if lib.contains("#![forbid(unsafe_code)]") {
            Outcome::Pass
        } else {
            Outcome::Fail
        },
        secs: Some(0),
    });
    steps
}

fn suites() -> Step {
    run(
        "red-team suite",
        "cargo",
        &[
            "test",
            "-p",
            "sc",
            "--test",
            "redteam",
            "--test",
            "transport",
            "--test",
            "history",
            "--test",
            "redteam_history",
            "--test",
            "integrity",
            "--test",
            "redteam_integrity",
            "--test",
            "audits",
            "--test",
            "redteam_audits",
            "--test",
            "redteam_mutants",
            "--test",
            "mutants",
            "--test",
            "agents",
            "--test",
            "redteam_agents",
            "--test",
            "redteam_freeze",
            "--test",
            "redteam_vault_lock",
            "--test",
            "redteam_import_order",
            "--test",
            "redteam_rules_index",
            "--test",
            "redteam_commit_graph",
            "--test",
            "redteam_vault_rollback",
            "--test",
            "redteam_vault_review_notes",
            "--test",
            "redteam_rules_follow_main",
            "--test",
            "review_pr45_rules_follow_main",
            "--test",
            "review2_pr45_rules_follow_main",
            "--test",
            "review3_pr45_rules_follow_main",
            "--test",
            "review4_pr45_rules_follow_main",
            "--test",
            "rules_then",
            "--test",
            "review5_pr45_rules_follow_main",
            "--test",
            "review6_pr45_rules_follow_main",
            "--test",
            "redteam_receive_names",
            "--test",
            "redteam_hub_pull",
            "--test",
            "review_pr43",
            "--test",
            "review2_pr43",
            "--test",
            "review3_pr43",
            "--test",
            "review4_pr43",
            "--test",
            "redteam_push_protect",
            "--test",
            "redteam_t127",
        ],
        &[],
    )
}

fn fuzz() -> Step {
    run(
        "parsers under random input",
        "cargo",
        &["test", "-p", "sc", "--lib", "--release", "packet::"],
        &[("PROPTEST_CASES", "20000")],
    )
}

fn redteam() -> Vec<Step> {
    vec![suites(), fuzz()]
}

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    let steps = match task.as_str() {
        "check" => check(),
        "audit" => audit(),
        "redteam" => redteam(),
        "fuzz" => vec![fuzz()],
        "bench" => vec![run(
            "benchmark (release build)",
            "cargo",
            &["run", "--release", "-q", "-p", "sc", "--example", "bench"],
            &[],
        )],
        "all" => [check(), audit(), redteam()]
            .into_iter()
            .flatten()
            .collect(),
        _ => {
            eprintln!("usage: cargo xtask <check|audit|redteam|fuzz|bench|all>");
            return ExitCode::from(2);
        }
    };
    println!("\n---- summary ({task}) ----");
    let mut failed = false;
    for s in &steps {
        let took = s.secs.map(|t| format!(" ({t}s)")).unwrap_or_default();
        match &s.outcome {
            Outcome::Pass => println!("PASS     {}{took}", s.name),
            Outcome::Fail => {
                failed = true;
                println!("FAIL     {}{took}", s.name)
            }
            Outcome::NotRun(why) => println!("NOT RUN  {} ({why})", s.name),
        }
    }
    let total: u64 = steps.iter().filter_map(|s| s.secs).sum();
    println!("TIME     {total}s");
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_binaries_reads_cargo_json() {
        let json = concat!(
            r#"{"reason":"compiler-artifact","manifest_path":"C:\\w\\crates\\sc\\Cargo.toml","target":{"kind":["test"],"src_path":"C:\\w\\crates\\sc\\tests\\a.rs"},"profile":{"test":true},"executable":"C:\\w\\target\\a-1.exe","fresh":true}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/w/crates/sc/Cargo.toml","target":{"kind":["bin"],"src_path":"/w/crates/sc/src/main.rs","test":true},"profile":{"test":false},"executable":"/w/target/debug/sc","fresh":true}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/w/xtask/Cargo.toml","target":{"kind":["bin"],"src_path":"/w/xtask/src/main.rs"},"profile":{"test":true},"executable":"/w/target/xtask-2","fresh":true}"#,
            "\n",
            r#"{"reason":"build-finished","success":true}"#,
        );
        let bins = super::test_binaries(json);
        assert_eq!(bins.len(), 2, "{bins:?}");
        let win = bins.iter().find(|b| b.exe.starts_with("C:")).unwrap();
        assert_eq!(win.exe, r"C:\w\target\a-1.exe");
        #[cfg(windows)]
        assert_eq!(win.dir, std::path::Path::new(r"C:\w\crates\sc"));
        assert!(win.target.ends_with("a.rs"));
        let unix = bins.iter().find(|b| b.exe.starts_with('/')).unwrap();
        assert_eq!(unix.exe, "/w/target/xtask-2");
        assert_eq!(unix.dir, std::path::Path::new("/w/xtask"));
    }

    use super::filtered_to_nothing;

    #[test]
    fn a_binary_filtered_to_nothing_is_seen() {
        assert!(filtered_to_nothing(
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 61 filtered out; finished in 0.00s"
        ));
    }

    #[test]
    fn normal_results_are_not() {
        for l in [
            "test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 66 filtered out; finished in 0.41s",
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s",
            "test result: ok. 0 passed; 0 failed; 2 ignored; 0 measured; 3 filtered out; finished in 0.00s",
            "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 9 filtered out; finished in 0.1s",
            "running 3 tests",
        ] {
            assert!(!filtered_to_nothing(l), "{l}");
        }
    }
}
