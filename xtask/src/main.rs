//! Repo tooling for people and agents. Cross-platform (no shell scripts), no
//! dependencies. Every command prints what it ran and a PASS / FAIL / NOT RUN
//! line per step, so an agent can paste the result into a PR honestly.
//!
//!   cargo xtask check     fmt, clippy, all tests (run before every PR)
//!   cargo xtask audit     dependency advisories and licences, secret scan of this repo, unsafe check
//!   cargo xtask redteam   red-team, transport and history suites, then parsers under 20,000 random inputs each
//!   cargo xtask bench     speed benchmark with numbers (release build)
//!   cargo xtask all       all three

use std::process::{Command, ExitCode};

#[derive(PartialEq)]
enum Outcome {
    Pass,
    Fail,
    NotRun(String),
}

struct Step {
    name: &'static str,
    outcome: Outcome,
}

fn run(name: &'static str, prog: &str, args: &[&str], env: &[(&str, &str)]) -> Step {
    println!("\n==> {name}: {prog} {}", args.join(" "));
    let mut c = Command::new(prog);
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    let outcome = match c.status() {
        Ok(s) if s.success() => Outcome::Pass,
        Ok(_) => Outcome::Fail,
        Err(e) => Outcome::NotRun(format!("could not start {prog}: {e}")),
    };
    Step { name, outcome }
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
        run("tests", "cargo", &["test", "--workspace"], &[]),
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
    });
    steps
}

fn redteam() -> Vec<Step> {
    vec![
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
            ],
            &[],
        ),
        run(
            "parsers under random input",
            "cargo",
            &["test", "-p", "sc", "--lib", "--release", "packet::"],
            &[("PROPTEST_CASES", "20000")],
        ),
    ]
}

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    let steps = match task.as_str() {
        "check" => check(),
        "audit" => audit(),
        "redteam" => redteam(),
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
            eprintln!("usage: cargo xtask <check|audit|redteam|bench|all>");
            return ExitCode::from(2);
        }
    };
    println!("\n---- summary ({task}) ----");
    let mut failed = false;
    for s in &steps {
        match &s.outcome {
            Outcome::Pass => println!("PASS     {}", s.name),
            Outcome::Fail => {
                failed = true;
                println!("FAIL     {}", s.name)
            }
            Outcome::NotRun(why) => println!("NOT RUN  {} ({why})", s.name),
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
