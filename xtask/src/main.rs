//! Repo tooling for people and agents. Cross-platform (no shell scripts), no
//! dependencies. Every command prints what it ran and a PASS / FAIL / NOT RUN
//! line per step, so an agent can paste the result into a PR honestly.
//!
//!   cargo xtask check     fmt, clippy, all tests (run before every PR)
//!   cargo xtask check lint|core|found|unit|host|outside|outside-found|queue
//!                         a part of it, for CI's jobs: `outside` runs the tests against a
//!                         stand-in internet and GitHub, `queue` those of the landing queue,
//!                         `core` the other test files of `sc`, `lint` fmt and clippy. The files
//!                         that reviews and red teams left are apart: `found`, `outside-found`
//!   cargo xtask audit     dependency advisories and licences, secret scan of this repo, details
//!                         of real machines in it, unsafe check
//!   cargo xtask details [file...]
//!                         only the search for such details, or in the text of a pull request
//!   cargo xtask redteam   every test file that a review or a red team left, by its name, and the
//!                         other suites of attacks, then parsers under 20,000 random inputs each
//!   cargo xtask fuzz      only the parsers under random inputs (CI runs this after `check`,
//!                         which already ran the suites, so they don't run twice)
//!   cargo xtask bench     speed benchmark with numbers (release build)
//!   cargo xtask limits claude|codex
//!                         whether an agent's commands are held back by the real program,
//!                         signed in on this computer (one short task on your plan)
//!   cargo xtask all       check, audit and redteam
//!
//! The summary shows how long each step took, so a step that gets slow is
//! seen the day it happens.

mod details;

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq)]
enum Outcome {
    Pass,
    Fail,
    /// It could not run. That is no pass, so the command fails too.
    NotRun(String),
    /// A tool that not every computer has is missing. CI has them all, so
    /// there it fails.
    Missing(String),
}

impl Outcome {
    fn fails(&self, ci: bool) -> bool {
        match self {
            Outcome::Pass => false,
            Outcome::Fail | Outcome::NotRun(_) => true,
            Outcome::Missing(_) => ci,
        }
    }
}

/// What tells `sc` that nobody is there (`started.rs` in crates/sc). Taken
/// away for our tests, which try what a person does: `sc verify` runs them
/// too.
const STARTED_FOR: &str = "SOURCECONTROL_STARTED_FOR";

struct Step {
    name: &'static str,
    outcome: Outcome,
    /// Whole seconds the step ran; `None` if it never started.
    secs: Option<u64>,
}

/// Cargo without what `cargo run`, which started this program, set for it. Some
/// packages are built anew when that changes (`ring`, and all that needs it), so
/// `cargo test` by itself and here built everything over again, by turns.
fn cargo() -> Command {
    let mut c = Command::new("cargo");
    for (name, _) in std::env::vars_os() {
        let n = name.to_string_lossy();
        if n.starts_with("CARGO_PKG_") || n.starts_with("CARGO_MANIFEST_") {
            c.env_remove(&name);
        }
    }
    c
}

fn run(name: &'static str, prog: &str, args: &[&str], env: &[(&str, &str)]) -> Step {
    println!("\n==> {name}: {prog} {}", args.join(" "));
    let mut c = match prog {
        "cargo" => cargo(),
        _ => Command::new(prog),
    };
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
        Outcome::NotRun(_) | Outcome::Missing(_) => None,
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
    c.env_remove(STARTED_FOR);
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
/// sat idle and the step neared the CI budget (handbook speed.md). Here every
/// test runs, each in a process of its own ([`run_each`]). Doc tests run after.
///
/// `part`: only those tests. CI gives each part a job of its own, so that
/// all of them keep to the time of one job. `share`: only that share of it.
fn all_tests(part: Option<Part>, share: Share) -> Step {
    let name = "tests";
    println!("\n==> {name}: cargo test --workspace, each test in a process of its own, then --doc");
    let started = Instant::now();
    let mut build = vec!["test", "--no-run", "--message-format=json"];
    let some = part
        .map(|p| part_of_the_tests(Path::new("."), p, share))
        .transpose();
    let some = match some {
        Ok(h) => h.unwrap_or_default(),
        Err(e) => {
            return Step {
                name,
                outcome: Outcome::NotRun(format!("could not list the test files: {e}")),
                secs: None,
            };
        }
    };
    build.extend(Part::packages(part));
    build.extend(some.iter().map(String::as_str));
    let built = cargo().args(build).stderr(Stdio::inherit()).output();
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
    let bins = match those_to_run(bins, part, &some) {
        Ok(b) => b,
        Err(why) => {
            return Step {
                name,
                outcome: Outcome::NotRun(why),
                secs: None,
            };
        }
    };
    // The host's tests also use the program `sc`, which cargo builds for `sc`'s
    // own tests only. From the library that is there it takes seconds; each of
    // these tests by itself had it compiled anew, two minutes on Windows.
    if matches!(part, Some(Part::Host | Part::Runs)) {
        let mut sc = cargo();
        sc.args([
            "build",
            "-q",
            "--bins",
            "--package",
            "sc",
            "--package",
            HOST,
        ]);
        if !sc.status().is_ok_and(|s| s.success()) {
            return Step {
                name,
                outcome: Outcome::Fail,
                secs: Some(started.elapsed().as_secs()),
            };
        }
    }
    let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
    let ran = run_each(&bins, cores);
    let mut outcome = ran.outcome();
    println!("{}", ran.said(started.elapsed()));
    if part.is_none_or(Part::has_unit_tests) && share.nth == 1 {
        let mut doc = cargo();
        doc.args(["test", "--doc"]).args(Part::packages(part));
        let doc = run_tests(doc, "cargo");
        if outcome == Outcome::Pass && doc != Outcome::Pass {
            outcome = doc;
        }
    }
    Step {
        name,
        outcome,
        secs: Some(started.elapsed().as_secs()),
    }
}

/// What cargo has to build for one part: linking a hundred test binaries
/// takes a minute, and each part needs only its own. `root` is the
/// workspace. Which packages: [`Part::packages`].
fn part_of_the_tests(root: &Path, part: Part, share: Share) -> std::io::Result<Vec<String>> {
    let mut args: Vec<String> = vec![];
    if part.has_unit_tests() && share.nth == 1 {
        args.extend(["--lib".into(), "--bins".into()]);
    }
    let mut dirs = vec![root.join("xtask")];
    for krate in std::fs::read_dir(root.join("crates"))? {
        dirs.push(krate?.path());
    }
    let mut files = vec![];
    for krate in dirs.iter().filter(|d| d.join("tests").is_dir()) {
        for f in std::fs::read_dir(krate.join("tests"))? {
            files.push((f?.path(), krate));
        }
    }
    files.sort();
    let mut names = vec![];
    for (f, krate) in files {
        // Cargo's own rule: `name.rs`, or a folder with a `main.rs`.
        let file = if f.is_dir() {
            f.join("main.rs")
        } else {
            f.clone()
        };
        let known = file.extension().is_some_and(|e| e == "rs") && file.is_file();
        if known && Part::of_test_file(krate, &file) == part {
            let name = f.file_stem().unwrap_or_default().to_string_lossy();
            names.push(name.into_owned());
        }
    }
    let start = if part == Part::Host { UNIT_OF_HOST } else { 0 };
    for name in share.of(names, start, &TAKES) {
        args.extend(["--test".into(), name]);
    }
    Ok(args)
}

/// One of the equal shares of a part's test files: a machine that has only
/// some of them to test has only those to build, too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Share {
    nth: usize,
    all: usize,
}

/// How long the tests of a file take together, in seconds, on GitHub's Windows
/// machines, where it is much more than for most. A share gets the file that
/// takes longest of those that are left whenever it has least to do. A name
/// that is missing or wrong here makes the shares less equal, and no more.
const TAKES: [(&str, u32); 33] = [
    ("redteam_batch", 274),
    ("private", 231),
    ("redteam_queue", 225),
    ("records", 211),
    ("github", 174),
    ("unseen", 149),
    ("rules_add_to_main", 142),
    ("landing", 87),
    ("redteam_t127", 73),
    ("stays_closed", 71),
    ("queue_batch", 68),
    ("language", 68),
    ("busy", 63),
    ("push", 62),
    ("rt_held2", 59),
    ("queue", 57),
    ("server", 57),
    ("debug", 52),
    ("agents", 51),
    ("rt_env", 42),
    ("large_files", 41),
    ("started", 40),
    ("joining", 40),
    ("runs", 40),
    ("rv_queue_rules", 33),
    ("import_private", 31),
    ("redteam_rules_index", 29),
    ("integrity", 29),
    ("review4_pr43", 28),
    ("redteam_who", 25),
    ("redteam_receive_names", 24),
    ("rules_opened", 23),
    ("answered", 23),
];
/// The same for a file that isn't there, and for the host's unit tests, which
/// its first share has beside its files.
const TAKES_ELSE: u32 = 8;
const UNIT_OF_HOST: u32 = 72;

impl Share {
    const WHOLE: Share = Share { nth: 1, all: 1 };

    /// A part and a share of it, as `check` takes them: `core`, or `core:2/3`.
    fn read(name: &str) -> Option<(Part, Share)> {
        let (part, share) = match name.split_once(':') {
            Some((part, share)) => {
                let (nth, all) = share.split_once('/')?;
                let (nth, all) = (nth.parse().ok()?, all.parse().ok()?);
                (part, Share { nth, all })
            }
            None => (name, Share::WHOLE),
        };
        let (_, part) = Part::ALL.iter().find(|(n, _)| *n == part)?;
        (1..=share.all)
            .contains(&share.nth)
            .then_some((*part, share))
    }

    /// Its own of these names. Two files of one name, in two packages, are
    /// always in one share: cargo builds both when it is asked for either.
    /// `first`: what the first share has to do besides. `takes`: [`TAKES`].
    fn of(self, names: Vec<String>, first: u32, takes: &[(&str, u32)]) -> Vec<String> {
        let takes = |name: &str| {
            let known = takes.iter().find(|(n, _)| *n == name);
            known.map_or(TAKES_ELSE, |(_, secs)| *secs)
        };
        let mut each: Vec<&String> = names.iter().collect();
        each.sort_by_key(|n| (std::cmp::Reverse(takes(n)), n.as_str()));
        each.dedup();
        let mut shares = vec![(0, vec![]); self.all];
        shares[0].0 = first;
        for name in each {
            let least = shares.iter_mut().min_by_key(|(secs, _)| *secs).unwrap();
            least.0 += takes(name);
            least.1.push(name.clone());
        }
        let mine = &shares[self.nth - 1].1;
        names.iter().filter(|n| mine.contains(n)).cloned().collect()
    }
}

/// The parts of the tests, one for each of CI's jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// The test files that are in no other part.
    Core,
    /// Those of them that reviews and red teams left ([`is_finding`]).
    Found,
    /// The unit tests of every package but the host's.
    Unit,
    /// The host's own package: its unit tests, and the test files that are in
    /// no part below.
    Host,
    /// The host's test files about agent runs ([`is_of_runs`]).
    Runs,
    /// Runs against the stand-in internet: the file says `mod common;`.
    Outside,
    /// Those of them that reviews and red teams left.
    OutsideFound,
    /// Runs a landing queue: the file says `mod queue_common;`, or starts one
    /// beside a host with `queue_run(`.
    Queue,
}

/// The folder and the package of [`Part::Host`].
const HOST: &str = "sc-host";

fn is_host(krate: &Path) -> bool {
    krate.file_name().is_some_and(|n| n == HOST)
}

/// Whether one of the host's test files is about agent runs, by its name: they
/// wait for real runs, and the host's other tests take nearly all of the five
/// minutes that a job has.
fn is_of_runs(file: &Path) -> bool {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    name.starts_with("run")
}

/// Whether a test file is named after a review or a red team that found what
/// it tests, as AGENTS.md says. They are about half of all, by files and by
/// time, and a name keeps its file in one part whatever else is added.
fn is_finding(file: &Path) -> bool {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let starts = ["redteam", "review", "rt", "rv", "rx"];
    starts.iter().any(|s| name.starts_with(s))
}

impl Part {
    /// All of them, by the name that `check` takes.
    const ALL: [(&str, Part); 8] = [
        ("core", Part::Core),
        ("found", Part::Found),
        ("unit", Part::Unit),
        ("host", Part::Host),
        ("runs", Part::Runs),
        ("outside", Part::Outside),
        ("outside-found", Part::OutsideFound),
        ("queue", Part::Queue),
    ];

    /// The part a file of `krate`'s `tests` folder is in. One that cannot be
    /// read is where its package is, so it still runs.
    fn of_test_file(krate: &Path, file: &Path) -> Part {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        let says = |what: &str| text.lines().any(|l| l.trim() == what);
        match (says("mod common;"), says("mod queue_common;")) {
            (true, _) if is_finding(file) => Part::OutsideFound,
            (true, _) => Part::Outside,
            (_, true) => Part::Queue,
            _ if text.contains("queue_run(") => Part::Queue,
            _ if is_host(krate) && is_of_runs(file) => Part::Runs,
            _ if is_host(krate) => Part::Host,
            _ if is_finding(file) => Part::Found,
            _ => Part::Core,
        }
    }

    /// The part `krate`'s unit tests are in. Never told from what the source
    /// says: this file names the marks above, was taken for a queue test, and
    /// its own tests ran in no part (review of #143).
    fn of_unit_tests(krate: &Path) -> Part {
        if is_host(krate) {
            Part::Host
        } else {
            Part::Unit
        }
    }

    fn of_binary(b: &TestBinary) -> Part {
        if is_test_file(b) {
            Part::of_test_file(&b.dir, Path::new(&b.target))
        } else {
            Part::of_unit_tests(&b.dir)
        }
    }

    fn has_unit_tests(self) -> bool {
        matches!(self, Part::Unit | Part::Host)
    }

    /// The packages cargo looks in for one part, or for all tests.
    fn packages(part: Option<Part>) -> &'static [&'static str] {
        match part {
            Some(Part::Core | Part::Found | Part::Unit) => &["--workspace", "--exclude", HOST],
            Some(Part::Host | Part::Runs) => &["--package", HOST],
            _ => &["--workspace"],
        }
    }
}

/// The binaries of this part, as long as they are all there: a test file
/// that cargo did not build would be missed by nobody. `asked` is what
/// [`part_of_the_tests`] asked for.
fn those_to_run(
    bins: Vec<TestBinary>,
    part: Option<Part>,
    asked: &[String],
) -> Result<Vec<TestBinary>, String> {
    let bins: Vec<_> = bins
        .into_iter()
        .filter(|b| part.is_none_or(|p| p == Part::of_binary(b)))
        .collect();
    let built = bins.iter().filter(|b| is_test_file(b)).count();
    let wanted = asked.iter().filter(|a| *a == "--test").count();
    if bins.is_empty() || (part.is_some() && built != wanted) {
        return Err(format!(
            "this part has {wanted} test files, and cargo built {built}"
        ));
    }
    Ok(bins)
}

/// Whether it is a file of its package's `tests` folder, not unit tests.
fn is_test_file(b: &TestBinary) -> bool {
    let inside = b.target.strip_prefix(&*b.dir.to_string_lossy());
    inside.is_some_and(|p| p.split(['/', '\\']).nth(1) == Some("tests"))
}

/// One test of a binary, which runs it in a process of its own.
struct Test<'a> {
    bin: &'a TestBinary,
    name: String,
}

impl Test<'_> {
    /// `temp`: where its temporary files go, if not where everybody's do.
    fn command(&self, temp: Option<&Path>) -> Command {
        let mut c = command(self.bin);
        c.args(["--test-threads=1", "--exact", &self.name]);
        for name in ["TMPDIR", "TEMP", "TMP"] {
            c.envs(temp.map(|t| (name, t)));
        }
        c
    }
}

fn command(bin: &TestBinary) -> Command {
    let mut c = Command::new(&bin.exe);
    // `sc` is built (`all_tests`), so no test builds it.
    c.env_remove(STARTED_FOR).env("SC_TEST_BUILT", "1");
    c.current_dir(&bin.dir);
    c
}

/// How the tests went.
#[derive(Debug, Default, PartialEq, Eq)]
struct Tests {
    passed: usize,
    failed: usize,
    ignored: usize,
    /// Binaries that did not say which tests they have.
    broken: usize,
}

impl Tests {
    fn outcome(&self) -> Outcome {
        match self {
            Tests {
                failed: 0,
                broken: 0,
                passed: 1..,
                ..
            } => Outcome::Pass,
            Tests {
                failed: 0,
                broken: 0,
                ..
            } => Outcome::NotRun("not one test ran".into()),
            _ => Outcome::Fail,
        }
    }

    /// In the words of Rust's own test runner, which people and tools look for.
    fn said(&self, took: Duration) -> String {
        let how = if self.outcome() == Outcome::Pass {
            "ok"
        } else {
            "FAILED"
        };
        let mut said = format!(
            "\ntest result: {how}. {} passed; {} failed; {} ignored; 0 measured; 0 filtered out; finished in {:.2}s",
            self.passed,
            self.failed,
            self.ignored,
            took.as_secs_f32()
        );
        if self.broken > 0 {
            let n = self.broken;
            said.push_str(&format!(
                "\n{n} test programs did not say which tests they have"
            ));
        }
        said
    }
}

/// The tests of `bin` that run, and how many it ignores.
fn tests_of(bin: &TestBinary) -> Result<(Vec<String>, usize), String> {
    let list = |more: &[&str]| {
        let mut c = command(bin);
        c.args(["--list", "--format", "terse"]).args(more);
        let r = run_limited(&mut c, LIMIT, LEFT).map_err(|e| e.to_string())?;
        if let Some(why) = r.wrong {
            return Err(why);
        }
        let said = String::from_utf8_lossy(&r.out).into_owned();
        let named = said.lines().filter_map(|l| l.strip_suffix(": test"));
        Ok(named.map(str::to_owned).collect::<Vec<_>>())
    };
    let (mut all, ignored) = (list(&[])?, list(&["--ignored"])?);
    all.retain(|t| !ignored.contains(t));
    Ok((all, ignored.len()))
}

/// Runs every test of `bins`, each in a process of its own: a file whose tests
/// run one after another took 15 minutes on Windows while other cores had
/// nothing left to do. As many at a time as there are `cores`, because tests
/// with a limit in seconds failed for want of one (seventh review of #72), and
/// on Windows again with three for each core (#175). Beside them, two for each,
/// those of the files that mostly wait ([`WAITING`]).
fn run_each(bins: &[TestBinary], cores: usize) -> Tests {
    use std::sync::Mutex;
    let ran = Mutex::new(Tests::default());
    let mut lanes: [Vec<Test>; 2] = Default::default();
    for (bin, has) in bins.iter().zip(listed(bins, cores)) {
        match has {
            Ok((names, ignored)) => {
                ran.lock().unwrap().ignored += ignored;
                for name in names {
                    let test = Test { bin, name };
                    lanes[usize::from(waits(&test))].push(test);
                }
            }
            Err(why) => {
                println!("{}: {why}", bin.target);
                ran.lock().unwrap().broken += 1;
            }
        }
    }
    let wide = [cores, cores * 2];
    let mut places = places(std::env::var_os(TEMPS));
    std::thread::scope(|s| {
        for (mut lane, wide) in lanes.into_iter().zip(wide) {
            lane.sort_by_key(|t| start_order(&t.name));
            let queue = std::sync::Arc::new(Mutex::new(lane.into_iter()));
            for _ in 0..wide {
                let (queue, ran, place) = (queue.clone(), &ran, places.next());
                s.spawn(move || {
                    loop {
                        let next = queue.lock().unwrap().next();
                        let Some(test) = next else { break };
                        let mut c = test.command(place.as_deref());
                        let began = Instant::now();
                        let r = run_limited(&mut c, LIMIT, LEFT);
                        let mut ran = ran.lock().unwrap();
                        match tell(&test, r, began.elapsed()) {
                            true => ran.passed += 1,
                            false => ran.failed += 1,
                        }
                    }
                });
            }
        }
    });
    ran.into_inner().unwrap()
}

/// Folders for temporary files, as `PATH` lists folders. Tests that run at the
/// same time use different ones, as far as there are enough: on Windows whoever
/// flushes a file waits for all that its file system has under way, so on one
/// they wait for each other (platforms.yml has a file system for each).
const TEMPS: &str = "SC_TEST_TEMPS";

/// Those of [`TEMPS`] in turns, or nothing if there are none.
fn places(all: Option<std::ffi::OsString>) -> impl Iterator<Item = std::path::PathBuf> {
    let all: Vec<_> = all.iter().flat_map(std::env::split_paths).collect();
    all.into_iter()
        .filter(|p| !p.as_os_str().is_empty())
        .collect::<Vec<_>>()
        .into_iter()
        .cycle()
}

/// [`tests_of`] each of them, `jobs` at a time.
fn listed(bins: &[TestBinary], jobs: usize) -> Vec<Result<(Vec<String>, usize), String>> {
    let at = std::sync::atomic::AtomicUsize::new(0);
    let all = std::sync::Mutex::new(vec![]);
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                while let i = at.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    && let Some(b) = bins.get(i)
                {
                    let has = tests_of(b);
                    all.lock().unwrap().push((i, has));
                }
            });
        }
    });
    let mut all = all.into_inner().unwrap();
    all.sort_by_key(|(i, _)| *i);
    all.into_iter().map(|(_, has)| has).collect()
}

/// Prints how a test went, one that failed with all it said. Whether it passed:
/// its program has to say that this one test did, and end well.
fn tell(test: &Test, ran: std::io::Result<Ran>, took: Duration) -> bool {
    let at = format!("test {} {}", test.bin.target, test.name);
    let secs = took.as_secs_f32();
    let r = match ran {
        Ok(r) => r,
        Err(e) => {
            println!("{at} ... FAILED: could not start {}: {e}", test.bin.exe);
            return false;
        }
    };
    let said = String::from_utf8_lossy(&r.out);
    let passed = r.wrong.is_none() && said.lines().any(|l| l.starts_with(ONE_PASSED));
    if passed {
        println!("{at} ... ok ({secs:.1}s)");
    } else {
        let why = r.wrong.as_deref().unwrap_or("it did not run");
        println!("{at} ... FAILED ({secs:.1}s): {why}");
        println!("{said}{}", String::from_utf8_lossy(&r.err));
    }
    if r.left {
        println!("{at}: note: a program that it started goes on");
    }
    passed
}

const ONE_PASSED: &str = "test result: ok. 1 passed; 0 failed; 0 ignored;";

/// The test files, and tests of other files, that wait more than they compute:
/// for a time limit, a run or another program. One missing here still runs, only
/// later.
const WAITING: [&str; 16] = [
    "jobs.rs",
    "joining.rs",
    "landing.rs",
    "language.rs",
    "queue.rs",
    "queue_batch.rs",
    "redteam_queue.rs",
    "rt_env.rs",
    "runner.rs",
    "runs.rs",
    "server.rs",
    "t349_a_large_file_gets_through_a_line_that_keeps_breaking",
    "t390_records_go_on_where_a_broken_connection_left_them",
    "t398_who_is_switched_off_is_out_at_once_whatever_they_do",
    "t416_whoever_sends_lists_without_a_pause_is_taken_out_all_the_same",
    "tests::a_test_binary_that_hangs_is_ended_and_what_it_said_is_kept",
];

fn waits(test: &Test) -> bool {
    let file = test.bin.target.rsplit(['/', '\\']).next();
    let of_it = is_test_file(test.bin) && file.is_some_and(|f| WAITING.contains(&f));
    of_it || WAITING.contains(&&*test.name)
}

/// A test binary that hangs would hold its whole part until CI cuts that off,
/// and nothing it said would be seen. The slowest takes 15 minutes, on Windows.
const LIMIT: Duration = Duration::from_secs(25 * 60);

/// How long what it said may still come after it ended. All of it is there by
/// then; only what its tests left running can hold its output open for longer,
/// for ever if that never ends.
const LEFT: Duration = Duration::from_secs(5);

const SHORT: Duration = Duration::from_millis(1);

/// What a test binary did.
struct Ran {
    out: Vec<u8>,
    err: Vec<u8>,
    /// Why it counts as failed, if it does.
    wrong: Option<String>,
    /// A program that one of its tests started goes on.
    left: bool,
}

/// Runs `c` for `limit` at most. What it said until then is kept: Rust's own
/// test runner names each test that takes over a minute.
fn run_limited(c: &mut Command, limit: Duration, left: Duration) -> std::io::Result<Ran> {
    use std::sync::{Arc, Mutex};
    type Said = Arc<Mutex<Vec<u8>>>;
    fn read(mut from: impl std::io::Read + Send + 'static) -> (Said, JoinHandle<()>) {
        let said = Said::default();
        let to = said.clone();
        let reads = std::thread::spawn(move || {
            let mut part = [0; 8192];
            while let Ok(n @ 1..) = from.read(&mut part) {
                to.lock().unwrap().extend_from_slice(&part[..n]);
            }
        });
        (said, reads)
    }
    c.stdin(Stdio::null());
    let mut child = c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let (out, out_ends) = read(child.stdout.take().expect("piped"));
    let (err, err_ends) = read(child.stderr.take().expect("piped"));
    let began = Instant::now();
    // A short test is not made longer by waiting for its end.
    let nap = || std::thread::sleep((began.elapsed() / 8).clamp(SHORT, SHORT * 20));
    let wrong = loop {
        if let Some(status) = child.try_wait()? {
            break (!status.success()).then(|| status.to_string());
        }
        if began.elapsed() >= limit {
            child.kill()?;
            child.wait()?;
            break Some(format!(
                "stopped after {} seconds. A test above that ran for over 60 seconds and has no result is the one that hangs",
                limit.as_secs()
            ));
        }
        nap();
    };
    let ended = Instant::now();
    let all = || out_ends.is_finished() && err_ends.is_finished();
    while !all() {
        if ended.elapsed() >= left {
            break;
        }
        nap();
    }
    let left = !all();
    let take = |s: &Said| std::mem::take(&mut *s.lock().unwrap());
    let (out, err) = (take(&out), take(&err));
    Ok(Ran {
        out,
        err,
        wrong,
        left,
    })
}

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

/// The tests that take longest, longest first. They start first: one that
/// starts last keeps every other core waiting for it. A test missing here still
/// runs, after these.
const LONGEST: [&str; 40] = [
    "t416_whoever_sends_lists_without_a_pause_is_taken_out_all_the_same",
    "t468_a_run_that_does_not_end_by_itself_is_ended_by_force",
    "t468_a_run_ends_with_all_that_it_started",
    "t462_a_runner_follows_no_link_in_the_folder_of_a_run",
    "t413_a_stranger_keeps_no_place_by_asking_again_and_again",
    "t463_a_run_ends_with_the_right_to_it",
    "rx_1_a_folder_swapped_for_a_link_leads_the_tools_out",
    "g3_a_damaged_entry_has_a_way_out",
    "p_perf_many_paths_many_branches",
    "t461_a_runner_works_only_where_it_is_let",
    "t461_a_copy_of_a_runners_sign_in_shows_itself",
    "t343_messages_of_all_connections_share_one_memory",
    "f20_an_agent_gains_nothing_from_a_rewrite",
    "g17_a_pull_stopped_between_the_files_and_the_branch_goes_on",
    "f14_a_tampered_kept_copy_is_not_believed",
    "every_way_in_gives_the_same_answer",
    "rv96_26_a_bad_ref_in_the_kept_copy_ends_every_pull",
    "g8_a_rewrite_pull_killed_anywhere",
    "rv96_33_files_never_stored_become_public_with_a_pull",
    "t365_a_lander_outlasts_its_host",
    "t441_a_server_works_in_the_sandbox",
    "each_file_needs_its_own_approver_owner_and_number",
    "s2_stopped_at_any_moment",
    "t349_a_large_file_gets_through_a_line_that_keeps_breaking",
    "t399_branches_have_an_end_before_nobody_can_be_told_of_them",
    "rv96_28_every_way_to_start_keeps_private_files_private",
    "rb_h_17_a_line_that_never_stands_still",
    "g18_a_rewrite_does_not_take_a_locked_file",
    "g4_the_ways_out_with_work_of_mine",
    "t465_what_is_left_alone_ends",
    "g6_our_rules_hold_for_a_landing",
    "t390_records_go_on_where_a_broken_connection_left_them",
    "t90_a_fast_forward_landing_does_not_walk_the_whole_history",
    "rp_10_a_long_journal_does_not_stall_branch_creation",
    "t380_a_member_who_filled_the_ring_is_taken_out_for_everybody",
    "repo::sealed::tests::t356_a_changed_pack_opens_for_nobody_and_stops_nothing_else",
    "repo::graph::tests::one_wrong_generation_never_changes_an_answer",
    "rr_12_unique_rules_per_branch_defeat_the_index",
    "t392_no_step_grows_faster_than_the_repository",
    "limited::a_log_of_addresses_is_scanned_in_flat_memory",
];

fn start_order(test: &str) -> usize {
    let at = LONGEST.iter().position(|l| *l == test);
    at.unwrap_or(LONGEST.len())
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
    cargo()
        .args([sub, "--version"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn optional(name: &'static str, sub: &'static str, args: &[&str]) -> Step {
    if !cargo_subcommand_installed(sub) {
        return Step {
            name,
            outcome: Outcome::Missing(format!(
                "cargo-{sub} not installed (cargo install --locked cargo-{sub})"
            )),
            secs: None,
        };
    }
    let mut a = vec![sub];
    a.extend_from_slice(args);
    run(name, "cargo", &a, &[])
}

/// The part of the check that is no tests.
const LINT: &str = "lint";

fn check() -> Vec<Step> {
    let mut steps = lint();
    steps.push(all_tests(None, Share::WHOLE));
    steps
}

fn lint() -> Vec<Step> {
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
    ]
}

fn machine_details(files: &[String]) -> Step {
    println!("\n==> details of real machines and people");
    let started = Instant::now();
    Step {
        name: "no details of real machines",
        outcome: match details::check(files) {
            Ok(true) => Outcome::Pass,
            Ok(false) => Outcome::Fail,
            Err(e) => {
                println!("{e}");
                Outcome::Fail
            }
        },
        secs: Some(started.elapsed().as_secs()),
    }
}

/// `sc check` on a copy of the files that Git has or would add, as they lie in
/// the folder. What building leaves is ignored, and holds words that look like
/// secrets.
fn secret_scan() -> Step {
    const NAME: &str = "secret scan of this repo";
    let to = std::env::temp_dir().join(format!("sc-scan-{}", std::process::id()));
    let step = match copy_to_scan(Path::new("."), &to) {
        Ok(files) => {
            println!("\n==> {} files to scan", files.len());
            let at = to.to_string_lossy().into_owned();
            let check = ["run", "-q", "-p", "sc", "--", "check", &at];
            let mut step = run(NAME, "cargo", &check, &[]);
            if matches!(step.outcome, Outcome::Pass) {
                let said = cargo().args(check).arg("--json").output();
                let said = said.map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
                step.outcome = scanned(&said.unwrap_or_default(), &files);
            }
            step
        }
        Err(e) => Step {
            name: NAME,
            outcome: Outcome::NotRun(format!("could not copy the files: {e}")),
            secs: None,
        },
    };
    let _ = std::fs::remove_dir_all(&to);
    step
}

/// Fails when a file was passed over.
fn scanned(said: &str, files: &[String]) -> Outcome {
    let missed = not_scanned(said, files);
    if missed.is_empty() {
        return Outcome::Pass;
    }
    println!("not looked at, so Git must not have them: {missed:?}");
    Outcome::Fail
}

/// Those of `files` that `sc check --json` said nothing of (it passes over a
/// `target/`), or that it never stores and so does not read (a `.env`).
fn not_scanned<'a>(said: &str, files: &'a [String]) -> Vec<&'a str> {
    let read: std::collections::HashSet<&str> = said
        .split("{\"class\":\"")
        .skip(1)
        .filter(|f| !f.starts_with("never"))
        .filter_map(|f| f.split_once("\"path\":\"")?.1.split_once("\",\"reason\""))
        .map(|(path, _)| path)
        .collect();
    let mut missed: Vec<&str> = files.iter().map(|f| &**f).collect();
    missed.retain(|f| !read.contains(f));
    missed
}

/// Which. All of them count as public there, whatever this repository's
/// own rules leave out: on GitHub they are. Of a link that is where it leads,
/// as Git has it, and not what lies there.
fn copy_to_scan(root: &Path, to: &Path) -> std::io::Result<Vec<String>> {
    let had = Command::new("git")
        .current_dir(root)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output()?;
    if !had.status.success() {
        return Err(std::io::Error::other(String::from_utf8_lossy(&had.stderr)));
    }
    // (A name that is no text would be taken for a file that is gone.)
    let files = String::from_utf8(had.stdout).map_err(std::io::Error::other)?;
    std::fs::create_dir(to)?;
    let mut copied = Vec::new();
    for p in files.split('\0') {
        let (from, at) = (root.join(p), to.join(p));
        // What lies where a link leads is not what Git has under that name.
        let above = Path::new(p).ancestors().skip(1);
        if above
            .map(|a| root.join(a))
            .any(|a| a != root && a.is_symlink())
        {
            continue;
        }
        let kind = match std::fs::symlink_metadata(&from) {
            _ if p.is_empty() => continue,
            // One that is deleted here has nothing to scan.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            found => found?.file_type(),
        };
        if kind.is_dir() {
            println!("{p}: another repository, of which Git has only the commit's id");
            continue;
        }
        std::fs::create_dir_all(at.parent().unwrap_or(to))?;
        if kind.is_symlink() {
            let leads = std::fs::read_link(&from)?;
            std::fs::write(at, leads.as_os_str().as_encoded_bytes())?;
        } else {
            std::fs::copy(from, at)?;
        }
        copied.push(p.to_string());
    }
    let rules = to.join(".sc-visibility");
    let own = std::fs::read_to_string(&rules).unwrap_or_default();
    std::fs::write(&rules, own + "\npublic **\n")?;
    Ok(copied)
}

fn audit() -> Vec<Step> {
    let mut steps = vec![
        optional("advisories", "audit", &[]),
        optional("licences and bans", "deny", &["check"]),
        // Dogfood: the repo itself must pass its own secret scan.
        secret_scan(),
        machine_details(&[]),
    ];
    println!("\n==> unsafe code");
    let forbids = |f: &str| {
        std::fs::read_to_string(f).is_ok_and(|t| {
            let t = t.replace(
                "cfg_attr(not(windows), forbid(unsafe_code))",
                "forbid(unsafe_code)",
            );
            t.contains("#![forbid(unsafe_code)]")
        })
    };
    // `sc-rights` needs it on Windows, in one file, and nowhere else.
    let all = [
        "sc/src/lib.rs",
        "sc-host/src/lib.rs",
        "sc-host/src/main.rs",
        "sc-rights/src/lib.rs",
        "sc-seal/src/lib.rs",
    ];
    steps.push(Step {
        name: "unsafe code forbidden",
        outcome: if all.iter().all(|f| forbids(&format!("crates/{f}"))) {
            Outcome::Pass
        } else {
            Outcome::Fail
        },
        secs: Some(0),
    });
    steps
}

/// Suites of attacks that are not named after a review or a red team.
const ATTACKED: [&str; 8] = [
    "agents",
    "audits",
    "history",
    "integrity",
    "mutants",
    "rules_then",
    "transport",
    "verify_audits",
];

/// The test files that `redteam` runs: those, and by their names all that
/// reviews and red teams left ([`is_finding`]), so that none has to be
/// remembered here (issue 103). `root` is the workspace.
fn attack_files(root: &Path) -> std::io::Result<Vec<String>> {
    let mut all: Vec<String> = ATTACKED.map(String::from).to_vec();
    for krate in std::fs::read_dir(root.join("crates"))? {
        let Ok(files) = std::fs::read_dir(krate?.path().join("tests")) else {
            continue;
        };
        for f in files {
            let f = f?.path();
            if f.extension().is_some_and(|e| e == "rs") && is_finding(&f) {
                all.extend(f.file_stem().map(|n| n.to_string_lossy().into_owned()));
            }
        }
    }
    all.sort();
    Ok(all)
}

fn suites() -> Step {
    let name = "red-team suite";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    match attack_files(&root) {
        Ok(files) => {
            let mut args = vec!["test", "--workspace"];
            args.extend(files.iter().flat_map(|f| ["--test", f]));
            run(name, "cargo", &args, &[])
        }
        Err(e) => Step {
            name,
            outcome: Outcome::NotRun(format!("could not list the tests: {e}")),
            secs: None,
        },
    }
}

fn fuzz() -> Step {
    run(
        "parsers under random input",
        "cargo",
        &[
            "test",
            "-p",
            "sc",
            "--lib",
            "--release",
            "--",
            "packet::",
            "language::",
            "debug::",
        ],
        &[("PROPTEST_CASES", "20000")],
    )
}

fn redteam() -> Vec<Step> {
    vec![suites(), fuzz()]
}

/// Whether the limits on an agent's commands hold in the real harness, which
/// must be signed in here. Never part of `all`: it uses the person's plan.
fn limits(harness: &str) -> Step {
    if !["claude", "codex"].contains(&harness) {
        eprintln!("limits takes claude or codex");
        std::process::exit(2);
    }
    run(
        "every limit shown to hold in the real harness",
        "cargo",
        &[
            "test",
            "-q",
            "-p",
            "sc",
            "--test",
            "limits",
            "--",
            "--ignored",
            "--exact",
            "real",
            "--nocapture",
        ],
        &[("SC_LIMITS_OF", harness)],
    )
}

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    let steps = match task.as_str() {
        "check" => match std::env::args().nth(2).as_deref() {
            None => check(),
            Some(LINT) => lint(),
            Some(name) => match Share::read(name) {
                Some((part, share)) => vec![all_tests(Some(part), share)],
                None => {
                    let names = Part::ALL.map(|(n, _)| n).join(", ");
                    eprintln!(
                        "check takes {LINT}, {names} (or a share of one, like core:2/3) or nothing, not {name:?}"
                    );
                    return ExitCode::from(2);
                }
            },
        },
        "audit" => audit(),
        "details" => vec![machine_details(
            &std::env::args().skip(2).collect::<Vec<_>>(),
        )],
        "redteam" => redteam(),
        "fuzz" => vec![fuzz()],
        "bench" => vec![run(
            "benchmark (release build)",
            "cargo",
            &["run", "--release", "-q", "-p", "sc", "--example", "bench"],
            &[],
        )],
        "limits" => vec![limits(&std::env::args().nth(2).unwrap_or_default())],
        "all" => [check(), audit(), redteam()]
            .into_iter()
            .flatten()
            .collect(),
        _ => {
            eprintln!(
                "usage: cargo xtask <check|audit|details|redteam|fuzz|bench|all>, or limits <claude|codex>"
            );
            return ExitCode::from(2);
        }
    };
    println!("\n---- summary ({task}) ----");
    let ci = std::env::var_os("CI").is_some();
    let mut failed = false;
    for s in &steps {
        let took = s.secs.map(|t| format!(" ({t}s)")).unwrap_or_default();
        failed |= s.outcome.fails(ci);
        match &s.outcome {
            Outcome::Pass => println!("PASS     {}{took}", s.name),
            Outcome::Fail => println!("FAIL     {}{took}", s.name),
            Outcome::NotRun(why) | Outcome::Missing(why) => println!("NOT RUN  {} ({why})", s.name),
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
    /// This test program, to do what `what` says.
    fn myself(what: &str) -> super::Command {
        let mut c = super::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "tests::is_started_by_others", "--nocapture"]);
        c.env("XTASK_TEST_DOES", what);
        c
    }

    /// Where the sleeper hears that it is no longer needed: it would hold the
    /// output of whoever runs these tests open.
    const ENOUGH: &str = "XTASK_TEST_ENOUGH";

    #[test]
    fn is_started_by_others() {
        let enough = std::env::var_os(ENOUGH).map(std::path::PathBuf::from);
        let wait = || {
            let began = std::time::Instant::now();
            while began.elapsed().as_secs() < 40 && !enough.as_ref().is_some_and(|p| p.exists()) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        };
        match std::env::var("XTASK_TEST_DOES").as_deref() {
            Ok("hang") => {
                println!("this one hangs");
                wait();
            }
            Ok("fail") => panic!("this one fails"),
            Ok("leave") => drop(myself("hang").spawn().unwrap()),
            _ => {}
        }
    }

    #[test]
    fn a_test_binary_that_hangs_is_ended_and_what_it_said_is_kept() {
        let limit = std::time::Duration::from_secs(5);
        let run = |what| super::run_limited(&mut myself(what), limit, limit).unwrap();
        let began = std::time::Instant::now();
        let r = run("hang");
        assert!(began.elapsed().as_secs() < 30);
        assert!(String::from_utf8_lossy(&r.out).contains("this one hangs"));
        assert!(r.wrong.unwrap().starts_with("stopped after 5 seconds"));
        let r = run("fail");
        assert!(String::from_utf8_lossy(&r.err).contains("this one fails"));
        assert!(!r.wrong.unwrap().contains("stopped"));
        let r = run("nothing");
        assert!(r.wrong.is_none() && !r.left);
        assert!(String::from_utf8_lossy(&r.out).contains("1 passed"));
        // It ends itself, but what it started holds its output open.
        let enough = std::env::temp_dir().join(format!("xtask-enough-{}", std::process::id()));
        let mut leave = myself("leave");
        leave.env(ENOUGH, &enough);
        let r = super::run_limited(&mut leave, limit, limit).unwrap();
        assert!(began.elapsed().as_secs() < 60);
        assert!(r.wrong.is_none() && r.left);
        std::fs::write(&enough, "").unwrap();
        // The next to look at it finds it over, and not only after 40 seconds.
        let mut leave = myself("leave");
        leave.env(ENOUGH, &enough);
        let r = super::run_limited(&mut leave, limit, limit).unwrap();
        assert!(!r.left, "it goes on");
        std::fs::remove_file(&enough).unwrap();
    }

    /// Each of those that run at the same time has temporary files of its own,
    /// as far as there are places, and all of them go somewhere.
    #[test]
    fn tests_at_the_same_time_use_different_places() {
        let two = std::env::join_paths(["a", "", "b"]).unwrap();
        let some: Vec<_> = super::places(Some(two)).take(3).collect();
        assert_eq!(some, ["a", "b", "a"].map(std::path::PathBuf::from));
        assert_eq!(super::places(None).next(), None);
        assert_eq!(super::places(Some("".into())).next(), None);
        let bin = super::TestBinary {
            target: "t.rs".into(),
            exe: "t".into(),
            dir: ".".into(),
        };
        let name = "x".into();
        let test = super::Test { bin: &bin, name };
        let temps = |c: super::Command| {
            let has = |n: &str| c.get_envs().any(|(k, v)| k == n && v == Some("a".as_ref()));
            ["TMPDIR", "TEMP", "TMP"].map(has)
        };
        assert_eq!(temps(test.command(Some(&some[0]))), [true; 3]);
        assert_eq!(temps(test.command(None)), [false; 3]);
    }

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

    #[test]
    fn no_binary_is_lost() {
        let line = |exe: &str, src: &str| {
            format!(
                r#"{{"reason":"compiler-artifact","manifest_path":"/w/Cargo.toml","target":{{"src_path":"{src}"}},"profile":{{"test":true}},"executable":"{exe}"}}"#
            )
        };
        let json = [
            line("/t/a", "/w/tests/a.rs"),
            line("/t/lib", "/w/src/lib.rs"),
            line("/t/not", "/w/tests/not_large_files.rs"),
            line("/t/z", "C:\\\\w\\\\tests\\\\large_files.rs"),
        ];
        let bins = super::test_binaries(&json.join("\n"));
        let order: Vec<&str> = bins.iter().map(|b| b.exe.as_str()).collect();
        assert_eq!(order, ["/t/a", "/t/lib", "/t/not", "/t/z"]);
    }

    /// A name that no test has any more would start nothing first, unseen.
    #[test]
    fn every_test_and_file_named_here_exists() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let (mut names, mut text) = (vec![], String::new());
        let mut left = vec![root.join("crates"), root.join("xtask")];
        while let Some(at) = left.pop() {
            for f in std::fs::read_dir(at).unwrap() {
                let f = f.unwrap().path();
                if f.is_dir() {
                    left.push(f);
                } else if f.extension().is_some_and(|e| e == "rs") {
                    text.push_str(&std::fs::read_to_string(&f).unwrap());
                    names.push(f.file_name().unwrap().to_string_lossy().into_owned());
                }
            }
        }
        for one in super::LONGEST.iter().chain(&super::WAITING) {
            let test = format!("fn {}(", one.rsplit("::").next().unwrap());
            assert!(
                names.iter().any(|n| n == one) || text.contains(&test),
                "{one}"
            );
        }
    }

    use super::{Outcome, Test, TestBinary, Tests, run_each};

    #[test]
    fn a_test_file_is_in_one_part_of_the_check() {
        let d = std::env::temp_dir().join(format!("xtask-half-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let file = |name: &str, text: Option<&str>| {
            let p = d.join(name);
            if let Some(t) = text {
                std::fs::write(&p, t).unwrap();
            }
            p.display().to_string()
        };
        let part = |name, text| {
            let file = file(name, text);
            super::Part::of_test_file("/w/crates/sc".as_ref(), file.as_ref())
        };
        use super::Part::{Core, Found, Host, Outside, OutsideFound, Queue, Runs};
        assert_eq!(part("a.rs", Some("#![cfg(unix)]\nmod common;\n")), Outside);
        assert_eq!(part("b.rs", Some("mod growth;\n// mod common;\n")), Core);
        assert_eq!(part("c.rs", Some("mod queue_common;\n")), Queue);
        let beside = "mod hosted;\npc.start(&queue_run(&[]));";
        assert_eq!(part("d.rs", Some(beside)), Queue);
        assert_eq!(part("gone.rs", None), Core);
        // By their names, only where no other part has them.
        assert_eq!(part("rv_1.rs", Some("mod common;\n")), OutsideFound);
        assert_eq!(part("rt_1.rs", Some("mod queue_common;\n")), Queue);
        assert_eq!(part("review_1.rs", Some("mod growth;\n")), Found);
        assert_eq!(part("redteam_gone.rs", None), Found);
        // The same files in the host's package.
        let host = |name: &str| {
            super::Part::of_test_file("/w/crates/sc-host".as_ref(), d.join(name).as_ref())
        };
        assert_eq!(host("a.rs"), Outside);
        assert_eq!(host("b.rs"), Host);
        assert_eq!(host("d.rs"), Queue);
        assert_eq!(host("review_1.rs"), Host);
        assert_eq!(host("runner.rs"), Runs);
        assert_eq!(part("runner.rs", None), Core);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Found in review of #143: these very tests were in the part that runs
    /// queue tests, which builds no unit tests, so CI ran them nowhere.
    #[test]
    fn unit_tests_are_in_a_part_that_builds_them() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut dirs = vec![root.join("xtask")];
        for krate in std::fs::read_dir(root.join("crates")).unwrap() {
            dirs.push(krate.unwrap().path());
        }
        let mut seen = 0;
        for dir in dirs {
            for src in ["src/lib.rs", "src/main.rs"] {
                let target = dir.join(src);
                if !target.is_file() {
                    continue;
                }
                seen += 1;
                let bin = TestBinary {
                    target: target.display().to_string(),
                    exe: "/t/x".into(),
                    dir: dir.clone(),
                };
                let part = super::Part::of_binary(&bin);
                assert!(part.has_unit_tests(), "{target:?} is in {part:?}");
                let host = dir.file_name().unwrap() == super::HOST;
                assert_eq!(part == super::Part::Host, host, "{target:?}");
            }
        }
        assert!(seen >= 4, "{seen}");
    }

    /// A test file left out of every part would never run in CI.
    #[test]
    fn the_parts_build_every_test_file() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut every = vec![];
        for (name, part) in super::Part::ALL {
            let whole = super::Share::WHOLE;
            let mut args = super::part_of_the_tests(&root, part, whole).unwrap();
            // The same, shared out: each file is in one share.
            for all in [2, 3, 7] {
                let mut shared: Vec<_> = (1..=all)
                    .flat_map(|nth| {
                        let share = super::Share { nth, all };
                        super::part_of_the_tests(&root, part, share).unwrap()
                    })
                    .collect();
                let mut whole = args.clone();
                shared.sort();
                whole.sort();
                assert_eq!(shared, whole, "{name} in {all}");
            }
            if part.has_unit_tests() {
                let units: Vec<String> = args.drain(..2).collect();
                assert_eq!(units, ["--lib", "--bins"], "{name}");
            }
            assert_eq!(args.is_empty(), part == super::Part::Unit, "{name}");
            every.extend(args.into_iter().filter(|a| a != "--test"));
        }
        every.sort();
        // What cargo itself finds.
        let out = std::process::Command::new(env!("CARGO"))
            .current_dir(&root)
            .args(["metadata", "--no-deps", "--format-version=1", "--offline"])
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let mut all: Vec<String> = text
            .split(r#"{"kind":["test"]"#)
            .skip(1)
            .map(|t| {
                let name = t.split_once(r#""name":""#).unwrap().1;
                name.split('"').next().unwrap().to_string()
            })
            .collect();
        all.sort();
        assert!(all.len() > 50, "{text}");
        assert_eq!(every, all);
    }

    #[test]
    fn a_share_is_read_as_it_is_written() {
        use super::{Part, Share};
        let of = |nth, all| Share { nth, all };
        assert_eq!(Share::read("core"), Some((Part::Core, of(1, 1))));
        assert_eq!(Share::read("queue:2/3"), Some((Part::Queue, of(2, 3))));
        for wrong in [
            "", "all", "core:", "core:1", "core:0/2", "core:3/2", "core:1/0", "core:a/b",
        ] {
            assert_eq!(Share::read(wrong), None, "{wrong}");
        }
        // The longest first, each to the one that has least to do.
        let names = ["records", "a", "private", "a", "b", "push"].map(String::from);
        let takes = [("records", 500), ("private", 400), ("push", 300)];
        let share = |nth, first| of(nth, 2).of(names.to_vec(), first, &takes).join(" ");
        assert_eq!(
            [share(1, 0), share(2, 0)],
            ["records a a b", "private push"]
        );
        assert_eq!(
            [share(1, 900), share(2, 900)],
            ["push", "records a private a b"]
        );
    }

    /// One job on Windows tests several parts. Where cargo picks other features for the same
    /// package, because the host's needs more, it builds `sc` once for each.
    #[test]
    fn every_part_builds_the_same_packages() {
        let picked = |packages: &[&str]| {
            let out = super::cargo()
                // (Not `--offline`: a job has only what its own part needs.)
                .args([
                    "tree",
                    "--locked",
                    "-e",
                    "normal,build,dev",
                    "-f",
                    "{p} {f}",
                ])
                .args(["--prefix", "none"])
                .args(packages)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            let said = String::from_utf8(out.stdout).unwrap();
            let lines = said.lines().map(|l| l.trim_end_matches(" (*)"));
            let named = lines.filter_map(|l| {
                let mut words = l.splitn(3, ' ');
                Some((format!("{} {}", words.next()?, words.next()?), l.to_owned()))
            });
            named.collect::<std::collections::BTreeSet<_>>()
        };
        let all = picked(super::Part::packages(None));
        assert!(all.len() > 50, "{all:?}");
        for (name, part) in super::Part::ALL {
            // Those two are a job of their own.
            if [super::Part::Host, super::Part::Runs].contains(&part) {
                continue;
            }
            let of = picked(super::Part::packages(Some(part)));
            let other: Vec<_> = of.difference(&all).collect();
            assert!(other.is_empty(), "{name}: {other:?}");
        }
    }

    /// A part that no job runs, or a job that `budget` does not wait for, could
    /// fail without stopping a merge: of these jobs GitHub asks for `budget`.
    #[test]
    fn every_part_has_a_job_that_a_merge_waits_for() {
        // A checkout on Windows can end its lines with \r\n.
        let ci = include_str!("../../.github/workflows/ci.yml").replace("\r\n", "\n");
        let list = |line: &str, key: &str| -> Option<Vec<String>> {
            let inside = line.trim().strip_prefix(key)?.trim();
            let inside = inside.strip_prefix('[')?.strip_suffix(']')?;
            Some(inside.split(',').map(|s| s.trim().to_string()).collect())
        };
        let mut run: Vec<String> = vec![];
        let mut jobs: Vec<&str> = vec![];
        let mut needs = vec![];
        let (_, listed) = ci.split_once("\njobs:\n").unwrap();
        for line in listed.lines() {
            let name = line.strip_prefix("  ").and_then(|l| l.strip_suffix(':'));
            jobs.extend(name.filter(|n| !n.starts_with([' ', '#'])));
            run.extend(list(line, "part:").into_iter().flatten());
            let one = line.trim().strip_prefix("- run: cargo xtask check ");
            run.extend(one.filter(|p| !p.contains("${{")).map(String::from));
            needs.extend(list(line, "needs:").into_iter().flatten());
        }
        run.sort();
        let mut parts = super::Part::ALL.map(|(name, _)| name).to_vec();
        parts.push(super::LINT);
        parts.sort_unstable();
        assert_eq!(run, parts);
        jobs.retain(|j| *j != "budget");
        assert_eq!(jobs, needs);
    }

    /// The Windows run after a merge names the parts too. One left out would
    /// be tested there by nobody, and the run would be green.
    #[test]
    fn the_windows_run_has_every_part_once() {
        let text = include_str!("../../.github/workflows/platforms.yml").replace("\r\n", "\n");
        let job = text.split_once("\n  test:\n").unwrap().1;
        let job = job.split_once("\n  app:\n").unwrap().0;
        let (_, listed) = job.split_once("\n        parts:\n").unwrap();
        let jobs: Vec<&str> = listed
            .lines()
            .map_while(|l| l.strip_prefix("          - "))
            .collect();
        let run = jobs.iter().flat_map(|j| j.split(' '));
        let run: Vec<_> = run.map(|p| super::Share::read(p).expect(p)).collect();
        for (name, part) in super::Part::ALL {
            let of = run.iter().filter(|(p, _)| *p == part);
            let mut shares: Vec<_> = of.map(|(_, s)| (s.nth, s.all)).collect();
            shares.sort_unstable();
            let all = shares.len();
            let every: Vec<_> = (1..=all).map(|nth| (nth, all)).collect();
            assert!(all > 0 && shares == every, "{name}: {shares:?}");
        }
        // Every step after the parts isn't a test of the workspace, and runs in
        // the job whose parts start with this one: #162 came with a step that
        // would have run in all four.
        let after = job.split_once("- name: cargo xtask check").unwrap().1;
        let steps: Vec<&str> = after.split("\n      - ").skip(1).collect();
        assert!(steps.len() >= 4, "{steps:?}");
        for step in steps {
            let asks = step.lines().find_map(|l| l.strip_prefix("        if: "));
            let only = "&& startsWith(matrix.parts, 'unit') }}";
            assert!(asks.is_some_and(|a| a.ends_with(only)), "{step}");
        }
        let first = jobs.iter().filter(|j| j.starts_with("unit"));
        assert_eq!(first.count(), 1, "{jobs:?}");
    }

    /// Found in review (RV96-40): a step that could not run ended in success.
    #[test]
    fn what_did_not_run_is_no_success() {
        let why = || "why".to_string();
        for (outcome, here, ci) in [
            (Outcome::Pass, false, false),
            (Outcome::Fail, true, true),
            (Outcome::NotRun(why()), true, true),
            (Outcome::Missing(why()), false, true),
        ] {
            assert_eq!(outcome.fails(false), here, "{outcome:?}");
            assert_eq!(outcome.fails(true), ci, "{outcome:?} in CI");
        }
    }

    /// Also from review (FA-4, FA-5): too few test files built is no pass,
    /// and a checkout in a folder called `tests` changes nothing.
    #[test]
    fn a_part_runs_only_when_all_its_test_files_were_built() {
        let bin = |dir: &str, file: &str| TestBinary {
            target: format!("{dir}{file}"),
            exe: file.into(),
            dir: dir.into(),
        };
        let bins = || {
            vec![
                bin("/tests/w/crates/sc", "/tests/a.rs"),
                bin(r"C:\tests\w\crates\sc", r"\tests\b.rs"),
                bin("/tests/w/crates/sc", "/src/lib.rs"),
            ]
        };
        let half = |names: &[&str]| -> Vec<String> {
            let tests = names.iter().flat_map(|n| ["--test", n]);
            ["--lib"].into_iter().chain(tests).map(Into::into).collect()
        };
        let run = |half: Vec<String>| super::those_to_run(bins(), Some(super::Part::Core), &half);
        // The third holds unit tests, which are a part of their own.
        assert_eq!(run(half(&["a", "b"])).unwrap().len(), 2);
        let unit = super::those_to_run(bins(), Some(super::Part::Unit), &[]).unwrap();
        assert_eq!(unit.len(), 1);
        assert!(unit[0].target.ends_with("lib.rs"));
        for wrong in [&["a"][..], &["a", "b", "c"]] {
            assert!(run(half(wrong)).unwrap_err().contains("cargo built 2"));
        }
        // All of them: nothing was asked for by name.
        assert_eq!(super::those_to_run(bins(), None, &[]).unwrap().len(), 3);
        assert!(super::those_to_run(vec![], None, &[]).is_err());
        assert!(super::those_to_run(vec![], Some(super::Part::Outside), &[]).is_err());
    }

    /// Issue 103: a file that a red team left was missing in a list here.
    #[test]
    fn an_attack_file_is_found_by_its_name() {
        let d = std::env::temp_dir().join(format!("xtask-attacks-{}", std::process::id()));
        for (krate, file) in [
            ("sc", "rv_new.rs"),
            ("sc", "locks.rs"),
            ("sc", "rt_notes.txt"),
            ("sc-host", "redteam_new.rs"),
        ] {
            let tests = d.join("crates").join(krate).join("tests");
            std::fs::create_dir_all(&tests).unwrap();
            std::fs::write(tests.join(file), "").unwrap();
        }
        std::fs::create_dir_all(d.join("crates/no-tests")).unwrap();
        let mut found = super::attack_files(&d).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        found.retain(|f| !super::ATTACKED.contains(&f.as_str()));
        assert_eq!(found, ["redteam_new", "rv_new"]);
        // Every one of the others is there, or cargo refuses them all.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for f in super::attack_files(&root).unwrap() {
            let at = |krate: &str| root.join(format!("crates/{krate}/tests/{f}.rs"));
            assert!(at("sc").is_file() || at("sc-host").is_file(), "{f}");
        }
    }

    #[test]
    fn only_a_run_without_failures_passes() {
        let ran = |passed, failed, ignored, broken| Tests {
            passed,
            failed,
            ignored,
            broken,
        };
        assert_eq!(ran(2, 0, 1, 0).outcome(), Outcome::Pass);
        for wrong in [ran(2, 1, 0, 0), ran(2, 0, 0, 1), ran(0, 1, 0, 1)] {
            assert_eq!(wrong.outcome(), Outcome::Fail, "{wrong:?}");
            let said = wrong.said(std::time::Duration::ZERO);
            assert!(said.contains("test result: FAILED. "), "{said}");
        }
        for none in [ran(0, 0, 0, 0), ran(0, 0, 3, 0)] {
            assert!(matches!(none.outcome(), Outcome::NotRun(_)), "{none:?}");
        }
        let said = ran(2, 0, 1, 0).said(std::time::Duration::from_millis(1500));
        assert!(said.contains("test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 1.50s"), "{said}");
    }

    /// This very program, whose tests are many and pass.
    #[test]
    fn a_test_runs_by_itself_and_has_to_say_that_it_passed() {
        let bin = TestBinary {
            target: "/w/xtask/src/main.rs".into(),
            exe: std::env::current_exe().unwrap().display().to_string(),
            dir: ".".into(),
        };
        let (names, _) = super::tests_of(&bin).unwrap();
        let me = "tests::a_test_runs_by_itself_and_has_to_say_that_it_passed";
        assert!(
            names.len() > 15 && names.iter().any(|n| n == me),
            "{names:?}"
        );
        let told = |name: &str, change: fn(&mut super::Ran)| {
            let test = Test {
                bin: &bin,
                name: name.into(),
            };
            let ran = super::run_limited(&mut test.command(None), super::LIMIT, super::LEFT);
            let ran = ran.map(|mut r| {
                change(&mut r);
                r
            });
            super::tell(&test, ran, std::time::Duration::ZERO)
        };
        let good = "tests::only_a_run_without_failures_passes";
        assert!(told(good, |_| {}));
        assert!(!told(good, |r| r.wrong = Some("killed".into())));
        assert!(!told(good, |r| r.out.clear()));
        // Rust's own runner says "ok" to a name that it doesn't find.
        assert!(!told("tests::no_such_test", |_| {}));
        assert!(!told("only_a_run", |_| {}));
        let test = Test {
            bin: &bin,
            name: good.into(),
        };
        let e = std::io::ErrorKind::NotFound.into();
        assert!(!super::tell(&test, Err(e), std::time::Duration::ZERO));
    }

    /// Programs that say what Rust's own runner says, or something else.
    #[cfg(unix)]
    #[test]
    fn each_test_counts_once_as_what_it_is() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("xtask-each-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let bin = |name: &str, script: &str| {
            let exe = d.join(name);
            std::fs::write(&exe, format!("#!/bin/sh\n{script}")).unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
            TestBinary {
                target: name.into(),
                exe: exe.display().to_string(),
                dir: d.clone(),
            }
        };
        // `one` and `WAITS` pass, `three` fails, `four` is ignored, `five` lies.
        // `WAITS` is one that runs beside the others.
        let waits = "t390_records_go_on_where_a_broken_connection_left_them";
        assert!(super::WAITING.contains(&waits));
        let has = r#"
            case "$*" in
            *--ignored) echo "four: test" ;;
            *--list*) printf 'one: test\nWAITS: test\nthree: test\nfour: test\nfive: test\n' ;;
            "--test-threads=1 --exact "*)
                echo "$3" >> ran
                [ "$3" = three ] && exit 101
                [ "$3" = five ] && exit 0
                echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out" ;;
            *) exit 7 ;;
            esac"#;
        let bins = [
            bin("many", &has.replace("WAITS", waits)),
            bin("none", "exit 0"),
            bin("bad", "echo 'one: test'; exit 1"),
            TestBinary {
                target: "gone".into(),
                exe: "/no/such/test-binary".into(),
                dir: d.clone(),
            },
        ];
        let expected = Tests {
            passed: 2,
            failed: 2,
            ignored: 1,
            broken: 2,
        };
        assert_eq!(run_each(&bins, 2), expected);
        let ran = std::fs::read_to_string(d.join("ran")).unwrap();
        let mut ran: Vec<_> = ran.lines().collect();
        ran.sort_unstable();
        assert_eq!(ran, ["five", "one", waits, "three"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// What Git ignores is left out, unless Git has it all the same; what
    /// the repository's own rules leave out is not.
    #[test]
    fn what_is_scanned_is_what_git_has_or_would_add() {
        let at = std::env::temp_dir().join(format!("sc-scan-test-{}", std::process::id()));
        let (root, to) = (at.join("root"), at.join("copy"));
        std::fs::create_dir_all(root.join("build")).unwrap();
        let git = |a: &[&str]| {
            let c = std::process::Command::new("git")
                .current_dir(&root)
                .args(a)
                .output();
            assert!(c.unwrap().status.success(), "{a:?}");
        };
        git(&["init", "-q"]);
        for f in ["a", "new", "gone", "build/made", "build/kept"] {
            std::fs::write(root.join(f), f).unwrap();
        }
        std::fs::write(root.join(".gitignore"), "build/\n").unwrap();
        std::fs::write(root.join(".sc-visibility"), "never build/**").unwrap();
        git(&["add", "a", "gone", ".gitignore", ".sc-visibility"]);
        git(&["add", "-f", "build/kept"]);
        std::fs::remove_file(root.join("gone")).unwrap();
        // A folder that a file took the place of; another repository.
        std::fs::create_dir(root.join("was")).unwrap();
        std::fs::write(root.join("was/in"), "").unwrap();
        git(&["add", "was"]);
        std::fs::remove_dir_all(root.join("was")).unwrap();
        std::fs::write(root.join("was"), "").unwrap();
        std::fs::create_dir(root.join("other")).unwrap();
        git(&["init", "-q", "other"]);
        std::fs::write(root.join("other/b"), "").unwrap();
        assert_eq!(super::copy_to_scan(&root, &to).unwrap().len(), 6);
        assert!(to.join("a").is_file() && to.join("new").is_file());
        assert!(to.join("build/kept").is_file() && !to.join("build/made").exists());
        let rules = std::fs::read_to_string(to.join(".sc-visibility")).unwrap();
        assert_eq!(rules, "never build/**\npublic **\n");
        std::fs::remove_dir_all(&at).unwrap();
    }

    /// Git has where a link leads, also when that is a folder or nothing.
    #[cfg(unix)]
    #[test]
    fn of_a_link_it_is_where_it_leads_that_is_scanned() {
        let at = std::env::temp_dir().join(format!("sc-scan-link-{}", std::process::id()));
        let (root, to) = (at.join("root"), at.join("copy"));
        std::fs::create_dir_all(root.join("dir")).unwrap();
        let git = |a: &[&str]| {
            let c = std::process::Command::new("git")
                .current_dir(&root)
                .args(a)
                .status();
            assert!(c.unwrap().success(), "{a:?}");
        };
        git(&["init", "-q"]);
        std::fs::write(root.join("dir/a"), "in it").unwrap();
        for (name, leads) in [("file", "dir/a"), ("folder", "dir"), ("none", "gone/x")] {
            std::os::unix::fs::symlink(leads, root.join(name)).unwrap();
        }
        let mut files = super::copy_to_scan(&root, &to).unwrap();
        files.sort();
        assert_eq!(files, ["dir/a", "file", "folder", "none"]);
        for (name, leads) in [("file", "dir/a"), ("folder", "dir"), ("none", "gone/x")] {
            assert!(!to.join(name).is_symlink());
            assert_eq!(std::fs::read_to_string(to.join(name)).unwrap(), leads);
        }
        // A folder that Git has, and a link in its place.
        git(&["add", "."]);
        std::fs::rename(root.join("dir"), root.join("moved")).unwrap();
        std::os::unix::fs::symlink("moved", root.join("dir")).unwrap();
        std::fs::remove_dir_all(&to).unwrap();
        let mut files = super::copy_to_scan(&root, &to).unwrap();
        files.sort();
        assert_eq!(files, ["dir", "file", "folder", "moved/a", "none"]);
        std::fs::remove_dir_all(&at).unwrap();
    }

    /// A file that is there and cannot be read, or not even looked at, is not
    /// one that is gone: nothing would say that it was not scanned.
    #[test]
    fn a_file_that_cannot_be_read_stops_the_scan() {
        let at = std::env::temp_dir().join(format!("sc-scan-read-{}", std::process::id()));
        let root = at.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let git = |a: &[&str]| {
            let c = std::process::Command::new("git")
                .current_dir(&root)
                .args(a)
                .status();
            assert!(c.unwrap().success(), "{a:?}");
        };
        git(&["init", "-q"]);
        std::fs::write(root.join("a"), "a").unwrap();
        std::fs::write(root.join("held"), "").unwrap();
        git(&["add", "."]);
        assert_eq!(super::copy_to_scan(&root, &at.join("1")).unwrap().len(), 2);
        // (Permissions do not stop root, who may run this.)
        std::fs::remove_file(root.join("held")).unwrap();
        #[cfg(unix)]
        let held = std::os::unix::net::UnixListener::bind(root.join("held")).unwrap();
        #[cfg(windows)]
        let held = std::os::windows::fs::OpenOptionsExt::share_mode(
            std::fs::OpenOptions::new().write(true).create_new(true),
            0,
        )
        .open(root.join("held"))
        .unwrap();
        super::copy_to_scan(&root, &at.join("2")).unwrap_err();
        drop(held);
        // A name that this computer cannot look up stops it too.
        #[cfg(unix)]
        {
            std::fs::remove_file(root.join("held")).unwrap();
            assert_eq!(super::copy_to_scan(&root, &at.join("3")).unwrap().len(), 1);
            let long = "n".repeat(300);
            let empty = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
            let entry = format!("100644,{empty},{long}");
            git(&["update-index", "--add", "--cacheinfo", &entry]);
            super::copy_to_scan(&root, &at.join("4")).unwrap_err();
        }
        std::fs::remove_dir_all(&at).unwrap();
    }

    #[test]
    fn a_file_that_the_scan_passes_over_is_named() {
        let said = r#"{"files":[{"class":"public","findings":[],"more":0,"path":"a","reason":"ok"},{"class":"never","findings":[],"more":0,"path":"b.env","reason":"never"}],"summary":{}}"#;
        let files = ["a", "b.env", "target/c"].map(String::from);
        assert_eq!(super::not_scanned(said, &files), ["b.env", "target/c"]);
        assert_eq!(super::not_scanned("", &files).len(), 3);
        // And the audit fails.
        assert!(matches!(super::scanned(said, &files), super::Outcome::Fail));
        assert!(matches!(
            super::scanned(said, &files[..1]),
            super::Outcome::Pass
        ));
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
