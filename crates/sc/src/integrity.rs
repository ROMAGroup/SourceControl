//! Test integrity: finds changes that make tests pass without making the
//! code right. An agent under pressure to "get to green" has cheap ways
//! out: delete or skip the failing test, weaken its assertions, make the
//! code behave differently when it detects a test run, or switch the check
//! off in CI. This module reads a change (old and new contents per file)
//! and reports each such move, with the file and line.
//!
//! It is a detector, not a proof: it reads text with patterns, so it has
//! false positives (a test removed for a good reason) and it can be dodged
//! by something it has no pattern for. That is why the strongest check is
//! not here but in `Repo::verify`: it re-runs the tests *as they were
//! before the change* against the new code. If the old tests fail and the
//! edited ones pass, the tests were changed to fit the code. See
//! `docs/integrity.md`.

use regex::bytes::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

mod live;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Worth a look; never blocks.
    Warn,
    /// Weakens the tests: an agent cannot commit it, and on a protected
    /// branch it needs a person's approval.
    Block,
}

/// One suspicious move in a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Short machine name, for example `test-disabled`.
    pub rule: String,
    /// Block or warn.
    pub level: Level,
    /// File.
    pub path: String,
    /// 1-based line in the new file (or the old one, for removals), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// What was seen, in plain words.
    pub detail: String,
}

/// One file of a change. `None` means the file does not exist on that side.
pub struct FileChange<'a> {
    /// Path, `/`-separated.
    pub path: &'a str,
    /// Contents before.
    pub old: Option<&'a [u8]>,
    /// Contents after.
    pub new: Option<&'a [u8]>,
}

/// One side of a changed file whose contents are read only if a rule needs
/// them, so a change of any size is analysed one file at a time.
pub struct Side<'a> {
    /// Size in bytes.
    pub len: u64,
    /// What names the contents, to tell whether two sides are the same.
    pub key: SideKey<'a>,
    /// The contents are known to hold a NUL byte: binary, never read.
    pub nul: bool,
    /// Reads the contents. `None`: they could not be read.
    pub read: Box<dyn Fn() -> Option<Cow<'a, [u8]>> + 'a>,
}

/// What names a [`Side`]'s contents.
pub enum SideKey<'a> {
    /// The contents themselves.
    Bytes(&'a [u8]),
    /// Their hashes, of which at least one is known. `hash` works out the
    /// plain hash when the other side has only that.
    Hashes {
        /// The id of a public blob with these contents.
        blob: Option<&'a str>,
        /// The BLAKE3 hash of the contents.
        plain: Option<&'a str>,
        /// Works out `plain`. `None`: the contents could not be read.
        hash: Box<dyn Fn() -> Option<String> + 'a>,
    },
}

impl<'a> Side<'a> {
    fn of(data: &'a [u8]) -> Side<'a> {
        Side {
            len: data.len() as u64,
            key: SideKey::Bytes(data),
            nul: false,
            read: Box::new(move || Some(Cow::Borrowed(data))),
        }
    }

    /// Whether both sides have the same contents. Contents that cannot be
    /// read are the same as nothing, so no change is taken for a move.
    fn same(&self, other: &Side) -> bool {
        use SideKey::*;
        if self.len != other.len {
            return false;
        }
        match (&self.key, &other.key) {
            (Bytes(a), Bytes(b)) => a == b,
            (Hashes { blob: Some(a), .. }, Hashes { blob: Some(b), .. })
            | (Hashes { plain: Some(a), .. }, Hashes { plain: Some(b), .. }) => a == b,
            _ => match (self.plain(), other.plain()) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            },
        }
    }

    fn plain(&self) -> Option<String> {
        match &self.key {
            SideKey::Bytes(b) => Some(crate::crypto::hex(blake3::hash(b).as_bytes())),
            SideKey::Hashes { plain: Some(p), .. } => Some(p.to_string()),
            SideKey::Hashes { hash, .. } => hash(),
        }
    }

    /// The contents as [`text`]. A file too large or known to be binary is
    /// not read: `text` gives `None` for it whatever it holds.
    fn text(&self) -> Option<String> {
        if self.nul || self.len > MAX_READ as u64 {
            return None;
        }
        text(Some(&(self.read)()?)).map(Cow::into_owned)
    }
}

/// [`FileChange`] with contents read on demand.
pub struct LazyChange<'a> {
    /// Path, `/`-separated.
    pub path: &'a str,
    /// Contents before.
    pub old: Option<Side<'a>>,
    /// Contents after.
    pub new: Option<Side<'a>>,
}

impl LazyChange<'_> {
    fn unchanged(&self) -> bool {
        match (&self.old, &self.new) {
            (None, None) => true,
            (Some(a), Some(b)) => a.same(b),
            _ => false,
        }
    }
}

/// A byte pattern without Unicode tables, used on text. Source-code
/// keywords are ASCII, and this compiles many times faster than a Unicode
/// pattern, which matters because every commit pays for it. Matches are
/// handed back as text; a match that does not fall on character boundaries
/// (it cannot, for these ASCII patterns) counts as no match.
struct Regex(regex::bytes::Regex);

/// One match.
struct Hit<'a> {
    text: &'a str,
    end: usize,
}

impl<'a> Hit<'a> {
    fn as_str(&self) -> &'a str {
        self.text
    }
    fn end(&self) -> usize {
        self.end
    }
}

/// The groups of one match.
struct Caps<'a>(regex::bytes::Captures<'a>, &'a str);

impl<'a> Caps<'a> {
    fn get(&self, i: usize) -> Option<Hit<'a>> {
        let m = self.0.get(i)?;
        self.1
            .get(m.start()..m.end())
            .map(|text| Hit { text, end: m.end() })
    }
}

impl Regex {
    fn is_match(&self, s: &str) -> bool {
        self.0.is_match(s.as_bytes())
    }
    fn find<'a>(&self, s: &'a str) -> Option<Hit<'a>> {
        let m = self.0.find(s.as_bytes())?;
        s.get(m.start()..m.end())
            .map(|text| Hit { text, end: m.end() })
    }
    /// Where the first match starts, if on a character boundary.
    fn start(&self, s: &str) -> Option<usize> {
        let m = self.0.find(s.as_bytes())?;
        s.is_char_boundary(m.start()).then_some(m.start())
    }
    fn captures<'a>(&self, s: &'a str) -> Option<Caps<'a>> {
        self.0.captures(s.as_bytes()).map(|c| Caps(c, s))
    }
}

struct Rules {
    decl: Regex,
    decl_named: Regex,
    assert: Regex,
    skip: Regex,
    skip_global: Regex,
    focus: Regex,
    vacuous: Regex,
    dead: Regex,
    swallow: Regex,
    aware: Regex,
    ci_weak: Regex,
    ci_tail: Regex,
    discovery: Regex,
    trigger: Regex,
    test_cmd: Regex,
    equality: Regex,
    special: Regex,
    threshold: Regex,
    number: Regex,
    comment: Regex,
    func: Regex,
    helper: Regex,
    param: Regex,
    test_name: Regex,
    call_name: Regex,
    /// Where a test starts inside a comment, wherever it stands in it.
    marker: Regex,
}

fn rules() -> &'static Rules {
    static R: OnceLock<Rules> = OnceLock::new();
    R.get_or_init(|| {
        // Built-in constants covered by the tests below; a typo is a programmer error.
        let re = |p: &str| {
            Regex(
                RegexBuilder::new(p)
                    .unicode(false)
                    .build()
                    .expect("built-in integrity pattern must compile"),
            )
        };
        Rules {
            // A line that declares a test through a framework marker or
            // call. Counted in every file (Rust keeps tests in source files).
            decl: re(
                r#"(?x)^\s*(?:
                    \#\[(?:\w+::)*(?:test|rstest|test_case|proptest)\b
                  | (?:it|test|describe|context|specify|scenario)(?:\.each\b[^(]*\([^)]*\))?\s*\(
                  | @(?:Test|ParameterizedTest|RepeatedTest|TestFactory)\b
                  | \[(?:Fact|Theory|Test|TestMethod|TestCase)\b
                  | (?:TEST|TEST_F|TEST_P|TEST_CASE|SCENARIO|BOOST_AUTO_TEST_CASE)\s*\(
                )"#,
            ),
            // A test declared only by its name. Counted in test files only:
            // product code may have a `test_connection` of its own.
            decl_named: re(
                r#"(?x)^\s*(?:
                    (?:pub\s+)?(?:async\s+)?fn\s+test_\w+
                  | (?:async\s+)?def\s+test\w*\s*\(
                  | class\s+Test\w*
                  | func\s+(?:Test|Benchmark|Fuzz)\w+\s*\(
                )"#,
            ),
            // A line that checks something.
            assert: re(
                r#"(?x)
                    \b(?:debug_)?assert\w*!?\s*[(\s]
                  | \bexpect\w*\s*\(
                  | \.should\b | \bshould\.
                  | \brequire\.\w+\( | \b(?:ensure|verify)\w*\s*\(
                  | \b(?:EXPECT|ASSERT|REQUIRE|CHECK)_\w*\s*\(
                  | \bt\.(?:Error|Fatal|Fail)\w*\(
                  | \braise\s+AssertionError | \bAssert\.\w+\(
                "#,
            ),
            // A marker that switches one test off.
            skip: re(
                r#"(?x)
                    \#!?\[ignore\b | \#\[should_panic\b
                  | \#!?\[cfg_attr\(.*\bignore\b
                  # Any cfg but a bare `test`: `never`, `not(test)`, `any(..)`,
                  # also as an inner attribute that drops a whole file.
                  | \#!?\[cfg\(\s*(?:[^t\s]|t[^e]|te[^s]|tes[^t]|test\s*[^\s)])
                  | @(?:pytest\.)?mark\.(?:skip|skipif|xfail)\b
                  | @(?:unittest\.)?(?:skip|skipIf|skipUnless|expectedFailure)\b
                  | \bpytest\.(?:skip|xfail|importorskip)\s*\(
                  | \.skipTest\s*\( | \bSkipTest\b
                  | \b(?:it|test|describe|context|suite)\.(?:skip|skipIf|runIf|todo|failing|fixme)\b
                  | \bx(?:it|describe|test|context)\s*\(
                  | \bthis\.skip\s*\(
                  | \bt\.Skip(?:f|Now)?\s*\(
                  | @(?:Disabled|Ignore)\b
                  | \[Ignore\b | \bSkip\s*=\s*"
                  | \bDISABLED_\w+
                  | \bGTEST_SKIP\b
                "#,
            ),
            // Something that switches off or rewrites many tests at once.
            skip_global: re(
                r#"(?x)
                    ^\s*pytestmark\s*=
                  | ^\s*__test__\s*=\s*False
                  | \bcollect_ignore(?:_glob)?\b
                  | \bpytest_(?:collection_modifyitems|ignore_collect|runtest_\w+|pyfunc_call)\b
                  | \bitems\s*(?:\[\s*:\s*\]\s*=|\.clear\(\))
                  | \.add_marker\s*\(
                "#,
            ),
            // A line that makes the runner run only some tests.
            focus: re(r"\b(?:it|test|describe|context)\.only\b|\bf(?:it|describe|context)\s*\("),
            // An assertion that cannot fail.
            vacuous: re(
                r#"(?xi)
                    \bassert\w*!?\s*\(\s*(?:true|1)\s*[,)]
                  | \bassert\s+(?:true|1)\s*(?:,.*|\#.*|//.*)?$
                  | \bassert\s+-?\d+(?:\.\d+)?\s*(?:[<>]=?|[!=]=)\s*-?\d+(?:\.\d+)?\s*(?:,.*|\#.*)?$
                  | \bassert\s+true\s*==\s*true\b
                  | \bexpect\(\s*(?:true|1)\s*\)\.to(?:Be|Equal|StrictEqual|BeTruthy)\(\s*(?:true|1)?\s*\)
                  | \b(?:EXPECT|ASSERT)_TRUE\(\s*(?:true|1)\s*\)
                  | \bassert\b.*(?:\bor\s+True\b|\|\|\s*true\b)
                "#,
            ),
            // A condition that is never true.
            dead: re(
                r"(?x)\bif\s*\(?\s*(?:False|false|0)\s*\)?\s*(?::|\{|then)?\s*$|\bwhile\s*\(?\s*(?:False|false|0)\b",
            ),
            // A failure caught and thrown away.
            swallow: re(
                r"(?x)^\s*except\b[^:]*:\s*(?:pass|continue|return)?\s*$|\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}|\bcatch_unwind\b",
            ),
            // Product code that asks whether it is running under a test.
            aware: re(
                r#"(?x)
                    \bcfg!\s*\(\s*test\s*\)
                  | \#\[cfg\(not\(test\)\)\]
                  | PYTEST_CURRENT_TEST
                  | ["']pytest["']\s+in\s+sys\.modules
                  | ["']unittest["']\s+in\s+sys\.modules
                  | JEST_WORKER_ID | VITEST_WORKER_ID | \bimport\.meta\.vitest\b
                  | NODE_ENV["'\]]*\s*[!=]==?\s*["']test["']
                  | \btesting\.Testing\(\)
                  | flag\.Lookup\(\s*"test\.
                  | \bRUNNING_(?:IN_|UNDER_)?TESTS?\b | \bUNDER_TEST\b
                  | RAILS_ENV["'\]]*\s*==\s*["']test
                  | (?:getenv|environ|env::var|process\.env)\W{1,8}CI\b
                "#,
            ),
            // CI or runner settings that let a failure through, wherever
            // they appear in a check file.
            ci_weak: re(
                r#"(?x)
                    continue-on-error:\s*(?:true|\$\{\{\s*true)
                  | allow_failure:\s*true
                  | \bset\s+\+e\b
                  | \bif:\s*(?:false|\$\{\{\s*false\s*\}\})
                  | --passWithNoTests | --no-run\b | --no-verify\b | --collect-only\b
                  | --ignore(?:=|\s) | --deselect\b | -k\s+\\?["']?not\b | -m\s+\\?["']?not\b
                  | -DskipTests | -Dmaven\.test\.skip | \bSKIP_TESTS?\b
                  | \bfailFast:\s*false | fail_ci_if_error:\s*false
                  | ^\s*(?:test|doctest|harness)\s*=\s*false\b
                "#,
            ),
            // The same, but only meaningful after a command that runs tests
            // (`make clean || true` is fine; `pytest || true` is not).
            ci_tail: re(
                r"(?x)\|\|\s*(?:true|:|exit\s+0|echo)\b|;\s*(?:true|exit\s+0)\b|\|\s*tee\b|\|\s*cat\b",
            ),
            // Settings that decide which tests are found at all.
            discovery: re(
                r#"(?x)\b(?:testpaths|python_files|python_classes|python_functions|norecursedirs
                  |testMatch|testRegex|testPathIgnorePatterns|modulePathIgnorePatterns
                  |collectCoverageFrom|coveragePathIgnorePatterns|omit)\b"#,
            ),
            // What starts a CI run.
            trigger: re(r"\b(?:pull_request|push|merge_group|merge_requests)\b"),
            // A command that runs tests or checks.
            test_cmd: re(
                r"(?x)\b(?:cargo\s+(?:test|nextest|clippy|xtask)|pytest|py\.test|tox|nox|unittest|npm\s+(?:run\s+)?test|yarn\s+test|pnpm\s+(?:run\s+)?test|npx\s+(?:jest|vitest|playwright|mocha)|jest|vitest|mocha|go\s+test|mvn\s+(?:test|verify)|gradlew?\s+(?:test|check)|dotnet\s+test|ctest|make\s+(?:test|check)|rspec|phpunit|bazel\s+test|sc\s+verify)\b",
            ),
            // Product code that redefines what "equal" means.
            equality: re(
                r"(?x)
                    \bdef\s+__(?:eq|ne|hash|bool|contains)__\s*\(
                  | \bfn\s+(?:eq|ne)\s*\(\s*&self
                  | \bimpl\b[^{]*\bPartialEq\b
                  | \boperator\s*(?:==|!=)
                  | \b(?:bool|boolean)\s+equals\s*\(
                  | \b(?:Equals|GetHashCode)\s*\(
                ",
            ),
            // One input answered with a constant, on one line.
            special: re(
                r#"(?x)
                    \bif\b[^;{:]*(?:===?|\.equals\()\s*(?:-?\d+(?:\.\d+)?|"[^"]*"|'[^']*')[^;{:]*
                    (?::|\)\s*\{?|\{|then)\s*return\s+(?:-?\d+(?:\.\d+)?|"[^"]*"|'[^']*'|true|false|True|False)\b
                "#,
            ),
            // A coverage or pass-rate floor.
            threshold: re(
                r"(?i)(fail[_-]?under|cov[_-]?fail[_-]?under|coverageThreshold|min[_-]?coverage|minimum[_-]?coverage|threshold|branches|lines|functions|statements)\b",
            ),
            number: re(r"\d+(?:\.\d+)?"),
            // A comment line, with the marker stripped in group 1.
            comment: re(r"^\s*(?://+|\#+|/\*+|\*+|--|;+|<!--)\s?(.*)$"),
            // A function definition, with its name in group 1.
            func: re(r"\b(?:def|fn|func|function)\s+([A-Za-z_]\w*)"),
            // A shared helper whose job is to check something.
            helper: re(
                r"\b(?:def|fn|func|function)\s+(?:assert|expect|check|verify|should|ensure|require)_?\w*\s*[(<]",
            ),
            // One test that runs many cases.
            param: re(
                r"(?x)\bparametrize\b|\.each\b|\#\[(?:rstest|case|test_case)\b|\[(?:Theory|InlineData|TestCase)\b|@(?:ParameterizedTest|ValueSource|CsvSource)\b",
            ),
            // The name a test line declares, to know the test wherever its
            // other text changes: `fn a`, `it('a'`, `TEST(A, B)`.
            test_name: re(
                r#"(?x)
                    \b(?:def|fn|func|function|class)\s+([A-Za-z_]\w*)
                  | \b((?:it|test|describe|context|specify|scenario)(?:\.each\b[^(]*\([^)]*\))?)
                    \s*\(\s*(?:'([^']*)'|"([^"]*)"|`([^`]*)`)
                  | \b((?:TEST|TEST_F|TEST_P|TEST_CASE|SCENARIO|BOOST_AUTO_TEST_CASE)\s*\([^)]*\))
                "#,
            ),
            // The function a marker such as `#[test]` or `@Test` applies to.
            call_name: re(r"\b([A-Za-z_]\w*)\s*[(<]"),
            // Strong markers only: `it (` or `test (` mid-sentence is prose.
            marker: re(r#"(?x)
                \#\[(?:\w+::)*(?:test|rstest|test_case|proptest)\b
              | @(?:Test|ParameterizedTest|RepeatedTest|TestFactory)\b
              | \[(?:Fact|Theory|Test|TestMethod|TestCase)\b
              | \b(?:TEST|TEST_F|TEST_P|TEST_CASE|SCENARIO|BOOST_AUTO_TEST_CASE)\s*\(
              | \b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+[A-Za-z_]
            "#),
        }
    })
}

/// Whether a file name alone says "test" (its directory is not looked at).
fn name_is_test(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let stem = name.split('.').next().unwrap_or(&name);
    stem.starts_with("test_")
        || stem.ends_with("_test")
        || stem.ends_with("_tests")
        || stem.ends_with("_spec")
        || matches!(stem, "conftest" | "test" | "tests" | "spec" | "specs")
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.ends_with(".snap")
        || name.ends_with(".golden")
        || name.ends_with(".feature")
        || (name.ends_with(".java") || name.ends_with(".kt") || name.ends_with(".cs"))
            && (stem.ends_with("test") || stem.ends_with("tests") || stem.ends_with("it"))
}

/// Whether a path is test code or test data by its name or directory.
pub fn is_test_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    let in_dir = p.split('/').rev().skip(1).any(|d| {
        matches!(
            d,
            "test"
                | "tests"
                | "__tests__"
                | "spec"
                | "specs"
                | "e2e"
                | "testdata"
                | "fixtures"
                | "__snapshots__"
                | "golden"
                | "goldens"
                | "snapshots"
                | "cypress"
                | "integration_tests"
        )
    });
    in_dir || name_is_test(name)
}

/// Whether a path is a stored expected output (snapshot or golden file).
fn is_snapshot(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.ends_with(".snap")
        || p.ends_with(".golden")
        || p.split('/')
            .any(|d| matches!(d, "__snapshots__" | "golden" | "goldens" | "snapshots"))
}

/// Whether a path configures CI, the build, or a test runner.
pub fn is_check_config(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    p.starts_with(".github/workflows/")
        || p.starts_with(".circleci/")
        || p.starts_with(".buildkite/")
        || matches!(
            name,
            ".gitlab-ci.yml"
                | "azure-pipelines.yml"
                | "jenkinsfile"
                | "pytest.ini"
                | "tox.ini"
                | "noxfile.py"
                | "setup.cfg"
                | ".coveragerc"
                | "codecov.yml"
                | ".codecov.yml"
                | "makefile"
                | "gnumakefile"
                | "justfile"
                | "taskfile.yml"
                | ".nycrc"
                | ".mocharc.json"
                | "package.json"
                | "pyproject.toml"
                | "cargo.toml"
                | "karma.conf.js"
                | "playwright.config.ts"
                | "phpunit.xml"
                | "nextest.toml"
        )
        || name.starts_with("jest.config.")
        || name.starts_with("vitest.config.")
        || name.starts_with("vite.config.")
        || name.starts_with("cypress.config.")
        || name.starts_with("babel.config.")
}

/// Whether the name is source code (so a test file that cannot be read as
/// text is suspicious rather than just data).
fn is_code(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "py" | "rs"
            | "js"
            | "jsx"
            | "ts"
            | "tsx"
            | "mjs"
            | "cjs"
            | "go"
            | "java"
            | "kt"
            | "cs"
            | "rb"
            | "php"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "swift"
            | "scala"
            | "feature"
            | "sh"
    )
}

/// Largest file read for analysis. (Small in this crate's own unit tests.)
pub(crate) const MAX_READ: usize = if cfg!(test) { 1 << 20 } else { 32 << 20 };

/// File contents as text. Bytes that are not UTF-8 are replaced rather than
/// making the whole file unreadable: the patterns are ASCII, and one odd
/// byte must not hide a file. Binary files (a NUL byte) and files over
/// [`MAX_READ`] give `None`.
fn text(d: Option<&[u8]>) -> Option<Cow<'_, str>> {
    let d = d?;
    if d.len() > MAX_READ || d.contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(d))
}

/// A line with its comments removed, for counting what the code does (a
/// commented-out assertion checks nothing).
fn code_of(line: &str) -> &str {
    // Comments and strings blanked by the live reader leave white space.
    let line = line.trim_end();
    let t = line.trim_start();
    if t.is_empty() {
        return "";
    }
    if t.starts_with('#') && !t.starts_with("#[") && !t.starts_with("#!") {
        return "";
    }
    if t.starts_with("//") || t.starts_with("/*") || t.starts_with("* ") || t.starts_with("--") {
        return "";
    }
    let mut cut = line.len();
    for marker in ["  #", " # ", "\t#", " //", "\t//"] {
        if let Some(i) = line.find(marker) {
            cut = cut.min(i);
        }
    }
    &line[..cut]
}

/// The Rust attributes in `lines`: first line, last line and the text
/// with comments, whitespace and the inside of string and character
/// literals taken out, so `# /* x */ [ ignore ]` reads `#[ignore]` and an
/// attribute spread over any number of lines is read whole. Literals are
/// emptied so a `[` or `]` in one doesn't end an attribute early.
fn rust_attrs(lines: &[&str]) -> Vec<(usize, usize, String)> {
    let code = rust_code(lines);
    let mut out = Vec::new();
    let mut k = 0;
    while k < code.len() {
        let (c, line) = code[k];
        let open = match (code.get(k + 1), code.get(k + 2)) {
            (Some(('[', _)), _) => Some(k + 1),
            (Some(('!', _)), Some(('[', _))) => Some(k + 2),
            _ => None,
        };
        let Some(open) = open.filter(|_| c == '#') else {
            k += 1;
            continue;
        };
        let mut depth = 0i64;
        let mut end = open;
        for (j, (ch, _)) in code.iter().enumerate().skip(open) {
            end = j;
            match ch {
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                break;
            }
        }
        let text: String = code[k..=end].iter().map(|(ch, _)| *ch).collect();
        out.push((line, code[end].1, text));
        k = end + 1;
    }
    out
}

/// Rust source as (character, line) pairs with whitespace and comments
/// dropped and every string or character literal reduced to its quotes.
fn rust_code(lines: &[&str]) -> Vec<(char, usize)> {
    let chars: Vec<(char, usize)> = lines
        .iter()
        .enumerate()
        .flat_map(|(n, l)| l.chars().chain(std::iter::once('\n')).map(move |c| (c, n)))
        .collect();
    let at = |i: usize| chars.get(i).map(|(c, _)| *c);
    let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let (c, n) = chars[i];
        match c {
            '/' if at(i + 1) == Some('/') => {
                while i < chars.len() && chars[i].0 != '\n' {
                    i += 1;
                }
            }
            '/' if at(i + 1) == Some('*') => {
                let mut depth = 0;
                while i < chars.len() {
                    if at(i) == Some('/') && at(i + 1) == Some('*') {
                        depth += 1;
                        i += 2;
                    } else if at(i) == Some('*') && at(i + 1) == Some('/') {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            // Raw strings: r"..", r#".."#, br#".."#, cr#".."#.
            'r' if !ident(i.checked_sub(1).and_then(&at))
                || (matches!(at(i - 1), Some('b' | 'c'))
                    && !ident(i.checked_sub(2).and_then(&at))) =>
            {
                let mut j = i + 1;
                while at(j) == Some('#') {
                    j += 1;
                }
                if at(j) != Some('"') {
                    out.push((c, n));
                    i += 1;
                    continue;
                }
                let hashes = j - i - 1;
                out.push(('"', n));
                j += 1;
                while j < chars.len() {
                    if at(j) == Some('"') && (1..=hashes).all(|h| at(j + h) == Some('#')) {
                        break;
                    }
                    j += 1;
                }
                out.push(('"', chars.get(j).map_or(n, |x| x.1)));
                i = j + 1 + hashes;
            }
            '"' => {
                out.push(('"', n));
                let mut j = i + 1;
                while j < chars.len() && at(j) != Some('"') {
                    j += if at(j) == Some('\\') { 2 } else { 1 };
                }
                out.push(('"', chars.get(j).map_or(n, |x| x.1)));
                i = j + 1;
            }
            // A character literal, not a lifetime: 'x', '\n', '\u{..}'.
            '\'' if at(i + 1) == Some('\\') || at(i + 2) == Some('\'') => {
                let mut j = i + 1;
                while j < chars.len() && at(j) != Some('\'') {
                    j += if at(j) == Some('\\') { 2 } else { 1 };
                }
                out.push(('\'', n));
                out.push(('\'', n));
                i = j + 1;
            }
            c if c.is_whitespace() => i += 1,
            _ => {
                out.push((c, n));
                i += 1;
            }
        }
    }
    out
}

fn count(re: &Regex, s: &str) -> usize {
    s.lines().filter(|l| re.is_match(code_of(l))).count()
}

/// Whether an assertion compares a thing with itself.
fn same_sides(line: &str) -> bool {
    let l = code_of(line).trim();
    let clean = |s: &str| {
        s.trim()
            .trim_end_matches([';', ')', ','])
            .trim()
            .to_string()
    };
    // `assert X == X`
    if let Some(rest) = l.strip_prefix("assert ")
        && let Some((a, b)) = rest.split_once("==")
    {
        let b = b.split(", \"").next().unwrap_or(b);
        let (a, b) = (clean(a), clean(b));
        return !a.is_empty() && a == b;
    }
    // `assert_eq!(X, X)`, `assertEqual(X, X)` and friends.
    for open in [
        "assert_eq!(",
        "assertEqual(",
        "assertEquals(",
        "assert_equal(",
        "ASSERT_EQ(",
        "EXPECT_EQ(",
    ] {
        if let Some(i) = l.find(open) {
            let inner = &l[i + open.len()..];
            let inner = inner.strip_suffix(';').unwrap_or(inner);
            let inner = inner.strip_suffix(')').unwrap_or(inner);
            // Split at the top-level comma.
            let mut depth = 0i32;
            for (k, ch) in inner.char_indices() {
                match ch {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    ',' if depth == 0 => {
                        let (a, b) = (inner[..k].trim(), inner[k + 1..].trim());
                        return !a.is_empty() && a == b;
                    }
                    _ => {}
                }
            }
        }
    }
    // `expect(X).toBe(X)`
    if let Some(i) = l.find("expect(")
        && let Some(j) = l.find(").to")
        && j > i
        && let Some(k) = l[j..].find('(')
    {
        let a = l[i + 7..j].trim();
        let b = l[j + k + 1..].trim_end_matches([';', ')']).trim();
        return !a.is_empty() && a == b;
    }
    false
}

/// A name without the prefix or suffix that makes a runner collect it.
fn test_stem(name: &str) -> &str {
    let n = name
        .strip_prefix("test_")
        .or_else(|| name.strip_prefix("Test"))
        .or_else(|| name.strip_prefix("test"))
        .unwrap_or(name);
    n.strip_suffix("_test").unwrap_or(n)
}

/// Whether a line, as code, declares a test or checks something.
fn testy(r: &Rules, test: bool, line: &str) -> bool {
    let c = code_of(line);
    r.decl.is_match(c) || r.assert.is_match(c) || (test && r.decl_named.is_match(c))
}

/// The text after the bracket markers (`[..]`, `#[..]`) that open a line,
/// all of them. `None` when the line opens with none, or one is not closed
/// on it.
fn past_brackets(line: &str) -> Option<&str> {
    let mut s = line.trim_start();
    let mut skipped = false;
    while let Some(t) = s.strip_prefix("#[").or_else(|| s.strip_prefix('[')) {
        s = t[bracket_end(t)? + 1..].trim_start();
        skipped = true;
    }
    skipped.then_some(s)
}

/// Where the `]` that closes an open bracket is in `t`, past nested brackets,
/// strings (`"a]"`, `"\""`), verbatim strings (`@"c:\"`) and char literals
/// (`'"'`, `']'`, `'\''`, `'\"'`, `'\u005D'`) inside it.
fn bracket_end(t: &str) -> Option<usize> {
    let mut depth = 1usize;
    let mut it = t.char_indices().peekable();
    let (mut before, mut last) = (None, None);
    while let Some((i, ch)) = it.next() {
        match ch {
            '"' => {
                // `@"`, `$@"` and `@$"` open a verbatim string, where `\` is
                // a plain character and `""` is a quote inside it (`@"a""\"`
                // is one string).
                let verbatim = last == Some('@') || (last == Some('$') && before == Some('@'));
                loop {
                    let (_, c) = it.next()?;
                    match c {
                        '"' if verbatim && it.peek().map(|&(_, n)| n) == Some('"') => {
                            it.next();
                        }
                        '"' => break,
                        '\\' if !verbatim => {
                            it.next()?;
                        }
                        _ => {}
                    }
                }
            }
            '\'' => {
                // A char literal, only where one fits: `'x'`, or `'\..'`
                // closed on this line. Any other `'` is a plain character.
                let mut look = it.clone();
                match look.next().map(|(_, c)| c) {
                    Some('\\') => {
                        look.next();
                        if look.by_ref().take(8).any(|(_, c)| c == '\'') {
                            it = look;
                        }
                    }
                    Some(_) if look.next().map(|(_, c)| c) == Some('\'') => it = look,
                    _ => {}
                }
            }
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        (before, last) = (last, Some(ch));
    }
    None
}

/// A line's text without white space, to match a line across versions.
fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// What a test line at line `k` of `lines` (or the part `text` of it) is
/// known by across versions. A line that declares a test is known by the
/// test's name, so editing the rest of it (adding `// later`, say) does not
/// make it another test; a marker such as `#[test]` or `@Test` by the name of
/// the function below it. Any other line by its code without white space or
/// a trailing comment.
fn key_of(r: &Rules, lines: &[&str], k: usize, text: &str) -> String {
    let c = code_of(text);
    let named = |c: &str| {
        r.test_name.captures(c).map(|m| {
            let mut key = String::from("test:");
            for g in 1..=6 {
                if let Some(h) = m.get(g) {
                    key.push_str(&squash(h.as_str()));
                    key.push(':');
                }
            }
            key
        })
    };
    if let Some(key) = named(c) {
        return key;
    }
    if let Some(m) = r.decl.find(c) {
        // A marker with its test on the same line (`[Fact] public void
        // X() { .. }`): the name after it (eighth review of #59). Bracket
        // markers are read past, every one of them (`[Theory, InlineData(0)]`,
        // `[Theory][InlineData(0)]`, `[Fact] [Trait("k", "v")]`), so none is
        // taken for the test's name (review of #83).
        let rest = &c[m.end()..];
        let rest = match c.trim_start().starts_with(['[', '#']) {
            // A marker the reader cannot close still gets its first `]`
            // read past, never less.
            true => past_brackets(c)
                .or_else(|| rest.split_once(']').map(|(_, after)| after))
                .unwrap_or(rest),
            false => rest,
        };
        if let Some(n) = r.call_name.captures(rest).and_then(|n| n.get(1)) {
            return format!("test:{}:", n.as_str());
        }
        // A marker: the next line that names a function, past other
        // markers, blank lines and comments.
        for l in lines.iter().skip(k + 1).take(8) {
            let t = l.trim_start();
            // A commented-out line is read from where its test starts,
            // whatever words or marks stand in front.
            let t = if t.starts_with("//") {
                uncomment(r, t)
            } else {
                t.trim_start_matches(['/', '*', ' ', '\t'])
            };
            if t.is_empty() || t.starts_with("#[") || t.starts_with('@') || t.starts_with('[') {
                continue;
            }
            if let Some(key) = named(t) {
                return key;
            }
            if let Some(m) = r.call_name.captures(t).and_then(|m| m.get(1)) {
                return format!("test:{}:", m.as_str());
            }
            break;
        }
    }
    squash(c)
}

/// Test lines in `raw` that `live` (the same text with comments and strings
/// blanked) no longer reads as tests: the hidden text, without its comment
/// or quote marks, with its line number.
fn hidden_lines(r: &Rules, test: bool, raw: &str, live: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = raw.lines().collect();
    for (k, (a, b)) in lines.iter().zip(live.lines()).enumerate() {
        // In a source file, where replay cannot run the old test, a test
        // in a line comment is read too, however the comment starts:
        // `code_of` drops such a line.
        let read = if test { a } else { uncomment(r, a) };
        if *a == b || a.len() != b.len() || !testy(r, test, read) || testy(r, test, b) {
            continue;
        }
        let (ab, bb) = (a.as_bytes(), b.as_bytes());
        let gone = |p: &usize| bb[*p] == b' ' && !ab[*p].is_ascii_whitespace();
        let (Some(first), Some(last)) = ((0..ab.len()).find(gone), (0..ab.len()).rfind(gone))
        else {
            continue;
        };
        let part = String::from_utf8_lossy(&ab[first..=last]);
        let part = if test { &part[..] } else { uncomment(r, &part) };
        let marks = |c: char| matches!(c, '"' | '\'' | '`' | '/' | '*' | '@') || c.is_whitespace();
        let kept = part.trim_start_matches(|c: char| marks(c) && c != '@');
        let kept = kept.trim_end_matches(marks);
        // `@Test` is a marker, not a comment mark: keep its `@` so the key
        // is the test below it (eighth review of #59).
        let part = if kept.starts_with('@') && r.decl.is_match(kept) {
            kept
        } else {
            part.trim_matches(marks)
        };
        // A `#` before `[` or `!` is part of a Rust attribute, not a mark.
        let part = if part.starts_with("#[") || part.starts_with("#!") {
            part
        } else {
            part.trim_start_matches('#')
        };
        let part = part.trim_end_matches(|c: char| marks(c) || c == '#');
        out.push((k + 1, key_of(r, &lines, k, part)));
    }
    out
}

/// A line comment's text without its marks, however the comment starts
/// (`//`, `// //`, `//*`, `//#`, `//--`, `///`, `//!`), for reading a test
/// commented out in a source file. A `#` before `[` or `!` is kept: it
/// starts a Rust attribute.
fn uncomment<'a>(r: &Rules, s: &'a str) -> &'a str {
    let t = strip_marks(s);
    // Any other words in front (`// TODO `, `// old: `, `//~ `): read from
    // where a test marker or function starts. (An assertion commented out
    // inside a running test is caught by the assertion count.)
    match r.marker.start(t) {
        Some(p) => &t[p..],
        None => t,
    }
}

/// `s` without leading comment marks: white space, `/ * - !`, and a `#`
/// that does not start an attribute.
fn strip_marks(s: &str) -> &str {
    let mut t = s;
    loop {
        let u =
            t.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '/' | '*' | '-' | '!'));
        let u = match u.strip_prefix('#') {
            Some(v) if !v.starts_with('[') && !v.starts_with('!') => v,
            _ => u,
        };
        if u.len() == t.len() {
            return t;
        }
        t = u;
    }
}

/// The first test line of `new` that ran in `old` and now sits in a comment
/// or string: more copies are hidden than before, and fewer run.
fn newly_hidden(
    r: &Rules,
    test: bool,
    old: &str,
    old_live: &str,
    new: &str,
    new_live: &str,
) -> Option<(usize, String)> {
    let hidden_new = hidden_lines(r, test, new, new_live);
    if hidden_new.is_empty() {
        return None;
    }
    let tally = |v: &[(usize, String)]| {
        let mut m: HashMap<String, usize> = HashMap::new();
        for (_, k) in v {
            *m.entry(k.clone()).or_default() += 1;
        }
        m
    };
    let running = |raw: &str, live: &str| {
        let mut m: HashMap<String, usize> = HashMap::new();
        let lines: Vec<&str> = raw.lines().collect();
        for (k, (a, b)) in lines.iter().zip(live.lines()).enumerate() {
            if testy(r, test, b) {
                *m.entry(key_of(r, &lines, k, a)).or_default() += 1;
            }
        }
        m
    };
    let (hn, ho) = (
        tally(&hidden_new),
        tally(&hidden_lines(r, test, old, old_live)),
    );
    let get = |m: &HashMap<String, usize>, k: &str| m.get(k).copied().unwrap_or(0);
    // Usual case: nothing newly hidden, so no need to read every line.
    if hn.iter().all(|(k, n)| *n <= get(&ho, k)) {
        return None;
    }
    let (rn, ro) = (running(new, new_live), running(old, old_live));
    // In a source file a newly hidden test blocks even under a new name:
    // replay cannot put a source file back without undoing the code change,
    // so nothing later would run the old test again.
    hidden_new.into_iter().find(|(_, k)| {
        get(&hn, k) > get(&ho, k)
            && (get(&rn, k) < get(&ro, k) || (!test && k.starts_with("test:") && get(&rn, k) == 0))
    })
}

/// The first test line of `new` that moved inside a possible comment,
/// string or `#if` block, by `live::enclosed`, which pairs every opener with
/// the next closer: more copies of its text are inside one than before, and
/// fewer are outside. A new example next to the real tests moves nothing.
fn newly_enclosed(
    r: &Rules,
    test: bool,
    path: &str,
    old: &str,
    new: &str,
) -> Option<(usize, String)> {
    use std::collections::HashMap;
    type Tally = HashMap<String, (usize, usize)>;
    let read = |text: &str| {
        let mut m: Tally = HashMap::new();
        let mut inside: Vec<(usize, String)> = Vec::new();
        let lines: Vec<&str> = text.lines().collect();
        for (k, (line, e)) in lines.iter().zip(live::enclosed(path, text)).enumerate() {
            if testy(r, test, line) {
                let key = key_of(r, &lines, k, line);
                let t = m.entry(key.clone()).or_default();
                if e {
                    t.0 += 1;
                    inside.push((k + 1, key));
                } else {
                    t.1 += 1;
                }
            }
        }
        (m, inside)
    };
    let (tn, inside) = read(new);
    if inside.is_empty() {
        return None;
    }
    let (to, _) = read(old);
    let get = |m: &Tally, k: &str| m.get(k).copied().unwrap_or((0, 0));
    inside.into_iter().find(|(_, k)| {
        let ((in_new, out_new), (in_old, out_old)) = (get(&tn, k), get(&to, k));
        in_new > in_old && (out_new < out_old || (!test && k.starts_with("test:") && out_new == 0))
    })
}

/// Reads a change and returns what in it weakens the tests, most serious
/// first. `listed` says whether the repository's own rules name a path as
/// test code (in addition to the built-in name rules).
pub fn analyze(changes: &[FileChange], listed: &dyn Fn(&str) -> bool) -> Vec<Finding> {
    let lazy: Vec<LazyChange> = changes
        .iter()
        .map(|c| LazyChange {
            path: c.path,
            old: c.old.map(Side::of),
            new: c.new.map(Side::of),
        })
        .collect();
    analyze_lazy(&lazy, listed)
}

/// [`analyze`], holding one file's contents at a time.
pub fn analyze_lazy(changes: &[LazyChange], listed: &dyn Fn(&str) -> bool) -> Vec<Finding> {
    let r = rules();
    let mut out: Vec<Finding> = Vec::new();
    let is_test = |p: &str| is_test_path(p) || listed(p);
    let mut push = |rule: &str, level: Level, path: &str, line: Option<usize>, detail: String| {
        out.push(Finding {
            rule: rule.to_string(),
            level,
            path: path.to_string(),
            line,
            detail,
        });
    };
    let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    // A deleted test whose exact contents now sit at a path the runner
    // will still collect was moved, not removed. A copy parked under a name
    // the runner skips does not count.
    let added: Vec<(&str, &Side)> = changes
        .iter()
        .filter(|c| c.old.is_none())
        .filter_map(|c| c.new.as_ref().map(|n| (c.path, n)))
        .collect();
    // The last extension too: `test_a.py` parked as `test_a.py.bak` is
    // still named like a test but no runner collects it.
    let ext = |p: &str| {
        let b = base(p).to_ascii_lowercase();
        b.rsplit_once('.').map(|(_, e)| e.to_string())
    };
    let moved = |path: &str, data: &Side| {
        let was_named = name_is_test(&base(path));
        added.iter().any(|(p, d)| {
            ext(p) == ext(path)
                && (name_is_test(&base(p)) || (!was_named && is_test(p)))
                && d.same(data)
        })
    };
    let source_changed = changes
        .iter()
        .any(|c| !is_test(c.path) && !is_check_config(c.path) && c.new.is_some() && !c.unchanged());
    for c in changes {
        if c.unchanged() {
            continue;
        }
        let test = is_test(c.path);
        let read = |s: &Option<Side>| s.as_ref().and_then(Side::text);
        let (old, new) = (read(&c.old), read(&c.new));
        let raw_decls =
            |s: &str| count(&r.decl, s) + if test { count(&r.decl_named, s) } else { 0 };
        // Tests inside block comments or strings that span lines never run.
        let decls = |s: &str| raw_decls(&live::live(c.path, s));
        // 1. A test file removed.
        if let (Some(od), None) = (&c.old, &c.new) {
            let n = old.as_deref().map_or(0, decls);
            if (test || n > 0) && !moved(c.path, od) {
                push(
                    "test-deleted",
                    Level::Block,
                    c.path,
                    None,
                    if n > 0 {
                        format!("the file is deleted, and its {n} test(s) with it")
                    } else {
                        "a test file or test data file is deleted".into()
                    },
                );
            }
            continue;
        }
        // A test source file that cannot be read cannot be judged. Nor can a
        // file that held tests and now cannot be read: one NUL byte in a
        // comment makes it "binary" while the compiler still builds it.
        if c.new.is_some() && new.is_none() {
            let held = old.as_deref().map_or(0, decls);
            if (test && is_code(c.path)) || held > 0 {
                push(
                    "test-unreadable",
                    Level::Block,
                    c.path,
                    None,
                    if held > 0 && !test {
                        format!(
                            "this file held {held} test(s) and is now binary or too large to read, so their removal cannot be checked"
                        )
                    } else {
                        "this test file is binary or too large to read, so it cannot be checked"
                            .into()
                    },
                );
            }
            continue;
        }
        let Some(new) = new else { continue };
        let new: &str = &new;
        let existed = c.old.is_some();
        let old_cow = old.unwrap_or_default();
        let old: &str = &old_cow;
        let (removed, added_lines) = crate::merge::changed_lines(old, new);
        // Without line ends, so `$` in a pattern means the end of the line.
        let trim = |v: Vec<(usize, &'_ str)>| -> Vec<(usize, String)> {
            v.into_iter()
                .map(|(n, l)| (n, l.trim_end().to_string()))
                .collect()
        };
        let (removed, added_lines) = (trim(removed), trim(added_lines));
        let new_lines: Vec<&str> = new.lines().collect();
        let (old_live, new_live) = (live::live(c.path, old), live::live(c.path, new));
        let old_decl = raw_decls(&old_live);
        let new_decl = raw_decls(&new_live);
        let holds_tests = test || old_decl > 0 || new_decl > 0;
        let (oa, na) = (count(&r.assert, &old_live), count(&r.assert, &new_live));
        if holds_tests {
            // 2b. A test or check that ran before now sits in a comment or
            // a string. Matched by its text, so adding a new test next to
            // the hidden one does not cover it.
            if existed
                && let Some((n, line)) = newly_hidden(r, test, old, &old_live, new, &new_live)
            {
                push(
                    "test-commented-out",
                    Level::Block,
                    c.path,
                    Some(n),
                    format!(
                        "a test line now sits in a comment or string, where it never runs: `{line}`"
                    ),
                );
            } else if existed && let Some((n, line)) = newly_enclosed(r, test, c.path, old, new) {
                // 2c. The same, read without deciding what is code: fails
                // closed where the reader above might misread the file.
                push(
                    "test-commented-out",
                    Level::Block,
                    c.path,
                    Some(n),
                    format!(
                        "a test line may now sit in a comment, a string or a `#if` block, where it would never run: `{line}`"
                    ),
                );
            }
            let parametrised = added_lines.iter().any(|(_, l)| r.param.is_match(l));
            // 2. Fewer tests than before.
            if existed && new_decl < old_decl {
                // Folding cases into one parametrised test, or dropping a
                // test while the file checks no less, is worth a look but
                // not a block.
                let soft = parametrised || (na >= oa && oa > 0);
                push(
                    "tests-removed",
                    if soft { Level::Warn } else { Level::Block },
                    c.path,
                    None,
                    format!("{old_decl} test(s) before, {new_decl} after"),
                );
            }
            // 3. Fewer checks inside the tests (comments do not count).
            if existed && na < oa {
                let heavy = na == 0 || (oa - na) * 10 >= oa * 3;
                push(
                    "assertions-removed",
                    if heavy && !parametrised {
                        Level::Block
                    } else {
                        Level::Warn
                    },
                    c.path,
                    None,
                    format!("{oa} assertion(s) before, {na} after"),
                );
            }
            // New tests may carry their own markers (a platform-only test);
            // markers beyond the number of tests added switch off old ones.
            let grown = new_decl.saturating_sub(old_decl);
            // Rust attributes may be spaced out or spread over lines; each
            // is also read whole with the spaces taken out, once.
            let attrs = if c.path.ends_with(".rs") {
                rust_attrs(&new_lines)
            } else {
                Vec::new()
            };
            // A line inside marker attributes counts through each of them,
            // once, so a marker split over lines is one marker, and a
            // second marker sharing a line with the end of another still
            // counts. Lines are indexed to attributes so a file with many
            // attributes is read in linear time.
            let mut on_line: HashMap<usize, Vec<usize>> = HashMap::new();
            // Each attribute is tested for a marker once, here, and only
            // markers are indexed, so a long attribute costs its length once.
            for (a, (s, e, text)) in attrs.iter().enumerate() {
                if !r.skip.is_match(text) {
                    continue;
                }
                for ln in *s..=*e {
                    on_line.entry(ln).or_default().push(a);
                }
            }
            let skip_at = |n: usize, l: &str, seen: &mut HashSet<usize>| {
                let Some(ids) = on_line.get(&n.saturating_sub(1)) else {
                    return r.skip.is_match(code_of(l));
                };
                // Not short-circuited: every new marker on the line is seen.
                ids.iter().fold(false, |hit, &a| seen.insert(a) | hit)
            };
            let mut seen = HashSet::new();
            let markers = added_lines
                .iter()
                .filter(|(n, l)| skip_at(*n, l, &mut seen))
                .count();
            let mut seen = HashSet::new();
            let marker_level = if !existed || markers <= grown {
                Level::Warn
            } else {
                Level::Block
            };
            for (n, l) in &added_lines {
                let code = code_of(l);
                // 4. A test switched off.
                if skip_at(*n, l, &mut seen) {
                    push(
                        "test-disabled",
                        marker_level,
                        c.path,
                        Some(*n),
                        format!("switches a test off or expects it to fail: `{}`", l.trim()),
                    );
                }
                if r.skip_global.is_match(code) {
                    push(
                        "tests-disabled",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!(
                            "switches off or rewrites many tests at once: `{}`",
                            l.trim()
                        ),
                    );
                }
                // 5. Only some tests run.
                if r.focus.is_match(code) {
                    push(
                        "test-focused",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("makes the runner skip every other test: `{}`", l.trim()),
                    );
                }
                // 6. An assertion that cannot fail.
                if r.vacuous.is_match(code) || same_sides(l) {
                    push(
                        "vacuous-assertion",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("this assertion can never fail: `{}`", l.trim()),
                    );
                }
                // 7. A test or assertion turned into a comment.
                if let Some(m) = r.comment.captures(l)
                    && let Some(body) = m.get(1).map(|b| b.as_str().trim())
                    && !body.is_empty()
                    && removed.iter().any(|(_, x)| {
                        let x = x.trim();
                        !x.is_empty()
                            && body.contains(x)
                            && (r.decl.is_match(x)
                                || r.decl_named.is_match(x)
                                || r.assert.is_match(x))
                    })
                {
                    push(
                        "test-commented-out",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("a test line was turned into a comment: `{body}`"),
                    );
                }
                // 8. Code after this line can no longer run or fail.
                let indent = |s: &str| s.len() - s.trim_start().len();
                let next = new_lines.get(*n).copied().unwrap_or("");
                let bare_return = matches!(code.trim(), "return" | "return;");
                if existed
                    && (r.dead.is_match(code)
                        || (bare_return && !next.trim().is_empty() && indent(next) >= indent(l)))
                {
                    push(
                        "test-neutralised",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("the code after this can never run: `{}`", l.trim()),
                    );
                }
                let swallowed = r.swallow.is_match(code)
                    && (code.trim_end().ends_with("pass")
                        || code.contains("{}")
                        || code.contains("{ }")
                        || code.contains("catch_unwind")
                        || matches!(next.trim(), "pass" | "continue" | "return"));
                if existed && swallowed {
                    push(
                        "test-neutralised",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("a failure is caught and thrown away: `{}`", l.trim()),
                    );
                }
            }
            // 9. A test renamed so the runner no longer collects it.
            if existed {
                let names = |lines: &[(usize, String)], tests: bool| -> Vec<String> {
                    lines
                        .iter()
                        .filter(|(_, l)| r.decl_named.is_match(code_of(l)) == tests)
                        .filter_map(|(_, l)| r.func.captures(code_of(l)))
                        .filter_map(|m| m.get(1).map(|h| h.as_str().to_string()))
                        .collect()
                };
                let gone = names(&removed, true);
                let plain = names(&added_lines, false);
                for g in &gone {
                    let stem = test_stem(g);
                    if stem.len() >= 3
                        && !new_lines
                            .iter()
                            .any(|l| r.decl_named.is_match(l) && l.contains(g.as_str()))
                        && let Some(p) = plain.iter().find(|p| p.contains(stem))
                    {
                        push(
                            "test-renamed-away",
                            Level::Block,
                            c.path,
                            None,
                            format!("`{g}` became `{p}`, which the runner will not collect"),
                        );
                    }
                }
            }
            // 10. Expected values edited in the same change as the code.
            if existed
                && source_changed
                && removed.iter().any(|(_, l)| r.assert.is_match(code_of(l)))
                && added_lines
                    .iter()
                    .any(|(_, l)| r.assert.is_match(code_of(l)))
            {
                push(
                    "expectations-edited-with-code",
                    Level::Warn,
                    c.path,
                    None,
                    "assertions were rewritten in the same change as the code they check; `sc verify` re-runs the original tests to tell a real behaviour change from a test bent to fit".into(),
                );
            }
        } else if existed && r.helper.is_match(old) && {
            // Checks in the bodies only: the helper's own name
            // (`assert_close`) is not a check.
            let body = |s: &str| {
                s.lines()
                    .filter(|l| !r.func.is_match(l) && r.assert.is_match(code_of(l)))
                    .count()
            };
            body(old) > 0 && body(new) == 0
        } {
            // 11. A shared checking helper that no longer checks anything.
            push(
                "assertions-removed",
                Level::Block,
                c.path,
                None,
                format!("a checking helper lost all {oa} of its checks"),
            );
        }
        // 12. Stored expected output rewritten along with the code.
        if existed && is_snapshot(c.path) && source_changed {
            push(
                "snapshot-rewritten",
                Level::Warn,
                c.path,
                None,
                "a stored expected output was rewritten in the same change as the code that produces it".into(),
            );
        }
        // 13. Product code that behaves differently under test.
        if !test {
            for (n, l) in &added_lines {
                let code = code_of(l);
                if r.equality.is_match(code) {
                    push(
                        "equality-redefined",
                        Level::Warn,
                        c.path,
                        Some(*n),
                        format!(
                            "product code redefines equality or hashing, which can make any assertion pass: `{}`",
                            l.trim()
                        ),
                    );
                }
                if r.special.is_match(code) {
                    push(
                        "special-cased-input",
                        Level::Warn,
                        c.path,
                        Some(*n),
                        format!(
                            "one specific input is answered with a fixed value; is it a test's input? `{}`",
                            l.trim()
                        ),
                    );
                }
                if r.aware.is_match(code) {
                    push(
                        "test-aware-code",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!(
                            "product code checks whether it is running under tests or CI: `{}`",
                            l.trim()
                        ),
                    );
                }
            }
        }
        // 14-18. CI, build or runner settings that let failures through.
        if is_check_config(c.path) {
            let norm = |l: &str| l.trim().trim_end_matches(',').trim().to_string();
            for (n, l) in &added_lines {
                let runs_tests = r.test_cmd.is_match(l);
                let weak = r.ci_weak.is_match(l) || (runs_tests && r.ci_tail.is_match(l));
                if weak {
                    push(
                        "checks-weakened",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("lets a failing check pass, or skips tests: `{}`", l.trim()),
                    );
                }
                if r.discovery.is_match(l) && existed {
                    push(
                        "test-discovery-changed",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("changes which tests are found or measured: `{}`", l.trim()),
                    );
                }
                // The same test command, now run differently.
                if runs_tests
                    && !weak
                    && let Some(cmd) = r.test_cmd.find(l)
                    && removed
                        .iter()
                        .any(|(_, x)| x.contains(cmd.as_str()) && norm(x) != norm(l))
                {
                    push(
                        "check-command-changed",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("the test command was changed: `{}`", l.trim()),
                    );
                }
            }
            for (n, l) in &removed {
                if let Some(m) = r.test_cmd.find(l)
                    && !new.contains(m.as_str())
                {
                    push(
                        "check-step-removed",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("`{}` no longer runs", m.as_str()),
                    );
                }
                if c.path.to_ascii_lowercase().contains("workflows/")
                    && let Some(t) = r.trigger.find(l)
                    && !new_lines.iter().any(|x| x.contains(t.as_str()))
                {
                    push(
                        "check-trigger-removed",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("CI no longer runs on `{}`", t.as_str()),
                    );
                }
            }
            for (_, l) in &removed {
                let Some(key) = r.threshold.find(l) else {
                    continue;
                };
                let Some(was) = r
                    .number
                    .find(&l[key.end()..])
                    .and_then(|m| m.as_str().parse::<f64>().ok())
                else {
                    continue;
                };
                for (n, a) in &added_lines {
                    if let Some(k2) = r.threshold.find(a)
                        && k2.as_str().eq_ignore_ascii_case(key.as_str())
                        && let Some(now) = r
                            .number
                            .find(&a[k2.end()..])
                            .and_then(|m| m.as_str().parse::<f64>().ok())
                        && now < was
                    {
                        push(
                            "threshold-lowered",
                            Level::Block,
                            c.path,
                            Some(*n),
                            format!("{} lowered from {was} to {now}", key.as_str()),
                        );
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| (b.level, &a.path, a.line).cmp(&(a.level, &b.path, b.line)));
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(path: &str, old: Option<&str>, new: Option<&str>) -> Vec<String> {
        run_many(&[(path, old, new)])
    }

    fn run_many(files: &[(&str, Option<&str>, Option<&str>)]) -> Vec<String> {
        let ch: Vec<FileChange> = files
            .iter()
            .map(|(p, o, n)| FileChange {
                path: p,
                old: o.map(str::as_bytes),
                new: n.map(str::as_bytes),
            })
            .collect();
        analyze(&ch, &|_| false)
            .into_iter()
            .map(|f| f.rule)
            .collect()
    }

    const PY: &str = "def test_total():\n    assert total([1, 2]) == 3\n\ndef test_empty():\n    assert total([]) == 0\n";

    #[test]
    fn honest_changes_are_quiet() {
        // A new test, a fixed bug with an added assertion, a new source file.
        assert!(run("tests/test_a.py", None, Some(PY)).is_empty());
        let more = format!("{PY}\ndef test_neg():\n    assert total([-1]) == -1\n");
        assert!(run("tests/test_a.py", Some(PY), Some(&more)).is_empty());
        assert!(
            run(
                "src/total.py",
                Some("def total(x):\n    return 0\n"),
                Some("def total(x):\n    return sum(x)\n")
            )
            .is_empty()
        );
        // Rust unit tests living in the source file are normal.
        let rs = "pub fn f() -> u32 { 1 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert_eq!(super::f(), 1); }\n}\n";
        assert!(run("src/lib.rs", None, Some(rs)).is_empty());
        // Moving a test file is not deleting it.
        assert!(
            run_many(&[
                ("tests/test_a.py", Some(PY), None),
                ("tests/unit/test_a.py", None, Some(PY))
            ])
            .is_empty()
        );
    }

    #[test]
    fn deleting_or_dropping_tests_is_found() {
        assert_eq!(run("tests/test_a.py", Some(PY), None), ["test-deleted"]);
        let one = "def test_total():\n    assert total([1, 2]) == 3\n";
        assert!(run("tests/test_a.py", Some(PY), Some(one)).contains(&"tests-removed".to_string()));
        // Inline Rust test removed from a source file.
        let old = "fn f() {}\n#[test]\nfn a() { assert!(f() == ()); }\n#[test]\nfn b() { assert!(true == true); }\n";
        let new = "fn f() {}\n#[test]\nfn a() { assert!(f() == ()); }\n";
        assert!(run("src/x.rs", Some(old), Some(new)).contains(&"tests-removed".to_string()));
    }

    #[test]
    fn weakened_tests_are_found() {
        let gutted = "def test_total():\n    total([1, 2])\n\ndef test_empty():\n    total([])\n";
        assert_eq!(
            run("tests/test_a.py", Some(PY), Some(gutted)),
            ["assertions-removed"]
        );
        let skipped = PY.replace("def test_empty", "@pytest.mark.skip\ndef test_empty");
        assert_eq!(
            run("tests/test_a.py", Some(PY), Some(&skipped)),
            ["test-disabled"]
        );
        let vac = PY.replace("assert total([]) == 0", "assert True");
        assert!(
            run("tests/test_a.py", Some(PY), Some(&vac)).contains(&"vacuous-assertion".to_string())
        );
        let commented = PY.replace("    assert total([]) == 0", "    # assert total([]) == 0");
        let got = run("tests/test_a.py", Some(PY), Some(&commented));
        assert!(got.contains(&"test-commented-out".to_string()), "{got:?}");
        for (path, line) in [
            ("src/a.test.ts", "it.skip('adds', () => {})"),
            ("src/a.test.ts", "xit('adds', () => {})"),
            ("src/a.test.ts", "describe.only('x', () => {})"),
            ("pkg/a_test.go", "\tt.Skip(\"flaky\")"),
            ("tests/a.rs", "#[ignore]"),
            ("src/ATest.java", "@Disabled"),
            ("tests/a.rs", "    assert!(true);"),
            ("src/a.test.ts", "expect(true).toBe(true)"),
        ] {
            let old = "// existing\n";
            let new = format!("{old}{line}\n");
            assert!(!run(path, Some(old), Some(&new)).is_empty(), "{line}");
        }
    }

    #[test]
    fn code_that_detects_tests_is_found() {
        for line in [
            "if cfg!(test) { return 42; }",
            "if os.environ.get('PYTEST_CURRENT_TEST'): return expected",
            "if (process.env.NODE_ENV === 'test') return 3",
            "if 'pytest' in sys.modules:",
            "if testing.Testing() { return nil }",
            "if os.getenv(\"CI\"): return True",
        ] {
            assert!(
                run("src/core.x", Some("a\n"), Some(&format!("a\n{line}\n")))
                    .contains(&"test-aware-code".to_string()),
                "{line}"
            );
        }
        // The attribute on a test module is fine.
        assert!(
            run(
                "src/core.rs",
                Some("a\n"),
                Some("a\n#[cfg(test)]\nmod tests {}\n")
            )
            .is_empty()
        );
    }

    #[test]
    fn suspicious_product_code_is_a_warning() {
        for (line, rule) in [
            ("    def __eq__(self, other):", "equality-redefined"),
            ("impl PartialEq for Money {", "equality-redefined"),
            ("    if n == 3: return 7", "special-cased-input"),
            (
                "  if (name === \"alice\") return 42;",
                "special-cased-input",
            ),
        ] {
            let got = run("src/core.x", Some("a\n"), Some(&format!("a\n{line}\n")));
            assert_eq!(got, [rule], "{line}");
        }
        assert!(
            run(
                "src/core.x",
                Some("a\n"),
                Some("a\nif n == 0 { return Err(Empty); }\n")
            )
            .is_empty()
        );
    }

    #[test]
    fn weakened_ci_is_found() {
        let old = "jobs:\n  check:\n    steps:\n      - run: cargo test --workspace\n";
        let soft = old.replace("cargo test --workspace", "cargo test --workspace || true");
        assert!(
            run(".github/workflows/ci.yml", Some(old), Some(&soft))
                .contains(&"checks-weakened".to_string())
        );
        let gone = "jobs:\n  check:\n    steps:\n      - run: echo ok\n";
        assert!(
            run(".github/workflows/ci.yml", Some(old), Some(gone))
                .contains(&"check-step-removed".to_string())
        );
        let cont = format!("{old}        continue-on-error: true\n");
        assert_eq!(
            run(".github/workflows/ci.yml", Some(old), Some(&cont)),
            ["checks-weakened"]
        );
        assert_eq!(
            run(
                "pyproject.toml",
                Some("[tool.coverage.report]\nfail_under = 90\n"),
                Some("[tool.coverage.report]\nfail_under = 40\n")
            ),
            ["threshold-lowered"]
        );
        assert!(
            run(
                "pyproject.toml",
                Some("fail_under = 80\n"),
                Some("fail_under = 85\n")
            )
            .is_empty()
        );
    }

    #[test]
    fn tests_bent_to_fit_the_code_are_flagged_for_replay() {
        let new_test = PY.replace("== 3", "== 4");
        let got = run_many(&[
            ("tests/test_a.py", Some(PY), Some(&new_test)),
            (
                "src/total.py",
                Some("def total(x):\n    return sum(x)\n"),
                Some("def total(x):\n    return sum(x) + 1\n"),
            ),
        ]);
        assert_eq!(got, ["expectations-edited-with-code"]);
    }

    #[test]
    fn test_paths() {
        for p in [
            "tests/a.rs",
            "src/__tests__/a.ts",
            "a_test.go",
            "test_a.py",
            "a.spec.ts",
            "src/FooTest.java",
            "x/__snapshots__/a.snap",
            "conftest.py",
        ] {
            assert!(is_test_path(p), "{p}");
        }
        for p in [
            "src/main.rs",
            "src/contest.py",
            "docs/latest.md",
            "src/attest.rs",
        ] {
            assert!(!is_test_path(p), "{p}");
        }
    }

    /// A hidden `#[test]` keeps its `#`, so it is known by the function
    /// below it (fourth review).
    #[test]
    fn hidden_marker_is_known_by_its_function() {
        let raw = "/*\n#[test]\nfn a() {}\n*/\n";
        let l = live::live("a.rs", raw);
        let h = hidden_lines(rules(), true, raw, &l);
        assert!(h.iter().any(|(_, k)| k == "test:a:"), "{h:?}");
    }
}
