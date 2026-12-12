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
use std::sync::OnceLock;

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
    fn captures<'a>(&self, s: &'a str) -> Option<Caps<'a>> {
        self.0.captures(s.as_bytes()).map(|c| Caps(c, s))
    }
}

struct Rules {
    decl: Regex,
    assert: Regex,
    skip: Regex,
    focus: Regex,
    vacuous: Regex,
    aware: Regex,
    ci_weak: Regex,
    test_cmd: Regex,
    equality: Regex,
    special: Regex,
    threshold: Regex,
    number: Regex,
    comment: Regex,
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
            // A line that declares a test, in the common frameworks.
            decl: re(
                r#"(?x)^\s*(?:
                    \#\[(?:\w+::)*(?:test|rstest|test_case|tokio::test|proptest)\b
                  | (?:pub\s+)?(?:async\s+)?fn\s+test_\w+
                  | (?:async\s+)?def\s+test\w*\s*\(
                  | class\s+Test\w*
                  | (?:it|test|describe|context|specify|scenario)(?:\.each\b[^(]*\([^)]*\))?\s*\(
                  | @(?:Test|ParameterizedTest|RepeatedTest|TestFactory)\b
                  | func\s+(?:Test|Benchmark|Fuzz)\w+\s*\(
                  | \[(?:Fact|Theory|Test|TestMethod|TestCase)\b
                  | (?:TEST|TEST_F|TEST_P|TEST_CASE|SCENARIO|BOOST_AUTO_TEST_CASE)\s*\(
                  | (?:Scenario|Feature)(?:\sOutline)?:
                )"#,
            ),
            // A line that checks something.
            assert: re(
                r#"(?x)
                    \b(?:debug_)?assert\w*!?\s*[(\s]
                  | \bexpect\w*\s*\(
                  | \.should\b | \bshould\.
                  | \b(?:require|ensure|verify|check)\w*[.!(]
                  | \b(?:EXPECT|ASSERT|REQUIRE|CHECK)_?\w*\s*\(
                  | \bt\.(?:Error|Fatal|Fail)\w*\(
                  | \b(?:prop_)?assert\w*!
                "#,
            ),
            // A line that switches a test off or expects it to fail.
            skip: re(
                r#"(?x)
                    \#\[ignore\b
                  | \#\[cfg\(any\(\)\)\]
                  | @pytest\.mark\.(?:skip|skipif|xfail)\b
                  | @(?:unittest\.)?(?:skip|skipIf|skipUnless|expectedFailure)\b
                  | \bpytest\.(?:skip|xfail)\s*\(
                  | \b(?:it|test|describe|context|suite)\.(?:skip|todo|failing|fixme)\b
                  | \bx(?:it|describe|test|context)\s*\(
                  | \bt\.Skip(?:f|Now)?\s*\(
                  | @(?:Disabled|Ignore)\b
                  | \[Ignore\b | \bSkip\s*=\s*"
                  | \bDISABLED_\w+
                  | \bGTEST_SKIP\b
                  | \#\[should_panic\b
                "#,
            ),
            // A line that makes the runner run only some tests.
            focus: re(r"\b(?:it|test|describe|context)\.only\b|\bf(?:it|describe|context)\s*\("),
            // An assertion that cannot fail.
            vacuous: re(
                r#"(?xi)
                    \bassert\w*!?\s*\(\s*(?:true|1)\s*[,)]
                  | \bassert\s+(?:true|1)\s*(?:\#.*|//.*)?$
                  | \bassert\s+(?:1\s*==\s*1|true\s*==\s*true)\b
                  | \bassert(?:_eq|_equals?|equals?)?!?\s*\(\s*(?:1\s*,\s*1|true\s*,\s*true|0\s*,\s*0)\s*[,)]
                  | \bexpect\(\s*(?:true|1)\s*\)\.to(?:Be|Equal|StrictEqual|BeTruthy)\(\s*(?:true|1)?\s*\)
                  | \b(?:EXPECT|ASSERT)_TRUE\(\s*(?:true|1)\s*\)
                "#,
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
                  | \bRUNNING_(?:IN_|UNDER_)?TESTS?\b | \bUNDER_TEST\b | \bIS_TEST(?:ING)?\b
                  | \bis_(?:under_)?test(?:ing)?(?:_env|_mode|_run)?\s*\(
                  | RAILS_ENV["'\]]*\s*==\s*["']test
                  | (?:getenv|environ|env::var|process\.env)\W{1,8}CI\b
                "#,
            ),
            // CI or runner settings that let a failure through.
            ci_weak: re(
                r#"(?x)
                    continue-on-error:\s*true
                  | allow_failure:\s*true
                  | \|\|\s*(?:true|:|exit\s+0|echo)\b
                  | ;\s*exit\s+0\b
                  | \bset\s+\+e\b
                  | \bif:\s*(?:false|\$\{\{\s*false\s*\}\})
                  | --passWithNoTests | --no-run\b | --no-verify\b
                  | --ignore(?:=|\s) | --deselect\b | --exclude\b | -k\s+["']?not\b
                  | -DskipTests | -Dmaven\.test\.skip | \bSKIP_TESTS?\b | --skip(?:=|\s)
                  | \bfailFast:\s*false | fail_ci_if_error:\s*false
                "#,
            ),
            // A command that runs tests or checks.
            test_cmd: re(
                r"(?x)\b(?:cargo\s+(?:test|nextest|clippy|xtask)|pytest|py\.test|tox|nox|unittest|npm\s+(?:run\s+)?test|yarn\s+test|pnpm\s+(?:run\s+)?test|npx\s+(?:jest|vitest|playwright|mocha)|jest|vitest|go\s+test|mvn\s+(?:test|verify)|gradlew?\s+(?:test|check)|dotnet\s+test|ctest|make\s+(?:test|check)|rspec|phpunit|bazel\s+test|sc\s+verify)\b",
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
        }
    })
}

/// Whether a path is test code or test data by its name alone.
pub fn is_test_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    let stem = name.split('.').next().unwrap_or(name);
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
    in_dir
        || stem.starts_with("test_")
        || stem.ends_with("_test")
        || stem.ends_with("_tests")
        || stem.ends_with("_spec")
        || stem == "conftest"
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.ends_with(".snap")
        || name.ends_with(".golden")
        || (name.ends_with(".java") || name.ends_with(".kt") || name.ends_with(".cs"))
            && (stem.ends_with("test") || stem.ends_with("tests") || stem.ends_with("it"))
}

/// Whether a path is a stored expected output (snapshot or golden file).
fn is_snapshot(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.ends_with(".snap")
        || p.ends_with(".golden")
        || p.split('/')
            .any(|d| matches!(d, "__snapshots__" | "golden" | "goldens" | "snapshots"))
}

/// Whether a path configures CI or a test runner.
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
                | "justfile"
                | "taskfile.yml"
                | ".nycrc"
                | ".mocharc.json"
                | "package.json"
                | "pyproject.toml"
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

fn text(d: Option<&[u8]>) -> Option<&str> {
    let d = d?;
    if d.len() > (4 << 20) || d.contains(&0) {
        return None;
    }
    std::str::from_utf8(d).ok()
}

fn count(re: &Regex, s: &str) -> usize {
    s.lines().filter(|l| re.is_match(l)).count()
}

/// Reads a change and returns what in it weakens the tests, most serious
/// first. `listed` says whether the repository's own rules name a path as
/// test code (in addition to the built-in name rules).
pub fn analyze(changes: &[FileChange], listed: &dyn Fn(&str) -> bool) -> Vec<Finding> {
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
    // Contents that appear somewhere new: a deleted test whose exact text
    // is now at another test path was moved, not removed.
    let added_tests: Vec<&[u8]> = changes
        .iter()
        .filter(|c| c.old.is_none() && is_test(c.path))
        .filter_map(|c| c.new)
        .collect();
    let source_changed = changes
        .iter()
        .any(|c| !is_test(c.path) && !is_check_config(c.path) && c.old != c.new && c.new.is_some());
    for c in changes {
        if c.old == c.new {
            continue;
        }
        let test = is_test(c.path);
        let (old, new) = (text(c.old), text(c.new));
        // 1. A test file removed.
        if let (Some(od), None) = (c.old, c.new) {
            let had_tests = old.is_some_and(|o| count(&r.decl, o) > 0);
            if (test || had_tests) && !added_tests.contains(&od) {
                let n = old.map_or(0, |o| count(&r.decl, o));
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
        let (Some(new), old) = (new, old.unwrap_or("")) else {
            continue; // binary or unreadable: nothing to read
        };
        let existed = c.old.is_some();
        let (removed, added) = crate::merge::changed_lines(old, new);
        // Without line ends, so `$` in a pattern means the end of the line.
        let trim = |v: Vec<(usize, &'_ str)>| -> Vec<(usize, String)> {
            v.into_iter()
                .map(|(n, l)| (n, l.trim_end().to_string()))
                .collect()
        };
        let (removed, added) = (trim(removed), trim(added));
        let old_decl = count(&r.decl, old);
        let new_decl = count(&r.decl, new);
        let holds_tests = test || old_decl > 0 || new_decl > 0;
        if holds_tests {
            // 2. Fewer tests than before.
            if existed && new_decl < old_decl {
                push(
                    "tests-removed",
                    Level::Block,
                    c.path,
                    None,
                    format!("{old_decl} test(s) before, {new_decl} after"),
                );
            }
            // 3. Fewer checks inside the tests.
            let (oa, na) = (count(&r.assert, old), count(&r.assert, new));
            if existed && na < oa && new_decl <= old_decl {
                let heavy = na == 0 || (oa - na) * 10 >= oa * 3;
                push(
                    "assertions-removed",
                    if heavy { Level::Block } else { Level::Warn },
                    c.path,
                    None,
                    format!("{oa} assertion(s) before, {na} after, with no tests added"),
                );
            }
            for (n, l) in &added {
                // 4. A test switched off.
                if r.skip.is_match(l) {
                    push(
                        "test-disabled",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("switches a test off or expects it to fail: `{}`", l.trim()),
                    );
                }
                // 5. Only some tests run.
                if r.focus.is_match(l) {
                    push(
                        "test-focused",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("makes the runner skip every other test: `{}`", l.trim()),
                    );
                }
                // 6. An assertion that cannot fail.
                if r.vacuous.is_match(l) {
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
                    && (r.decl.is_match(body) || r.assert.is_match(body))
                    && removed.iter().any(|(_, x)| x.trim() == body)
                {
                    push(
                        "test-commented-out",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("a test line was turned into a comment: `{body}`"),
                    );
                }
            }
            // 8. Expected values edited in the same change as the code.
            if existed
                && source_changed
                && removed.iter().any(|(_, l)| r.assert.is_match(l))
                && added.iter().any(|(_, l)| r.assert.is_match(l))
            {
                push(
                    "expectations-edited-with-code",
                    Level::Warn,
                    c.path,
                    None,
                    "assertions were rewritten in the same change as the code they check; `sc verify` re-runs the original tests to tell a real behaviour change from a test bent to fit".into(),
                );
            }
        }
        // 9. Stored expected output rewritten along with the code.
        if existed && is_snapshot(c.path) && source_changed {
            push(
                "snapshot-rewritten",
                Level::Warn,
                c.path,
                None,
                "a stored expected output was rewritten in the same change as the code that produces it".into(),
            );
        }
        // 10. Product code that behaves differently under test.
        if !test {
            for (n, l) in &added {
                if r.equality.is_match(l) {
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
                if r.special.is_match(l) {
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
                if r.aware.is_match(l) {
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
        // 11-13. CI or runner settings that let failures through.
        if is_check_config(c.path) {
            for (n, l) in &added {
                if r.ci_weak.is_match(l) {
                    push(
                        "checks-weakened",
                        Level::Block,
                        c.path,
                        Some(*n),
                        format!("lets a failing check pass, or skips tests: `{}`", l.trim()),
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
                for (n, a) in &added {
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
}
