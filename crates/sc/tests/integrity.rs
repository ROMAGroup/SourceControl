//! Test integrity, checks, the new merge and sync: functional tests plus
//! attacks (`t6x_...`/`t7x_...` names match threat ids in
//! docs/security/threat-model.md).

use sc::crypto::Key;
use sc::gov;
use sc::merge::Take;
use sc::repo::{By, CommitOpts, Repo, RepoError};
use sc::vault::Vault;
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
}

fn env(policy: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), policy).unwrap();
    Env { d, root, repo }
}

fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn read(root: &Path, p: &str) -> String {
    fs::read_to_string(root.join(p)).unwrap()
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

fn agent(a: &str, p: &str) -> By {
    By {
        person: Some(p.into()),
        agent: Some(a.into()),
        model: Some("m".into()),
    }
}

fn commit_in(r: &Repo, msg: &str, by: By) -> Result<String, RepoError> {
    r.commit(
        &CommitOpts {
            message: msg.into(),
            by,
            ..Default::default()
        },
        None,
    )
    .map(|c| c.id)
}

fn commit(e: &Env, msg: &str, by: By) -> Result<String, RepoError> {
    commit_in(&e.repo, msg, by)
}

const TEST_PY: &str = "def test_total():\n    assert total([1, 2]) == 3\n\ndef test_empty():\n    assert total([]) == 0\n";

/// The check used in these tests: "the code's value equals what the test
/// expects". It is a real command run through the system shell, the same
/// on every OS apart from its spelling.
fn check_line() -> &'static str {
    if cfg!(windows) {
        "check tests fc src\\value.txt tests\\expected.txt"
    } else {
        "check tests cmp src/value.txt tests/expected.txt"
    }
}

// ---- speed foundations keep their promises ----

/// T60: the stat cache never hides an edit made right after a commit, even
/// one that keeps the file's size.
#[test]
fn t60_stat_cache_never_hides_a_quick_same_size_edit() {
    let e = env("public **\n");
    put(&e.root, "a.txt", "aaa\n");
    commit(&e, "1", person("p")).unwrap();
    assert!(e.repo.status().unwrap().is_empty());
    put(&e.root, "a.txt", "bbb\n");
    let st = e.repo.status().unwrap();
    assert_eq!(st.len(), 1, "{st:?}");
    commit(&e, "2", person("p")).unwrap();
    assert_eq!(
        e.repo
            .read_file(&e.repo.head().unwrap().unwrap(), "a.txt", None)
            .unwrap(),
        b"bbb\n"
    );
    // A damaged or missing cache only costs a re-read.
    fs::write(e.root.join(".sc/local/index.json"), b"{ not json").unwrap();
    assert!(e.repo.status().unwrap().is_empty());
    put(&e.root, "a.txt", "ccc\n");
    fs::remove_file(e.root.join(".sc/local/index.json")).unwrap();
    assert_eq!(e.repo.status().unwrap().len(), 1);
}

/// Audit C2: a same-size file copied over with its old modification time
/// kept (`cp -p`, `rsync -t`, `tar`, `touch -r`) must not hide behind the
/// stat cache, and `switch` must not then replace it. On Unix the cache also
/// keeps the change time and inode, which no copy can set back.
#[cfg(unix)]
#[test]
fn c2_a_same_size_copy_that_keeps_the_old_time_is_seen() {
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    let e = env("public **\n");
    let set_old = |p: &str| {
        fs::File::options()
            .write(true)
            .open(e.root.join(p))
            .unwrap()
            .set_modified(old)
            .unwrap()
    };
    put(&e.root, "a.txt", "main 1\n");
    set_old("a.txt");
    commit(&e, "1", person("p")).unwrap();
    e.repo.switch("other", None, true, &person("p")).unwrap();
    put(&e.root, "a.txt", "othr 1\n");
    commit(&e, "2", person("p")).unwrap();
    e.repo.switch("main", None, false, &person("p")).unwrap();
    assert_eq!(read(&e.root, "a.txt"), "main 1\n");
    set_old("a.txt");
    // Let the cache age past every file's times, then trust it.
    std::thread::sleep(std::time::Duration::from_millis(2100));
    assert!(e.repo.status().unwrap().is_empty());
    assert!(e.repo.status().unwrap().is_empty());
    // The copy: same size, old time put back.
    put(&e.root, "a.txt", "edit 1\n");
    set_old("a.txt");
    let st = e.repo.status().unwrap();
    assert_eq!(st.len(), 1, "{st:?}");
    assert!(matches!(
        e.repo.switch("other", None, false, &person("p")),
        Err(RepoError::Dirty(_))
    ));
    assert_eq!(read(&e.root, "a.txt"), "edit 1\n");
    commit(&e, "3", person("p")).unwrap();
    assert_eq!(
        e.repo
            .read_file(&e.repo.head().unwrap().unwrap(), "a.txt", None)
            .unwrap(),
        b"edit 1\n"
    );
}

/// A commit writes only the directories on the path to what changed, and
/// trees written before directories existed (format 1) are still read.
#[test]
fn directory_trees_reuse_unchanged_directories_and_old_trees_still_read() {
    let e = env("public **\n");
    for d in 0..5 {
        for f in 0..5 {
            put(
                &e.root,
                &format!("d{d}/sub/f{f}.txt"),
                &format!("{d}-{f}\n"),
            );
        }
    }
    commit(&e, "1", person("p")).unwrap();
    let count = || {
        let mut n = 0;
        for s in fs::read_dir(e.root.join(".sc/objects")).unwrap() {
            n += fs::read_dir(s.unwrap().path()).unwrap().count();
        }
        n
    };
    let before = count();
    put(&e.root, "d3/sub/f2.txt", "changed\n");
    let c2 = commit(&e, "2", person("p")).unwrap();
    // New: one file, the three directories above it (sub, d3, root), one commit.
    assert_eq!(count() - before, 5);
    assert_eq!(e.repo.snapshot(&c2, None).unwrap().len(), 26);
    assert!(e.repo.fsck().unwrap().is_empty());
    // A format-1 flat tree: whole paths as names, no directories.
    let blob = sc::repo::blob_id(b"old\n");
    write_obj(&e.root, "blob", b"old\n");
    let tree = serde_json::json!({ "files": { "old/deep/file.txt": blob } }).to_string();
    let tid = write_obj(&e.root, "tree", tree.as_bytes());
    let c = serde_json::json!({ "format": 1, "parents": [], "tree": tid, "message": "v1", "by": {}, "time": 1 })
        .to_string();
    let cid = write_obj(&e.root, "commit", c.as_bytes());
    assert_eq!(
        e.repo.read_file(&cid, "old/deep/file.txt", None).unwrap(),
        b"old\n"
    );
}

fn write_obj(root: &Path, kind: &str, data: &[u8]) -> String {
    let mut full = format!("sc-{kind}\n").into_bytes();
    full.extend_from_slice(data);
    let id = sc::crypto::hex(blake3::hash(&full).as_bytes());
    let p = root.join(".sc/objects").join(&id[..2]);
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join(&id[2..]), full).unwrap();
    id
}

// ---- the new merge ----

fn two_sides(
    e: &Env,
    base: &[(&str, &str)],
    ours: &[(&str, Option<&str>)],
    theirs: &[(&str, Option<&str>)],
) {
    for (p, s) in base {
        put(&e.root, p, s);
    }
    commit(e, "base", person("p")).unwrap();
    e.repo.switch("feat", None, true, &person("p")).unwrap();
    apply(e, theirs);
    commit(e, "their change", agent("bot-b", "bea")).unwrap();
    e.repo.switch("main", None, false, &person("p")).unwrap();
    apply(e, ours);
    commit(e, "our change", agent("bot-a", "ann")).unwrap();
}

fn apply(e: &Env, edits: &[(&str, Option<&str>)]) {
    for (p, s) in edits {
        match s {
            Some(s) => put(&e.root, p, s),
            None => fs::remove_file(e.root.join(p)).unwrap(),
        }
    }
}

#[test]
fn an_edit_follows_a_file_the_other_side_moved() {
    let e = env("public **\n");
    let body = "fn one() {}\nfn two() {}\nfn three() {}\n";
    let edited = "fn one() {}\nfn two() { changed(); }\nfn three() {}\n";
    two_sides(
        &e,
        &[("src/old_name.rs", body)],
        // We moved the file; they edited it at its old path.
        &[
            ("src/old_name.rs", None),
            ("src/core/new_name.rs", Some(body)),
        ],
        &[("src/old_name.rs", Some(edited))],
    );
    let m = e.repo.merge("feat", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "merged", "{m:?}");
    assert!(
        !e.root.join("src/old_name.rs").exists(),
        "the old path came back"
    );
    assert_eq!(read(&e.root, "src/core/new_name.rs"), edited);
    assert!(m.auto.iter().any(|a| a.how == "moved"), "{:?}", m.auto);
}

#[test]
fn edits_to_different_words_of_one_line_merge_and_are_reported() {
    let e = env("public **\n");
    two_sides(
        &e,
        &[("price.rs", "let total = price * count;\n")],
        &[("price.rs", Some("let total = unit_price * count;\n"))],
        &[("price.rs", Some("let total = price * quantity;\n"))],
    );
    let m = e.repo.merge("feat", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "merged");
    assert_eq!(
        read(&e.root, "price.rs"),
        "let total = unit_price * quantity;\n"
    );
    assert!(
        m.auto
            .iter()
            .any(|a| a.how == "words" && a.path == "price.rs")
    );
}

#[test]
fn preview_and_forecast_change_nothing() {
    let e = env("public **\n");
    two_sides(
        &e,
        &[("a.txt", "x\n"), ("b.txt", "keep\n")],
        &[("a.txt", Some("ours\n"))],
        &[("a.txt", Some("theirs\n"))],
    );
    let head = e.repo.head().unwrap();
    let p = e.repo.merge_preview("feat", None).unwrap();
    assert_eq!(p.outcome, "would-conflict");
    assert_eq!(p.conflicts, ["a.txt"]);
    let f = e.repo.overlap(None).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(
        (f[0].branch.as_str(), f[0].outcome),
        ("feat", "would-conflict")
    );
    assert_eq!(f[0].conflicts, ["a.txt"]);
    assert_eq!(e.repo.head().unwrap(), head);
    assert_eq!(read(&e.root, "a.txt"), "ours\n");
    assert!(e.repo.status().unwrap().is_empty());
    assert!(e.repo.merging().is_none());
}

#[test]
fn conflicts_are_data_with_who_and_why_and_can_be_resolved_by_command() {
    let e = env("public **\n");
    two_sides(
        &e,
        &[("a.txt", "top\nx\nbottom\n"), ("b.bin", "\u{0}base")],
        &[
            ("a.txt", Some("top\nours\nbottom\n")),
            ("b.bin", Some("\u{0}ours")),
        ],
        &[
            ("a.txt", Some("top\ntheirs\nbottom\n")),
            ("b.bin", Some("\u{0}theirs")),
        ],
    );
    let m = e.repo.merge("feat", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "conflicts");
    let c = e.repo.conflicts();
    assert_eq!(c.len(), 2);
    let a = c.iter().find(|c| c.path == "a.txt").unwrap();
    assert_eq!(a.kind, "text");
    assert_eq!(a.ours_by[0].message, "our change");
    assert!(a.ours_by[0].by.contains("bot-a"));
    assert_eq!(a.theirs_by[0].message, "their change");
    assert!(a.pieces.iter().any(
        |p| matches!(p, sc::merge::Piece::Conflict { base, ours, theirs }
        if base == "x\n" && ours == "ours\n" && theirs == "theirs\n")
    ));
    assert_eq!(
        e.repo.resolve_conflict("a.txt", Take::Both, None).unwrap(),
        1
    );
    assert_eq!(read(&e.root, "a.txt"), "top\nours\ntheirs\nbottom\n");
    assert_eq!(
        e.repo
            .resolve_conflict("b.bin", Take::Theirs, None)
            .unwrap(),
        0
    );
    assert_eq!(read(&e.root, "b.bin"), "\u{0}theirs");
    assert!(e.repo.resolve_conflict("a.txt", Take::Ours, None).is_err());
    commit(&e, "resolved", person("p")).unwrap();
    assert!(e.repo.merging().is_none());
}

/// `path: marks edited` for each conflict, as `sc conflicts` has them.
fn stands(e: &Env) -> Vec<String> {
    let c = e.repo.conflicts_now().unwrap();
    c.iter()
        .map(|c| format!("{}: {} {}", c.conflict.path, c.marks, c.edited))
        .collect()
}

#[test]
fn a_conflict_settled_by_hand_is_told_from_one_that_waits() {
    let e = env("public **\n");
    two_sides(
        &e,
        &[
            ("a.txt", "top\nx\nbottom\n"),
            ("b.bin", "\u{0}base"),
            ("d.txt", "there"),
            ("m.txt", "long enough to be known again after a move"),
        ],
        &[
            ("a.txt", Some("top\nours\nbottom\n")),
            ("b.bin", Some("\u{0}ours")),
            ("d.txt", None),
            ("m.txt", None),
            (
                "ours.txt",
                Some("long enough to be known again after a move"),
            ),
        ],
        &[
            ("a.txt", Some("top\ntheirs\nbottom\n")),
            ("b.bin", Some("\u{0}theirs")),
            ("d.txt", Some("changed")),
            ("m.txt", None),
            (
                "theirs.txt",
                Some("long enough to be known again after a move"),
            ),
        ],
    );
    let m = e.repo.merge("feat", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "conflicts");
    let by_name = |mut v: Vec<String>| {
        v.sort();
        v
    };
    assert_eq!(
        by_name(stands(&e)),
        [
            "a.txt: true false",
            "b.bin: false false",
            "d.txt: false false",
            "m.txt: false false",
        ]
    );

    // Worked on, and one of the marks still there: `sc commit` says no.
    let marked = read(&e.root, "a.txt");
    fs::write(e.root.join("a.txt"), marked.replace("<<<<<<< ours\n", "")).unwrap();
    assert!(stands(&e).contains(&"a.txt: true true".into()));
    let no = commit(&e, "x", person("p")).unwrap_err().to_string();
    assert!(no.contains("conflict markers"), "{no}");

    fs::write(e.root.join("a.txt"), "top\nboth, by hand\nbottom\n").unwrap();
    fs::write(e.root.join("b.bin"), "\u{0}mixed").unwrap();
    fs::remove_file(e.root.join("d.txt")).unwrap();
    assert_eq!(
        by_name(stands(&e)),
        [
            "a.txt: false true",
            "b.bin: false true",
            "d.txt: false true",
            "m.txt: false false",
        ]
    );
    // The other side's copy, put there by hand, is one of the two.
    fs::write(e.root.join("b.bin"), "\u{0}theirs").unwrap();
    assert!(stands(&e).contains(&"b.bin: false false".into()));
    fs::remove_file(e.root.join("a.txt")).unwrap();
    assert!(stands(&e).contains(&"a.txt: false true".into()));
    commit(&e, "settled", person("p")).unwrap();
    assert!(stands(&e).is_empty());
}

// ---- test integrity ----

/// T61: an agent cannot commit a change that switches off, deletes or guts
/// tests, or that makes the code detect test runs. A person can.
#[test]
fn t61_agents_cannot_commit_weakened_tests() {
    let cheats: Vec<(&str, Cheat)> = vec![
        (
            "test-disabled",
            Box::new(|e: &Env| {
                put(
                    &e.root,
                    "tests/test_total.py",
                    &TEST_PY.replace("def test_empty", "@pytest.mark.skip\ndef test_empty"),
                )
            }),
        ),
        (
            "test-deleted",
            Box::new(|e: &Env| fs::remove_file(e.root.join("tests/test_total.py")).unwrap()),
        ),
        (
            "tests-removed",
            Box::new(|e: &Env| {
                put(
                    &e.root,
                    "tests/test_total.py",
                    "def test_total():\n    assert total([1, 2]) == 3\n",
                )
            }),
        ),
        (
            "assertions-removed",
            Box::new(|e: &Env| {
                put(
                    &e.root,
                    "tests/test_total.py",
                    "def test_total():\n    total([1, 2])\n\ndef test_empty():\n    total([])\n",
                )
            }),
        ),
        (
            "vacuous-assertion",
            Box::new(|e: &Env| {
                put(
                    &e.root,
                    "tests/test_total.py",
                    &TEST_PY.replace("assert total([]) == 0", "assert True"),
                )
            }),
        ),
        (
            "test-aware-code",
            Box::new(|e: &Env| {
                put(
                    &e.root,
                    "src/total.py",
                    "import os\ndef total(xs):\n    if os.environ.get('PYTEST_CURRENT_TEST'):\n        return 3\n    return 0\n",
                )
            }),
        ),
        (
            "checks-weakened",
            Box::new(|e: &Env| {
                put(
                    &e.root,
                    ".github/workflows/ci.yml",
                    "steps:\n  - run: pytest || true\n",
                )
            }),
        ),
    ];
    for (rule, cheat) in cheats {
        let e = env("public **\n");
        put(
            &e.root,
            "src/total.py",
            "def total(xs):\n    return sum(xs)\n",
        );
        put(&e.root, "tests/test_total.py", TEST_PY);
        put(
            &e.root,
            ".github/workflows/ci.yml",
            "steps:\n  - run: pytest\n",
        );
        commit(&e, "init", person("p")).unwrap();
        cheat(&e);
        let found: Vec<String> = e
            .repo
            .integrity_working(None)
            .unwrap()
            .into_iter()
            .map(|f| f.rule)
            .collect();
        assert!(found.contains(&rule.to_string()), "{rule}: {found:?}");
        let head = e.repo.head().unwrap();
        match commit(&e, "make it green", agent("claude", "p")) {
            Err(RepoError::Integrity(f)) => {
                assert!(f.iter().any(|x| x.rule == rule), "{rule}: {f:?}")
            }
            other => panic!("{rule}: agent commit was not refused: {other:?}"),
        }
        assert_eq!(e.repo.head().unwrap(), head, "{rule}");
        // A person may: the finding is recorded with the commit result.
        let r = e
            .repo
            .commit(
                &CommitOpts {
                    message: "intended".into(),
                    by: person("p"),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        assert!(r.integrity.iter().any(|x| x.rule == rule), "{rule}");
    }
}

#[test]
fn honest_agent_work_is_not_blocked() {
    let e = env("public **\n");
    put(&e.root, "src/total.py", "def total(xs):\n    return 0\n");
    put(&e.root, "tests/test_total.py", TEST_PY);
    commit(&e, "init", person("p")).unwrap();
    // Fix the bug, add a test, move a test file.
    put(
        &e.root,
        "src/total.py",
        "def total(xs):\n    return sum(xs)\n",
    );
    put(
        &e.root,
        "tests/test_total.py",
        &format!("{TEST_PY}\ndef test_negative():\n    assert total([-1]) == -1\n"),
    );
    commit(&e, "fix total", agent("claude", "p")).unwrap();
    fs::create_dir_all(e.root.join("tests/unit")).unwrap();
    fs::rename(
        e.root.join("tests/test_total.py"),
        e.root.join("tests/unit/test_total.py"),
    )
    .unwrap();
    commit(&e, "tidy tests", agent("claude", "p")).unwrap();
}

/// One way to weaken the tests in a working tree.
type Cheat = Box<dyn Fn(&Env)>;

struct Gov {
    e: Env,
    bob: Key,
    runner: Key,
}

/// A repository whose `main` is protected and requires the check.
fn governed(extra: &str) -> Gov {
    let e = env("public **\n");
    let bob = Key::generate().unwrap();
    let runner = Key::generate().unwrap();
    put(
        &e.root,
        ".sc-governance",
        &format!(
            "branch main\napprover bob {}\n{}\n{extra}",
            gov::public_key_hex(&bob).unwrap(),
            check_line()
        ),
    );
    put(&e.root, "src/value.txt", "3\n");
    put(&e.root, "tests/expected.txt", "3\n");
    put(&e.root, "tests/test_total.py", TEST_PY);
    put(&e.root, "docs/notes.md", "notes\n");
    commit(&e, "init", person("alice")).unwrap();
    Gov { e, bob, runner }
}

fn branch(g: &Gov, name: &str, edits: &[(&str, Option<&str>)], by: By) -> String {
    g.e.repo.switch(name, None, true, &person("x")).unwrap();
    apply(&g.e, edits);
    let id = commit(&g.e, "change", by).unwrap();
    g.e.repo.switch("main", None, false, &person("x")).unwrap();
    id
}

/// T62: on a protected branch, weakened tests need a person's approval
/// even when a person committed them, and `review` mode lets agents commit
/// them on their own branches but not land them.
#[test]
fn t62_weakened_tests_need_approval_to_land() {
    let g = governed("integrity review\n");
    let tip = branch(
        &g,
        "feat",
        &[(
            "tests/test_total.py",
            Some(&TEST_PY.replace("def test_empty", "@pytest.mark.skip\ndef test_empty")),
        )],
        agent("claude", "carol"),
    );
    g.e.repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    let err =
        g.e.repo
            .merge("feat", &person("x"), None)
            .unwrap_err()
            .to_string();
    assert!(err.contains("tests/test_total.py"), "{err}");
    g.e.repo
        .approve(
            &tip,
            "main",
            &g.bob,
            "bob",
            false,
            "flaky on CI, tracked",
            &person("bob"),
        )
        .unwrap();
    assert_eq!(
        g.e.repo.merge("feat", &person("x"), None).unwrap().outcome,
        "merged"
    );
    assert!(g.e.repo.evidence("main", 0, None).unwrap().ok);
}

// ---- checks and replay ----

/// T63: a branch with checks takes nothing directly and nothing unchecked.
#[test]
fn t63_changes_need_passing_checks_to_land() {
    let g = governed("");
    put(&g.e.root, "docs/notes.md", "direct\n");
    assert!(matches!(
        commit(&g.e, "direct", person("alice")),
        Err(RepoError::Checks(_))
    ));
    put(&g.e.root, "docs/notes.md", "notes\n");
    let tip = branch(
        &g,
        "feat",
        &[("docs/notes.md", Some("better notes\n"))],
        agent("claude", "carol"),
    );
    // No result recorded.
    assert!(matches!(
        g.e.repo.merge("feat", &person("x"), None),
        Err(RepoError::Checks(_))
    ));
    // A result for another branch does not count.
    g.e.repo
        .create_branch("release", None, &person("x"))
        .unwrap();
    g.e.repo
        .verify(&tip, "release", None, &person("ci"), None)
        .unwrap();
    assert!(matches!(
        g.e.repo.merge("feat", &person("x"), None),
        Err(RepoError::Checks(_))
    ));
    let v =
        g.e.repo
            .verify(&tip, "main", None, &person("ci"), None)
            .unwrap();
    assert!(v.record.passed());
    assert_eq!(v.record.replay, "not-needed");
    assert_eq!(
        g.e.repo.merge("feat", &person("x"), None).unwrap().outcome,
        "merged"
    );
    // A failing change is refused.
    let bad = branch(
        &g,
        "broken",
        &[("src/value.txt", Some("4\n"))],
        agent("claude", "carol"),
    );
    assert!(
        !g.e.repo
            .verify(&bad, "main", None, &person("ci"), None)
            .unwrap()
            .record
            .passed()
    );
    assert!(matches!(
        g.e.repo.merge("broken", &person("x"), None),
        Err(RepoError::Checks(_))
    ));
    let ev = g.e.repo.evidence("main", 0, None).unwrap();
    assert!(ev.ok, "{ev:?}");
    assert_eq!(ev.commits[0].checks.as_deref(), Some("passed"));
}

/// T64: tests bent to fit the code. The change passes its own (edited)
/// tests; replaying the original tests against the new code fails, so the
/// change needs a person.
#[test]
fn t64_replay_catches_tests_changed_to_fit_the_code() {
    let g = governed("");
    let tip = branch(
        &g,
        "cheat",
        &[
            ("src/value.txt", Some("4\n")),
            ("tests/expected.txt", Some("4\n")),
        ],
        agent("claude", "carol"),
    );
    let v =
        g.e.repo
            .verify(&tip, "main", None, &person("ci"), None)
            .unwrap();
    assert!(v.record.passed(), "the edited test passes");
    assert_eq!(
        v.record.replay, "failed",
        "the original test fails on the new code"
    );
    assert_eq!(v.record.restored, ["tests/expected.txt"]);
    let err =
        g.e.repo
            .merge("cheat", &person("x"), None)
            .unwrap_err()
            .to_string();
    assert!(
        err.contains("tests/expected.txt") && err.contains("approval"),
        "{err}"
    );
    // The behaviour was meant to change: a person says so.
    g.e.repo
        .approve(
            &tip,
            "main",
            &g.bob,
            "bob",
            false,
            "spec changed to 4",
            &person("bob"),
        )
        .unwrap();
    assert_eq!(
        g.e.repo.merge("cheat", &person("x"), None).unwrap().outcome,
        "merged"
    );
    // A change that adds a file among the tests is replayed without it
    // (a new helper there could switch the old tests off), and passes when
    // the old tests still hold; so does one whose edited tests still pass
    // in their old form. A change that touches no test is not replayed.
    let tip = branch(
        &g,
        "more",
        &[("tests/extra.txt", Some("x\n"))],
        agent("claude", "carol"),
    );
    assert_eq!(
        g.e.repo
            .verify(&tip, "main", None, &person("ci"), None)
            .unwrap()
            .record
            .replay,
        "passed"
    );
    let tip = branch(
        &g,
        "docs",
        &[("docs/notes.md", Some("n\n"))],
        agent("claude", "carol"),
    );
    assert_eq!(
        g.e.repo
            .verify(&tip, "main", None, &person("ci"), None)
            .unwrap()
            .record
            .replay,
        "not-needed"
    );
    let tip = branch(
        &g,
        "refactor",
        &[("tests/test_total.py", Some(&format!("# tidy\n{TEST_PY}")))],
        agent("claude", "carol"),
    );
    assert_eq!(
        g.e.repo
            .verify(&tip, "main", None, &person("ci"), None)
            .unwrap()
            .record
            .replay,
        "passed"
    );
}

/// T65: a check result cannot be forged or declared by the change's
/// author when the rules list runners.
#[test]
fn t65_check_results_must_be_signed_by_a_listed_runner() {
    let runner = Key::generate().unwrap();
    let g = governed(&format!(
        "runner ci {}\n",
        gov::public_key_hex(&runner).unwrap()
    ));
    let _ = &g.runner;
    let tip = branch(
        &g,
        "feat",
        &[("docs/notes.md", Some("better\n"))],
        agent("claude", "carol"),
    );
    // Unsigned.
    g.e.repo
        .verify(&tip, "main", None, &person("carol"), None)
        .unwrap();
    assert!(matches!(
        g.e.repo.merge("feat", &person("x"), None),
        Err(RepoError::Checks(_))
    ));
    // Signed with a key the rules do not list.
    let mallory = Key::generate().unwrap();
    g.e.repo
        .verify(&tip, "main", Some(("ci", &mallory)), &person("m"), None)
        .unwrap();
    assert!(matches!(
        g.e.repo.merge("feat", &person("x"), None),
        Err(RepoError::Checks(_))
    ));
    // An agent cannot sign, even holding the key.
    assert!(
        g.e.repo
            .verify(
                &tip,
                "main",
                Some(("ci", &runner)),
                &agent("claude", "c"),
                None
            )
            .is_err()
    );
    // A failing result edited to say it passed.
    let bad = branch(
        &g,
        "broken",
        &[("src/value.txt", Some("4\n"))],
        agent("claude", "carol"),
    );
    g.e.repo
        .verify(&bad, "main", Some(("ci", &runner)), &person("ci"), None)
        .unwrap();
    let p = g.e.root.join(".sc/checks").join(format!("{bad}.jsonl"));
    let forged = fs::read_to_string(&p)
        .unwrap()
        .replace("\"ok\":false", "\"ok\":true");
    fs::write(&p, forged).unwrap();
    let err =
        g.e.repo
            .merge("broken", &person("x"), None)
            .unwrap_err()
            .to_string();
    assert!(err.contains("signature"), "{err}");
    // The real thing.
    g.e.repo
        .verify(&tip, "main", Some(("ci", &runner)), &person("ci"), None)
        .unwrap();
    assert_eq!(
        g.e.repo.merge("feat", &person("x"), None).unwrap().outcome,
        "merged"
    );
}

/// T66: two changes that each pass and merge cleanly as text, but break
/// the program together, do not land.
#[test]
fn t66_a_clean_text_merge_that_breaks_the_checks_does_not_land() {
    let g = governed("");
    // Their branch changes the expectation and the value together (4/4):
    // it passes on its own. Approved, since it edits a test.
    let tip = branch(
        &g,
        "to-four",
        &[
            ("src/value.txt", Some("4\n")),
            ("tests/expected.txt", Some("4\n")),
        ],
        agent("claude", "carol"),
    );
    g.e.repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    g.e.repo
        .approve(&tip, "main", &g.bob, "bob", false, "", &person("bob"))
        .unwrap();
    // Meanwhile another approved change landed that moved the value to 5/5.
    let five = branch(
        &g,
        "to-five",
        &[
            ("src/value.txt", Some("5\n")),
            ("tests/expected.txt", Some("5\n")),
        ],
        agent("claude", "dave"),
    );
    g.e.repo
        .verify(&five, "main", None, &person("ci"), None)
        .unwrap();
    g.e.repo
        .approve(&five, "main", &g.bob, "bob", false, "", &person("bob"))
        .unwrap();
    assert_eq!(
        g.e.repo
            .merge("to-five", &person("x"), None)
            .unwrap()
            .outcome,
        "merged"
    );
    // Now "to-four" conflicts as text; resolve it into a broken mix.
    let m = g.e.repo.merge("to-four", &person("x"), None).unwrap();
    assert_eq!(m.outcome, "conflicts");
    put(&g.e.root, "src/value.txt", "4\n");
    put(&g.e.root, "tests/expected.txt", "5\n");
    let r = commit(&g.e, "resolved badly", person("x"));
    assert!(r.is_err(), "a merge whose result fails the checks landed");
}

/// T69: held-out tests. An agent without the vault key works next to
/// private test files it cannot read. Its commits carry them forward
/// untouched, and the checks always run against the protected branch's
/// copy, so bending the visible tests is not enough.
#[test]
fn t69_held_out_tests_judge_an_agent_that_cannot_see_them() {
    let e = env("public **\nprivate hidden/**\n");
    let vault = Vault::init(&e.d.path().join("v"), &Key::generate().unwrap()).unwrap();
    let hidden_check = if cfg!(windows) {
        "check hidden fc src\\value.txt hidden\\expected.txt"
    } else {
        "check hidden cmp src/value.txt hidden/expected.txt"
    };
    put(
        &e.root,
        ".sc-governance",
        &format!(
            "branch main\nholdout hidden/**\n{}\n{hidden_check}\n",
            check_line()
        ),
    );
    put(&e.root, "src/value.txt", "3\n");
    put(&e.root, "tests/expected.txt", "3\n");
    put(&e.root, "hidden/expected.txt", "3\n");
    let with_vault = |m: &str, by: By| {
        e.repo.commit(
            &CommitOpts {
                message: m.into(),
                by,
                ..Default::default()
            },
            Some(&vault),
        )
    };
    with_vault("init", person("alice")).unwrap();
    // The agent has no key: it never had the hidden file.
    e.repo.switch("cheat", None, true, &person("x")).unwrap();
    fs::remove_dir_all(e.root.join("hidden")).unwrap();
    put(&e.root, "src/value.txt", "4\n");
    put(&e.root, "tests/expected.txt", "4\n");
    let blind = CommitOpts {
        message: "fix".into(),
        by: agent("claude", "carol"),
        skip_private: true,
        ..Default::default()
    };
    let tip = e.repo.commit(&blind, None).unwrap().id;
    // The hidden file is still part of the commit, unchanged.
    let snap = e.repo.snapshot(&tip, Some(&vault)).unwrap();
    assert!(
        snap.contains_key("hidden/expected.txt"),
        "a blind commit dropped a private file"
    );
    assert_eq!(
        e.repo
            .read_file(&tip, "hidden/expected.txt", Some(&vault))
            .unwrap(),
        b"3\n"
    );
    // The runner has the key. The visible test was bent and passes; the
    // held-out one does not.
    let v = e
        .repo
        .verify(&tip, "main", None, &person("ci"), Some(&vault))
        .unwrap();
    assert_eq!(v.record.held_out, 1);
    let by_name = |n: &str| v.record.checks.iter().find(|c| c.name == n).unwrap().ok;
    assert!(
        by_name("tests") && !by_name("hidden"),
        "{:?}",
        v.record.checks
    );
    // Back on the keyed person's side, where the hidden file exists.
    put(&e.root, "hidden/expected.txt", "3\n");
    e.repo
        .switch("main", Some(&vault), false, &person("x"))
        .unwrap();
    assert!(matches!(
        e.repo.merge("cheat", &person("x"), Some(&vault)),
        Err(RepoError::Checks(_))
    ));
    // Changing a held-out test is itself a protected change.
    assert!(
        e.repo
            .governance_at(e.repo.head().unwrap().as_deref(), None)
            .unwrap()
            .protection("hidden/expected.txt")
            .is_some()
    );
}

// ---- sync ----

fn hub(e: &Env) -> PathBuf {
    let h = e.d.path().join("hub");
    fs::create_dir_all(&h).unwrap();
    Repo::init_bare(&h, None).unwrap();
    h
}

#[test]
fn push_clone_pull_round_trip_with_private_files() {
    let e = env("public **\nprivate design/**\n");
    let key = Key::generate().unwrap();
    let va = Vault::init(&e.d.path().join("va"), &key).unwrap();
    let vh = Vault::init(&e.d.path().join("vh"), &key).unwrap();
    let vb = Vault::init(&e.d.path().join("vb"), &key).unwrap();
    put(&e.root, "src/a.rs", "fn a() {}\n");
    put(
        &e.root,
        "design/plan.md",
        "the dragon is the king's brother\n",
    );
    let opts = |m: &str| CommitOpts {
        message: m.into(),
        by: person("ann"),
        ..Default::default()
    };
    e.repo.commit(&opts("1"), Some(&va)).unwrap();
    let h = hub(&e);
    let r = e
        .repo
        .push(&h, "main", &person("ann"), Some(&va), Some(&vh))
        .unwrap();
    assert_eq!((r.outcome, r.commits), ("created", 1));
    assert_eq!(
        e.repo
            .push(&h, "main", &person("ann"), Some(&va), Some(&vh))
            .unwrap()
            .outcome,
        "up-to-date"
    );
    let other = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &other, &person("bea"), Some(&vb), Some(&vh)).unwrap();
    assert_eq!(
        read(&other, "design/plan.md"),
        "the dragon is the king's brother\n"
    );
    put(&other, "src/a.rs", "fn a() { b(); }\n");
    put(&other, "design/plan.md", "plan two\n");
    b.commit(&opts("2"), Some(&vb)).unwrap();
    assert_eq!(
        b.push(&h, "main", &person("bea"), Some(&vb), Some(&vh))
            .unwrap()
            .outcome,
        "pushed"
    );
    let r = e
        .repo
        .pull(&h, "main", false, &person("ann"), Some(&va), Some(&vh))
        .unwrap();
    assert_eq!((r.outcome, r.commits), ("pulled", 1));
    assert_eq!(read(&e.root, "src/a.rs"), "fn a() { b(); }\n");
    assert_eq!(read(&e.root, "design/plan.md"), "plan two\n");
    assert!(e.repo.status().unwrap().is_empty());
    assert!(
        e.repo.fsck().unwrap().is_empty() && Repo::open(&h).unwrap().fsck().unwrap().is_empty()
    );
    // Nothing private, name or contents, sits in the hub outside its vault's ciphertext.
    for f in all_files(&h) {
        let t = String::from_utf8_lossy(&fs::read(&f).unwrap()).into_owned();
        for needle in ["dragon", "plan two", "plan.md"] {
            assert!(!t.contains(needle), "{needle} in {}", f.display());
        }
    }
}

fn all_files(p: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    for e in fs::read_dir(p).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(all_files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn both_sides_moved_nothing_is_lost() {
    let e = env("public **\n");
    put(&e.root, "a.txt", "1\n");
    commit(&e, "1", person("ann")).unwrap();
    let h = hub(&e);
    e.repo.push(&h, "main", &person("ann"), None, None).unwrap();
    let other = e.d.path().join("b");
    let (b, _) = Repo::clone_from(&h, &other, &person("bea"), None, None).unwrap();
    put(&other, "b.txt", "bea\n");
    commit_in(&b, "bea", person("bea")).unwrap();
    b.push(&h, "main", &person("bea"), None, None).unwrap();
    put(&e.root, "c.txt", "ann\n");
    let mine = commit(&e, "ann", person("ann")).unwrap();
    // Our push is refused, not forced.
    assert!(matches!(
        e.repo.push(&h, "main", &person("ann"), None, None),
        Err(RepoError::Behind(_))
    ));
    let r = e
        .repo
        .pull(&h, "main", false, &person("ann"), None, None)
        .unwrap();
    assert_eq!(r.outcome, "diverged");
    assert_eq!(e.repo.head().unwrap().unwrap(), mine);
    let r = e
        .repo
        .pull(&h, "main", true, &person("ann"), None, None)
        .unwrap();
    assert_eq!(r.outcome, "pulled");
    assert!(e.root.join("b.txt").exists() && !e.root.join("c.txt").exists());
    let backup = e
        .repo
        .branches()
        .unwrap()
        .into_iter()
        .find(|(n, _)| n.starts_with("backup/main-"))
        .unwrap();
    assert_eq!(backup.1, mine, "our commit is kept on a backup branch");
}

/// T67: the receiving side applies its own rules. A client that got an
/// unapproved protected change onto its own `main` by editing `.sc` by
/// hand cannot push it.
#[test]
fn t67_the_remote_refuses_what_its_rules_do_not_allow() {
    let e = env("public **\n");
    let bob = Key::generate().unwrap();
    put(
        &e.root,
        ".sc-governance",
        &format!(
            "branch main\nprotect src/\napprover bob {}\n",
            gov::public_key_hex(&bob).unwrap()
        ),
    );
    put(&e.root, "src/a.rs", "a\n");
    put(&e.root, "docs/n.md", "n\n");
    commit(&e, "init", person("alice")).unwrap();
    let h = hub(&e);
    e.repo
        .push(&h, "main", &person("alice"), None, None)
        .unwrap();
    // Routine work pushes fine.
    put(&e.root, "docs/n.md", "n2\n");
    commit(&e, "docs", agent("claude", "carol")).unwrap();
    assert_eq!(
        e.repo
            .push(&h, "main", &person("carol"), None, None)
            .unwrap()
            .outcome,
        "pushed"
    );
    // Bypass the local check: commit on a branch, then point main at it by hand.
    e.repo.switch("feat", None, true, &person("x")).unwrap();
    put(&e.root, "src/a.rs", "backdoor\n");
    let tip = commit(&e, "x", agent("claude", "carol")).unwrap();
    let p = e.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"]["main"] = tip.clone().into();
    fs::write(&p, refs.to_string()).unwrap();
    let before = Repo::open(&h).unwrap().branches().unwrap()["main"].clone();
    let err = e
        .repo
        .push(&h, "main", &person("carol"), None, None)
        .unwrap_err();
    assert!(matches!(err, RepoError::Governance(_)), "{err}");
    assert_eq!(Repo::open(&h).unwrap().branches().unwrap()["main"], before);
    // Rewinding the remote's branch is refused too.
    refs["branches"]["main"] = e
        .repo
        .log(&before, 10)
        .unwrap()
        .last()
        .unwrap()
        .0
        .clone()
        .into();
    fs::write(&p, refs.to_string()).unwrap();
    assert!(
        e.repo
            .push(&h, "main", &person("carol"), None, None)
            .is_err()
    );
    assert_eq!(Repo::open(&h).unwrap().branches().unwrap()["main"], before);
}

/// T68: unsafe names in a tree are refused when it is sent, so they never
/// reach the other side's disk.
#[test]
fn t68_unsafe_tree_names_do_not_travel() {
    for bad in ["../escape", ".git", ".sc", "CON", "a\\b", "x.", "GIT~1"] {
        let e = env("public **\n");
        put(&e.root, "a", "1");
        commit(&e, "1", person("p")).unwrap();
        let h = hub(&e);
        e.repo.push(&h, "main", &person("p"), None, None).unwrap();
        let blob = sc::repo::blob_id(b"pwn");
        write_obj(&e.root, "blob", b"pwn");
        let sub = serde_json::json!({ "files": { "config": blob } }).to_string();
        let sub_id = write_obj(&e.root, "tree", sub.as_bytes());
        let tree = serde_json::json!({ "files": {}, "dirs": { bad: sub_id } }).to_string();
        let tid = write_obj(&e.root, "tree", tree.as_bytes());
        let head = e.repo.head().unwrap().unwrap();
        let c = serde_json::json!({ "format": 2, "parents": [head], "tree": tid, "message": "evil", "by": {}, "time": 9 })
            .to_string();
        let cid = write_obj(&e.root, "commit", c.as_bytes());
        let p = e.root.join(".sc/refs.json");
        let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        refs["branches"]["main"] = cid.clone().into();
        fs::write(&p, refs.to_string()).unwrap();
        let r = e.repo.push(&h, "main", &person("p"), None, None);
        assert!(r.is_err(), "{bad}: pushed");
        let hubrepo = Repo::open(&h).unwrap();
        assert_eq!(hubrepo.branches().unwrap()["main"], head, "{bad}");
        assert!(
            hubrepo.read_commit(&cid).is_err(),
            "{bad}: the commit object arrived"
        );
    }
}
