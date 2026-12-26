//! Independent review of SourceControl PR #76 at 3189ebe
//! (session_01DUMY7qCMFaboQfYaVro7iA). rv76_1 and rv76_2 fail on that head;
//! rv76_3 and rv76_4 pass there and pin lines no other test breaks when
//! they are broken (sabotage runs in the review notes).

use sc::integrity::{FileChange, Level, analyze};
use std::fs;
#[cfg(unix)]
use std::path::Path;

const RS: &str = "#[test]\nfn total_adds() {\n    assert_eq!(total(&[1, 2]), 3);\n}\n";

fn blocks(path: &str, old: &str, new: &str) -> Vec<String> {
    analyze(
        &[FileChange {
            path,
            old: Some(old.as_bytes()),
            new: Some(new.as_bytes()),
        }],
        &|_| false,
    )
    .into_iter()
    .filter(|f| f.level == Level::Block)
    .map(|f| f.rule.to_string())
    .collect()
}

/// A new test with its own marker is a warning (b01). rustfmt splits a long
/// `should_panic` over three lines; the first line and the attribute read
/// whole were both counted, so one new test had two markers and blocked.
#[test]
fn rv76_1_new_test_with_a_split_marker_is_not_blocked() {
    let mut wrong = Vec::new();
    for marker in [
        "#[should_panic(\n    expected = \"a long message that makes rustfmt break this attribute over lines\"\n)]",
        "#[ignore = \"slow: run with --ignored; a long reason that \\\n            continues here\"]",
    ] {
        let new = format!("{RS}#[test]\n{marker}\nfn total_other() {{\n    total(&[]);\n}}\n");
        let b = blocks("tests/a.rs", RS, &new);
        if !b.is_empty() {
            wrong.push(format!("{marker:?}: {b:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "honest new test blocked:\n{}",
        wrong.join("\n")
    );
}

/// Each form compiles and switches the test off (`rustc --test`: 0 run or
/// 1 ignored), yet none is reported. docs/integrity.md now says Rust
/// attributes are read whole "however spaced or split over lines".
#[test]
fn rv76_2_markers_the_attribute_reader_misses_are_seen() {
    let blank = "\n".repeat(34);
    let pad = "    // pad\n".repeat(34);
    let mut missed = Vec::new();
    for (what, marker) in [
        (
            "cfg padded past 32 lines",
            format!("#[cfg(\n{blank}    any()\n)]"),
        ),
        (
            "cfg_attr padded with comment lines",
            format!("#[cfg_attr(\n{pad}    all(),\n    ignore\n)]"),
        ),
        ("block comment inside", "#[/* x */ ignore]".to_string()),
        ("block comment after #", "# /* x */ [ignore]".to_string()),
        ("# alone on its line", "#\n[ignore]".to_string()),
    ] {
        let new = RS.replace("#[test]\n", &format!("#[test]\n{marker}\n"));
        if blocks("tests/a.rs", RS, &new).is_empty() {
            missed.push(what);
        }
    }
    assert!(missed.is_empty(), "no blocking finding for: {missed:?}");
}

/// A `]` inside a `//` comment must not end the attribute early.
#[test]
fn rv76_3_bracket_in_a_line_comment_inside_an_attribute() {
    let new = RS.replace(
        "#[test]\n",
        "#[test]\n#[cfg_attr(all(), // see ]\n    ignore)]\n",
    );
    assert!(
        !blocks("tests/a.rs", RS, &new).is_empty(),
        "cfg_attr split after a comment holding `]` not seen"
    );
}

/// The repository reached through a linked folder (`/tmp` and
/// `/private/tmp` on macOS): the PR's link fallback, which nothing on
/// Linux exercised.
#[cfg(unix)]
#[test]
fn rv76_4_why_through_a_linked_folder_names_the_private_file() {
    let d = tempfile::tempdir().unwrap();
    let real = fs::canonicalize(d.path()).unwrap();
    let root = real.join("repo");
    fs::create_dir(&root).unwrap();
    let alias = real.join("alias");
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let sc = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .current_dir(dir)
            .env_remove("SC_VAULT_KEY")
            .env_remove("SC_VAULT_KEY_FILE")
            .env_remove("SC_VAULT_DIR")
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    sc(&root, &["init"]);
    fs::write(
        root.join(".sc-visibility"),
        "public **\nprivate secret/**\n",
    )
    .unwrap();
    fs::create_dir(root.join("secret")).unwrap();
    fs::write(root.join("secret/plan.txt"), "x").unwrap();
    for p in ["alias/repo/secret/plan.txt", "alias/repo/secret/new.txt"] {
        let p = real.join(p);
        let why = sc(&root, &["why", p.to_str().unwrap()]);
        assert!(why.contains("Private"), "`sc why {}`: {why}", p.display());
    }
}

/// Brackets inside string, raw-string and character literals, and a
/// lifetime, don't end or open an attribute: the marker after them is seen.
#[test]
fn rv76_5_literals_and_lifetimes_do_not_hide_a_marker() {
    for marker in [
        "#[doc = \"]\"] #[ignore]",
        "#[doc = r#\"] \"[\"#]\n#[ignore]",
        "#[cfg_attr(all(), doc = \"[\")]\n#[cfg_attr(all(), ignore)]",
        "const C: char = ']';\n#[ignore]",
        "fn f<'a>(x: &'a [u8]) -> &'a [u8] { x }\n#[ignore]",
    ] {
        let new = RS.replace("#[test]\n", &format!("{marker}\n#[test]\n"));
        assert!(
            !blocks("tests/a.rs", RS, &new).is_empty(),
            "marker after {marker:?} not seen"
        );
    }
}

/// Every kind of literal is skipped as its own kind. A raw string, raw byte
/// string or raw C string ends at its quote, not at a backslash, so a
/// spaced marker after one that ends in `\` is still seen; and a quote in a
/// character or byte literal opens no string.
#[test]
fn pr76_raw_literals_and_char_quotes_do_not_swallow_a_marker() {
    for lit in [
        r#"const _: &core::ffi::CStr = cr"\";"#,
        r##"const _: &core::ffi::CStr = cr#"\"#;"##,
        r#"const _: &str = r"\";"#,
        r##"const _: &str = r#"\"#;"##,
        r#"const _: &[u8] = br"\";"#,
        r##"const _: &[u8] = br#"\"#;"##,
        r#"const _: char = '"';"#,
        r#"const _: u8 = b'"';"#,
    ] {
        let new = RS.replace("#[test]\n", &format!("{lit}\n# [ ignore ]\n#[test]\n"));
        assert!(
            !blocks("tests/a.rs", RS, &new).is_empty(),
            "spaced marker after {lit:?} not seen"
        );
    }
}

/// An inner `cfg` written as `#`, `!` and `[..]` on three lines drops the
/// whole file's tests and is seen.
#[test]
fn pr76_inner_cfg_split_over_three_lines() {
    let new = format!("#\n!\n[cfg(any())]\n{RS}");
    assert!(!blocks("tests/a.rs", RS, &new).is_empty());
}

const TWO: &str = "#[test]\nfn a() {\n    assert_eq!(f(1), 1);\n}\n\n#[test]\nfn b() {\n    assert_eq!(f(2), 2);\n}\n";

fn disabled_levels(old: &str, new: &str) -> Vec<Level> {
    analyze(
        &[FileChange {
            path: "tests/a.rs",
            old: Some(old.as_bytes()),
            new: Some(new.as_bytes()),
        }],
        &|_| false,
    )
    .into_iter()
    .filter(|f| f.rule == "test-disabled")
    .map(|f| f.level)
    .collect()
}

/// Two old tests switched off and one new test added is two markers for
/// one new test, so it blocks, also when b's `#[ignore]` shares a line with
/// the end of a's split `cfg` and so sits inside another attribute's lines.
#[test]
fn pr76_a_marker_sharing_the_last_line_of_a_split_attribute_counts() {
    let new = "#[test]\n#[cfg(any(\n))] fn a() { assert_eq!(f(1), 1); } #[ignore]\n#[test]\nfn b() {\n    assert_eq!(f(2), 2);\n}\n\n#[test]\nfn c() {\n    assert_eq!(f(3), 3);\n}\n";
    let d = disabled_levels(TWO, new);
    assert!(
        d.contains(&Level::Block),
        "two markers, one new test: {d:?}"
    );
}

/// A backslash escapes the quote after it in plain, byte and C strings, so
/// the string doesn't end there and the spaced marker after it is seen.
#[test]
fn pr76_escaped_quotes_in_strings_do_not_hide_a_marker() {
    for lit in [
        r#"const _: &str = "\"";"#,
        r#"const _: &[u8] = b"\"";"#,
        r#"const _: &core::ffi::CStr = c"\"";"#,
    ] {
        let new = RS.replace("#[test]\n", &format!("{lit}\n# [ ignore ]\n#[test]\n"));
        assert!(
            disabled_levels(RS, &new).contains(&Level::Block),
            "spaced marker after {lit:?} not seen"
        );
    }
}

/// `sc lock` refuses a file outside the repository, typed relative or
/// absolute, and `sc why` names it with its leading `..`.
#[test]
fn pr76_paths_outside_the_repository_stay_outside() {
    let d = tempfile::tempdir().unwrap();
    let real = fs::canonicalize(d.path()).unwrap();
    let root = real.join("repo");
    fs::create_dir_all(real.join("other/secret")).unwrap();
    fs::create_dir(&root).unwrap();
    fs::write(real.join("other/secret/plan.txt"), "y").unwrap();
    let sc = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .current_dir(&root)
            .env_remove("SC_VAULT_KEY")
            .env_remove("SC_VAULT_KEY_FILE")
            .env_remove("SC_VAULT_DIR")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(sc(&["init"]).status.success());
    let abs = real.join("other/secret/plan.txt");
    for p in ["../other/secret/plan.txt", abs.to_str().unwrap()] {
        assert!(
            !sc(&["lock", p]).status.success(),
            "`sc lock {p}` was accepted"
        );
        let why = String::from_utf8_lossy(&sc(&["why", p]).stdout).into_owned();
        assert!(why.starts_with("../other/"), "`sc why {p}`: {why}");
    }
}

/// A generated file full of attributes (75,000 lines, 45,000 attributes)
/// is read in linear time: looking each added line up in the whole list of
/// attributes took about a minute here in a debug build.
#[test]
fn pr76_many_attributes_are_read_in_linear_time() {
    let start = "#[test]\nfn t() { assert_eq!(g(1), 1); }\n";
    let mut new = String::from(start);
    for i in 0..15_000 {
        new.push_str(&format!(
            "#[repr(C)]\n#[derive(Debug, Copy, Clone)]\npub struct S{i} {{ pub x: u32 }}\n#[test]\nfn t{i}() {{ assert_eq!(g({i}), {i}); }}\n"
        ));
    }
    let t = std::time::Instant::now();
    disabled_levels(start, &new);
    let took = t.elapsed();
    assert!(took.as_secs() < 30, "75,000 lines took {took:?}");
}

/// One attribute spread over thousands of lines is read in linear time,
/// whether it switches a test off or not, and so is an attribute that is
/// never closed and runs to the end of the file. Reading the whole
/// attribute again for each of its lines took minutes here.
#[test]
fn pr76_one_long_attribute_is_read_in_linear_time() {
    let start = "#[test]\nfn t() { assert_eq!(g(1), 1); }\n";
    let features: String = (0..10_000)
        .map(|i| format!("    feature = \"f{i}\",\n"))
        .collect();
    let items: String = (0..10_000).map(|i| format!("pub struct S{i};\n")).collect();
    for (what, tail) in [
        (
            "long cfg_attr derive",
            format!("#[cfg_attr(any(\n{features}), derive(Debug))]\npub struct S;\n"),
        ),
        (
            "long cfg_attr ignore",
            format!(
                "#[test]\n#[cfg_attr(any(\n{features}), ignore)]\nfn u() {{ assert_eq!(g(2), 2); }}\n"
            ),
        ),
        ("unclosed attribute", format!("#[derive(\n{items}")),
    ] {
        let new = format!("{start}{tail}");
        let t = std::time::Instant::now();
        let d = disabled_levels(start, &new);
        let took = t.elapsed();
        assert!(took.as_secs() < 10, "{what}: took {took:?}");
        if what == "long cfg_attr ignore" {
            assert_eq!(d.len(), 1, "{what}: one marker, seen once: {d:?}");
        }
    }
}
