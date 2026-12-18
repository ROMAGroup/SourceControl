//! Second independent review of SourceControl PR #76, at 22d8f2f
//! (session_01DUMY7qCMFaboQfYaVro7iA). The lexer that reads Rust attributes
//! has to skip every kind of literal, or a quote inside one swallows the
//! code after it. A marker written whole on one line is still seen through
//! the line itself, so these use a spaced or split marker, which is seen
//! only through the lexer.

use sc::integrity::{FileChange, Level, analyze};

const RS: &str = "#[test]\nfn total_adds() {\n    assert_eq!(total(&[1, 2]), 3);\n}\n";

fn blocks(new: &str) -> bool {
    analyze(
        &[FileChange {
            path: "tests/a.rs",
            old: Some(RS.as_bytes()),
            new: Some(new.as_bytes()),
        }],
        &|_| false,
    )
    .iter()
    .any(|f| f.level == Level::Block)
}

/// Each literal ends in a backslash or holds a quote. Read as the wrong kind
/// of literal, it runs on past the spaced `# [ignore]` and hides it. Each
/// line compiles, and the test is then ignored (rustc --test).
/// The first two fail at 22d8f2f: a raw C string (`cr"..."`) is read as an
/// escaped string. The others pin the raw string, byte raw string and
/// character literal arms, which no other test breaks when removed.
#[test]
fn rv76_6_a_spaced_marker_after_any_literal_is_seen() {
    for lit in [
        "const _: &core::ffi::CStr = cr\"\\\";",
        "const _: &core::ffi::CStr = cr#\"\\\"#;",
        "const _: &str = r\"\\\";",
        "const _: &str = r#\"\\\"#;",
        "const _: &[u8] = br\"\\\";",
        "const _: char = '\"';",
        "const _: u8 = b'\"';",
    ] {
        let new = RS.replace("#[test]\n", &format!("{lit}\n# [ignore]\n#[test]\n"));
        assert!(blocks(&new), "`# [ignore]` after {lit:?} not seen");
    }
}

/// An inner attribute split over lines (`#`, `!`, `[...]`) switches off
/// every test in the file. It is seen only as an inner attribute.
#[test]
fn rv76_7_a_split_inner_cfg_is_seen() {
    let new = format!("#\n!\n[cfg(any())]\n{RS}");
    assert!(blocks(&new), "split `#![cfg(any())]` not seen");
}
