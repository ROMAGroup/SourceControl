//! Fourth independent review of PR #68, at dc90729. Reviewer:
//! session_01DUMY7q9PfC95p9nKvGWuU8.
//!
//! dc90729 refuses any rule that holds NUL. Earlier regression tests for
//! the class reading (rt68_01c, rt68_05, rv68_01, rv2_68_01) all spell
//! their negated ranges from `\0`, so since dc90729 they pass because of
//! the NUL refusal, before the class is read: turning off case folding in
//! `class_reads` (rv68_01's fix) makes no test fail. These are the same
//! rules with each range starting at U+0001 instead, which leaves the same
//! characters a stored path can hold, so the class reading is what refuses
//! them again. Each must be refused (or protect a stored path).

use sc::policy::{Class, Policy};

fn refused(cls: &str, rule: &str) {
    match Policy::parse(&format!("public **\n{cls} {rule}\n")) {
        Err(e) => assert!(e.to_string().contains("line 2"), "{cls} {rule:?}: {e}"),
        Ok(p) => panic!(
            "{cls} {rule:?} was accepted; secret/a.txt is {:?}, A/secret/a.txt is {:?}, \
             a/secret/a.txt is {:?}, secret/a/b is {:?}",
            p.classify("secret/a.txt"),
            p.classify("A/secret/a.txt"),
            p.classify("a/secret/a.txt"),
            p.classify("secret/a/b"),
        ),
    }
}

/// rv68_01 without NUL: case folding in a negated class.
#[test]
fn rv4_68_01_case_folded_negated_class_without_nul() {
    for cls in ["private", "never"] {
        for rule in [
            "[!-\u{1}-,0-@B-\u{10ffff}]/secret/**",
            "secret/[!-\u{1}-,0-@B-\u{10ffff}]/**",
            "[!-\u{1}-,0-j\u{6c}-\u{2129}\u{212b}-\u{10ffff}]/secret/**",
        ] {
            refused(cls, rule);
        }
    }
}

/// rt68_01c without NUL: a negated class that leaves only `.`.
#[test]
fn rv4_68_02_negated_class_leaving_a_dot_without_nul() {
    for rule in [
        "[!-\u{1}-,0-\u{10ffff}]/secret/**",
        "[!-\u{1}-,0-9;-\u{10ffff}]/secret/**",
    ] {
        refused("private", rule);
    }
    refused("never", "[!-\u{1}-,0-\u{10ffff}]/secret/**");
}

/// rv2_68_01 without NUL: the class is read after NFC.
#[test]
fn rv4_68_03_nfc_before_class_reading_without_nul() {
    for cls in ["private", "never"] {
        for rule in [
            "[!\u{1}--/-:<-\u{7f}\u{37e}]/secret/**",
            "[!\u{1}--/-_a-\u{7f}\u{1fef}]/secret/**",
        ] {
            refused(cls, rule);
        }
    }
}

/// rt68_05 without NUL: a negated class that leaves only non-ASCII.
#[test]
fn rv4_68_04_negated_class_leaving_only_non_ascii_without_nul() {
    for cls in ["private", "never"] {
        for rule in ["s/[!\u{1}-\u{7f}]/**", "[!\u{1}-\u{ffff}]/secret/**"] {
            refused(cls, rule);
        }
    }
    // The ordinary negated class still works.
    let p = Policy::parse("public **\nprivate secret/[!a]\n").unwrap();
    assert_eq!(p.classify("secret/b"), Class::Private);
}
