//! Review of PR #62 (rule forms that match nothing, inside `{a,b}`).
//! Each test asserts the non-regressing behaviour; a failing test is a
//! confirmed defect. Reviewer: session_01DUMY7oH1W1dABp3nU9xee9.

use sc::policy::{Class, Policy};

/// globset reads `]` straight after `[`, `[!` or `[^` as a member of the
/// class, so `[]}]` is one class holding `]` and `}`. The brace scan must
/// read classes the same way, or the `,./secret` after it is never checked.
#[test]
fn rv62_01_class_opening_with_bracket_hides_a_dot_alternative() {
    for bad in [
        "{[]}],./secret}/**",
        "{[!]}],./secret}/**",
        "{[^]}],./secret}/**",
        "{[]{]x,./secret}/**",
        "[^]{]/{./secret,x}/**",
    ] {
        match Policy::parse(&format!("public **\nprivate {bad}\n")) {
            Err(e) => assert!(e.to_string().contains("line 2"), "{bad:?}: {e}"),
            Ok(p) => panic!(
                "{bad:?} was accepted; secret/a.txt is {:?}",
                p.classify("secret/a.txt")
            ),
        }
    }
    // An honest class with a leading `]` still parses and still works.
    let p = Policy::parse("public **\nprivate {[]x]y,keys}/**\n").unwrap();
    assert_eq!(p.classify("]y/a"), Class::Private);
    assert_eq!(p.classify("keys/a"), Class::Private);
}

/// A long rule from an imported commit must be refused or parsed, never
/// abort the process. Before #62 a rule of 2,000 `{a}` groups parsed in
/// about 25 ms; the brace scan recursed once per group and overflowed.
#[test]
fn rv62_02_many_brace_groups_do_not_overflow_the_stack() {
    let h = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            for rule in [
                "{a}".repeat(20_000),
                format!("{}a{}", "{".repeat(20_000), "}".repeat(20_000)),
            ] {
                let _ = Policy::parse(&format!("private {rule}\n"));
            }
        })
        .unwrap();
    h.join().unwrap();
}
