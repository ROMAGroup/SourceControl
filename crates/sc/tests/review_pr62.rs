//! Review of PR #62 (rule forms that match nothing, inside `{a,b}`).
//! Each test asserts the non-regressing behaviour; a failing test is a
//! confirmed defect. Reviewer: session_01DUMY7oH1W1dABp3nU9xee9.

use sc::policy::{Class, Policy};

mod growth;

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

/// A `/` at the edge of a `{a,b}` alternative is not trimmed the way a `/`
/// at the edge of the whole rule is, so `{/secret}` asks globset for the
/// path `/secret`, which never exists (paths are stored without a leading
/// `/`). The check trimmed it per alternative and let the rule through:
/// `secret/a.txt` stayed public (re-review of #62 at ad7d005).
#[test]
fn rv62_03_slash_at_the_edge_of_an_alternative_matches_nothing() {
    for bad in [
        "{/secret}/**",
        "{/secret}",
        "{//secret}/**",
        "/{/secret}/**",
        "{secret/}",
        "{secret/,keys/}",
        "secret{/}",
    ] {
        match Policy::parse(&format!("public **\nprivate {bad}\n")) {
            Err(e) => assert!(e.to_string().contains("line 2"), "{bad:?}: {e}"),
            Ok(p) => panic!(
                "{bad:?} was accepted; secret/a.txt is {:?}",
                p.classify("secret/a.txt")
            ),
        }
    }
    // A `/` inside an alternative, between folder names, still works.
    let p = Policy::parse("public **\nprivate {secret/a,keys}/**\n").unwrap();
    assert_eq!(p.classify("secret/a/b.txt"), Class::Private);
    assert_eq!(p.classify("keys/b.txt"), Class::Private);
}

/// globset reads `[:name:]` inside a class as a POSIX class, so its `]`
/// does not end the class. The brace scan ended the class there, which
/// hid `./secret` from the check (inside a group) or hid the group itself
/// (before it): `secret/a.txt` stayed public (re-review of #62 at ad7d005).
#[test]
fn rv62_04_posix_class_hides_a_dot_alternative() {
    for bad in [
        "{[[:alpha:]}],./secret}/**",
        "{[![:digit:]}],./secret}/**",
        "[[:alpha:]{]{./secret}/**",
    ] {
        match Policy::parse(&format!("public **\nprivate {bad}\n")) {
            Err(e) => assert!(e.to_string().contains("line 2"), "{bad:?}: {e}"),
            Ok(p) => panic!(
                "{bad:?} was accepted; secret/a.txt is {:?}",
                p.classify("secret/a.txt")
            ),
        }
    }
}

/// A rule from an imported commit must parse or be refused quickly. On
/// `main`, 40,000 unclosed `[` are refused by globset in milliseconds;
/// the brace scan looks for a closing `]` from every `[`, so it took
/// quadratic time (about 17 s for 320,000 in a release build, minutes
/// for a few MB): an imported `.sc-visibility` could hang `sc` (re-review
/// of #62 at 4e6c894, reviewer session_01DUMY7quPpC82noRBxBFaPL).
#[test]
fn rv62_05_unclosed_classes_do_not_take_quadratic_time() {
    for (open, close) in [("", ""), ("{", "}")] {
        let parse = |n: usize| {
            let _ = Policy::parse(&format!("private {open}{}{close}\n", "[".repeat(n)));
        };
        growth::assert_linear(
            &format!("{open}[[[..{close}"),
            std::time::Duration::from_secs(20),
            || parse(40_000 / growth::STEP),
            || parse(40_000),
        );
    }
}

/// rv62_02's rules are now refused by the 4,096-byte cap before the brace
/// scan runs, so it no longer reaches the `{` limit (MAX_BRACES). Without
/// that limit, rules under the cap still recurse once per group and
/// overflow a 2 MB thread stack: `sc` aborts on an imported rule. These
/// stay under the cap, so the `{` limit itself is what keeps them safe
/// (fourth review of #62, reviewer session_01DUMY7sDARcBrqCur4xRTN7).
#[test]
fn rv62_06_many_brace_groups_under_the_length_cap_are_refused() {
    let h = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            for rule in [
                format!("{}a{}", "{".repeat(2_047), "}".repeat(2_047)),
                "{a}".repeat(1_365),
                "{a,".repeat(1_365),
            ] {
                assert!(rule.len() <= 4_096, "{} bytes", rule.len());
                assert!(
                    Policy::parse(&format!("private {rule}\n")).is_err(),
                    "a rule of {} bytes with {} {{ was accepted",
                    rule.len(),
                    rule.matches('{').count()
                );
            }
        })
        .unwrap();
    h.join().unwrap();
}
