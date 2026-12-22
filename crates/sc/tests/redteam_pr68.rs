//! Red team of PR #68 (dots and slashes spelled as `[...]` classes).
//! Each test asserts the safe behaviour; a failing test is a confirmed
//! defect. Red team: session_01DUMY7rZSYz8V9fQtWQH8sB.

use sc::policy::{Class, Policy};
use std::time::{Duration, Instant};

mod growth;

/// The check reads a class as `.` only when every member is `.` or `/`,
/// and as an ordinary character otherwise. But a stored path never holds
/// `:` or a control or format character (`check_stored_path` in repo.rs
/// refuses them in every tree and every commit), so `[.:]` can only ever
/// match `.`, and `[/:]` can match nothing. `[.:]/secret/**` is
/// `./secret/**` again: accepted, and `secret/a.txt` stays public.
#[test]
fn rt68_01_class_padded_with_an_unstorable_character() {
    for bad in [
        "[.:]/secret/**",
        "[.:][.:]/secret/**",
        "secret/[.:]/**",
        "{[.:]/secret,keys}/**",
        "secret[/:]**",
        "[.\u{7f}]/secret/**",
        "[.\u{200b}]/secret/**",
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

/// Only `private` rules read a class without the characters no stored
/// path holds. A `never` rule may name a working-tree file with `:` or a
/// control character in it: `sc commit` refuses such a name and tells
/// people to mark it `never`, so that rule must keep working.
#[test]
fn rt68_01b_never_rules_for_unstorable_names_still_work() {
    for (rule, path) in [
        ("notes[\u{1}:]txt", "notes:txt"),
        ("[.:]/tmp/**", ":/tmp/a.txt"),
        ("log[\u{7f}]", "log\u{7f}"),
        ("[\u{7f}:]", ":"),
    ] {
        let p = Policy::parse(&format!("public **\nnever {rule}\n"))
            .unwrap_or_else(|e| panic!("never {rule:?}: {e}"));
        assert_eq!(p.classify(path), Class::Never, "never {rule:?} on {path:?}");
        // The same rule as `private` protects nothing that can be stored.
        assert!(
            Policy::parse(&format!("public **\nprivate {rule}\n")).is_err(),
            "private {rule:?} was accepted"
        );
    }
}

/// A negated class is read for what it leaves: `[!-\0-,0-\u{10ffff}]`
/// leaves only `.` and `/`, so it is `.` too, and with `:` left as well it
/// is still `.` in a `private` rule. Ordinary negated classes still work.
#[test]
fn rt68_01c_negated_class_that_leaves_only_a_dot() {
    for bad in [
        "[!-\u{0}-,0-\u{10ffff}]/secret/**",
        "[!-\u{0}-,0-9;-\u{10ffff}]/secret/**",
    ] {
        match Policy::parse(&format!("public **\nprivate {bad}\n")) {
            Err(e) => assert!(e.to_string().contains("line 2"), "{bad:?}: {e}"),
            Ok(p) => panic!(
                "{bad:?} was accepted; secret/a.txt is {:?}",
                p.classify("secret/a.txt")
            ),
        }
    }
    let p = Policy::parse("public **\nprivate secret/[!.]\n").unwrap();
    assert_eq!(p.classify("secret/a"), Class::Private);
}

/// `classes_as_written` runs once per `{a,b}` alternative (up to 1,024)
/// and calls `class_end` at every `[`; an unclosed `[` makes `class_end`
/// scan to the end of the rule, so each alternative costs n^2/2 steps.
/// Ten `{a,b}` groups and 4,046 unclosed `[` stay inside every limit
/// (4,096 bytes, 64 groups, 1,024 alternatives) and took 77 s in a debug
/// build (2.9 s release) before being refused; on main the same rule is
/// refused in 7 ms (release). A policy from an imported commit can hold
/// many such lines. The time bound MAX_RULE_LEN is there for is lost.
#[test]
fn rt68_03_unclosed_classes_in_many_alternatives_are_refused_quickly() {
    let groups = "{a,b}".repeat(10);
    for (unit, most) in [
        ("[", 4096 - groups.len()),
        ("[!", (4096 - groups.len()) / 2),
    ] {
        let refuse = |n: usize| {
            let rule = format!("{groups}{}", unit.repeat(n));
            assert!(rule.len() <= 4096);
            let r = Policy::parse(&format!("private {rule}\n"));
            assert!(r.is_err(), "an unclosed class must be refused");
        };
        growth::assert_linear(
            unit,
            Duration::from_secs(20),
            || refuse(most / growth::STEP),
            || refuse(most),
        );
    }
}

/// The review of #68 found no test that fails if the reader drops a
/// trailing `-` (`[.-]` holds `-`, so it is not just `.`). Dropping it
/// would only refuse a good rule; this keeps it accepted and working.
#[test]
fn rt68_04_trailing_dash_counts() {
    let p = Policy::parse("public **\nprivate [.-]/secret/**\n").unwrap();
    assert_eq!(p.classify("-/secret/a.txt"), Class::Private);
}

/// Found while fixing the review of #68: globset matches a class against
/// one byte, so a class never matches a character outside ASCII.
/// `private s/[é]/**` was accepted and `s/é/a` stayed public. Such a class
/// matches nothing and is refused; ASCII classes keep working.
#[test]
fn rt68_05_class_that_can_only_match_outside_ascii_is_refused() {
    for cls in ["private", "never"] {
        for bad in [
            "s/[\u{e9}]/**",
            "s/[\u{100}-\u{2129}]/**",
            "s/[!\u{0}-\u{7f}]/**",
            "[!\u{0}-\u{ffff}]/secret/**",
        ] {
            let r = Policy::parse(&format!("public **\n{cls} {bad}\n"));
            assert!(r.is_err(), "{cls} {bad:?} was accepted");
        }
        let p = Policy::parse(&format!("public **\n{cls} s/[\u{e9}b]/**\n")).unwrap();
        assert_ne!(p.classify("s/b/a"), Class::Public, "{cls}");
        // A lone Kelvin sign is `K` after NFC, so it still protects `k`.
        let p = Policy::parse(&format!("public **\n{cls} s/[\u{212a}]/**\n")).unwrap();
        assert_ne!(p.classify("s/k/a"), Class::Public, "{cls}");
    }
}

/// Many classes in one rule are read quickly: each is checked against the
/// 128 ASCII characters only.
#[test]
fn rt68_06_many_classes_are_read_quickly() {
    let class = "[!\u{1}-,0-\u{10ffff}]";
    let rule = format!("secret/{}", class.repeat((4096 - 7) / class.len()));
    let t = Instant::now();
    let r = Policy::parse(&format!("public **\nprivate {rule}\n"));
    let took = t.elapsed();
    assert!(r.is_ok(), "{:?}", r.err());
    assert!(took < Duration::from_secs(2), "took {took:?}");
}

/// Third review of #68 asked for the cause, not one more form: a rule is
/// refused when, outside its classes, it can match no stored path. Stored
/// paths are NFC, so a combining mark right after `]`, `{`, `,` or `}`
/// never stands alone in one; an empty alternative is the empty path; a
/// private literal cannot hold `:`; and no rule may hold NUL. The same
/// letters written whole keep working.
#[test]
fn rt68_07_forms_that_can_match_no_stored_path_are_refused() {
    for cls in ["private", "never"] {
        for bad in [
            "secret/{e,a}\u{301}/**",
            "secret/e{\u{301},x}/**",
            "secret/e{x,\u{301}}/**",
            "secret/[e]\u{301}/**",
            "secret/{\u{1100}}\u{1161}/**",
            "{}",
            "{,}/secret",
            "secret/{\u{0}}/**",
            "[!\u{1}--/-\u{7f}]/secret/**",
        ] {
            let r = Policy::parse(&format!("public **\n{cls} {bad}\n"));
            assert!(r.is_err(), "{cls} {bad:?} was accepted");
        }
        for (good, path) in [
            ("secret/{é,á}/**", "secret/\u{e9}/a"),
            ("secret/e\u{301}/**", "secret/\u{e9}/a"),
            ("secret/{e,q}x/**", "secret/qx/a"),
        ] {
            let p = Policy::parse(&format!("public **\n{cls} {good}\n")).unwrap();
            assert_ne!(p.classify(path), Class::Public, "{cls} {good:?}");
        }
    }
    assert!(Policy::parse("public **\nprivate notes:txt\n").is_err());
    let p = Policy::parse("public **\nnever notes:txt\n").unwrap();
    assert_eq!(p.classify("notes:txt"), Class::Never);
}
