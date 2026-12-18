//! Red team of PR #68 (dots and slashes spelled as `[...]` classes).
//! Each test asserts the safe behaviour; a failing test is a confirmed
//! defect. Red team: session_01DUMY7rZSYz8V9fQtWQH8sB.

use sc::policy::Policy;
use std::time::{Duration, Instant};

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
    for rule in [
        format!("{groups}{}", "[".repeat(4096 - groups.len())),
        format!("{groups}{}", "[!".repeat((4096 - groups.len()) / 2)),
    ] {
        assert!(rule.len() <= 4096);
        let t = Instant::now();
        let r = Policy::parse(&format!("private {rule}\n"));
        let took = t.elapsed();
        assert!(r.is_err(), "an unclosed class must be refused");
        assert!(
            took < Duration::from_secs(2),
            "one {}-byte rule took {took:?} to refuse",
            rule.len()
        );
    }
}
