//! Independent review of PR #68 (dots and slashes spelled as `[...]`
//! classes). Each test asserts the safe behaviour; a failing test is a
//! confirmed defect. Reviewer: session_01DUMY7rtCfQBfJqD52a8ehg.

use sc::policy::{Class, Policy};

/// `private` and `never` rules ignore case, so globset builds their
/// negated classes case-insensitively: `[!x]` then refuses every case
/// variant of each member. `[!-\0-,0-@B-\u{10ffff}]` leaves `.` and `A`
/// by its ranges, but `a` is a member, so `A` is refused too and only `.`
/// is left: `[!-\0-,0-@B-\u{10ffff}]/secret/**` is `./secret/**` and
/// matches no stored path. The form check reads `A` as an ordinary
/// character and accepts the rule; `secret/a.txt` and `A/secret/a.txt`
/// stay public. Same with the Kelvin sign: `K` (U+212A), `K` and `k` fold
/// together.
#[test]
fn rv68_01_negated_class_left_only_with_a_dot_after_case_folding() {
    for cls in ["private", "never"] {
        for bad in [
            "[!-\u{0}-,0-@B-\u{10ffff}]/secret/**",
            "secret/[!-\u{0}-,0-@B-\u{10ffff}]/**",
            "[!-\u{0}-,0-j\u{6c}-\u{2129}\u{212b}-\u{10ffff}]/secret/**",
        ] {
            match Policy::parse(&format!("public **\n{cls} {bad}\n")) {
                Err(e) => assert!(e.to_string().contains("line 2"), "{cls} {bad:?}: {e}"),
                Ok(p) => panic!(
                    "{cls} {bad:?} was accepted; A/secret/a.txt is {:?}, a/secret/a.txt is {:?}",
                    p.classify("A/secret/a.txt"),
                    p.classify("a/secret/a.txt"),
                ),
            }
        }
    }
    // Ordinary negated classes keep working in every class.
    for cls in ["private", "never"] {
        let p = Policy::parse(&format!("public **\n{cls} secret/[!a]\n")).unwrap();
        assert_ne!(p.classify("secret/b"), Class::Public, "{cls} secret/[!a]");
    }
    let p = Policy::parse("private **\npublic docs/[!A]x\n").unwrap();
    assert_eq!(p.classify("docs/ax"), Class::Public);
}
