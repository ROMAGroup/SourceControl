//! Second-round review of PR #62 (rule forms that match nothing, inside
//! `{a,b}`), after merge. Each test asserts the non-regressing behaviour;
//! a failing test is a confirmed defect.
//! Reviewer: session_01DUMY7rZSYz8V9fQtWQH8sB.

use sc::policy::{Class, Policy};

/// A `[...]` class that holds only `.` is a `.`: `[.]/secret/**` is
/// `./secret/**` and `[.][.]/secret` is `../secret`, which match no path.
/// globset drops `/` from a class (`*`, `?` and classes never cross a
/// folder), so `[/]` matches nothing at all and `secret[/]**` names no
/// file. The check split segments on `/` without reading classes, so all
/// of these were accepted and `secret/a.txt` stayed public.
#[test]
fn rv2_62_01_dots_and_slashes_spelled_as_classes_match_nothing() {
    for bad in [
        "[.]/secret/**",
        "[.][.]/secret/**",
        "secret/[.]/**",
        "/[.]/secret/**",
        "**/[.][.]/secret",
        "[.-.]/secret/**",
        "[./]/secret/**",
        "{[.]/secret,keys}/**",
        "{secret,keys}/[.]/**",
        "secret[/]**",
        "secret/[/]/**",
        "{secret,keys}[/]**",
    ] {
        match Policy::parse(&format!("public **\nprivate {bad}\n")) {
            Err(e) => assert!(e.to_string().contains("line 2"), "{bad:?}: {e}"),
            Ok(p) => panic!(
                "{bad:?} was accepted; secret/a.txt is {:?}",
                p.classify("secret/a.txt")
            ),
        }
    }
    // Classes that can match a real name still work.
    for (good, path) in [
        ("[.]config", ".config"),
        ("secret/[.][.][.]x", "secret/...x"),
        ("[.-]x/**", "-x/a.txt"),
        ("secret/[!.]", "secret/a"),
        ("secret[/a]b", "secretab"),
        ("[s]ecret/**", "secret/a.txt"),
    ] {
        let p = Policy::parse(&format!("public **\nprivate {good}\n"))
            .unwrap_or_else(|e| panic!("{good:?}: {e}"));
        assert_eq!(p.classify(path), Class::Private, "{good:?} on {path:?}");
    }
}
