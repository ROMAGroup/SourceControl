//! Red team of PR #68 (dots and slashes spelled as `[...]` classes).
//! Each test asserts the safe behaviour; a failing test is a confirmed
//! defect. Red team: session_01DUMY7rZSYz8V9fQtWQH8sB.

use sc::policy::Policy;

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
