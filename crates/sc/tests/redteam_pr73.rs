//! Red team of the #73 fix (private rule whose part can only end in `.`).
//! RT73-1 and RT73-2 are fixed with the change; RT73-3 is open (issue #84).
//! `cargo test -p sc --test redteam_pr73`

use sc::policy::{Class, Policy};

/// Mirror of the trailing rules in `repo::bad_component` / `unstorable_char`
/// for a one-character ending: what a stored name may end in.
fn storable_last(c: char) -> bool {
    !(c == '.' || c == ' ' || c == ':' || c == '\\' || c.is_control())
}

/// Every ASCII name `secret<c>/f` a private rule makes non-public under
/// `public **`, keeping only the storable ones.
fn storable_hits(rule: &str) -> Vec<char> {
    let p = Policy::parse(&format!("public **\nprivate {rule}\n")).unwrap();
    (0x01u8..0x7f)
        .map(char::from)
        .filter(|&c| c != '/')
        .filter(|&c| p.classify(&format!("secret{c}/f")) != Class::Public)
        .filter(|&c| storable_last(c))
        .collect()
}

/// RT73-1 (medium): a negated class can say "dot or space" with no literal
/// space (the line parser splits on whitespace). Space is "other" to
/// `class_reads`, so the class is written `x` and the trailing-dot check
/// never sees it; yet a stored name ends in neither `.` nor ` `.
/// `[!!--/-~]` leaves controls (ignored in a private rule), space and `.`.
#[test]
fn rt73_1_dot_or_space_class_is_refused() {
    let rule = "secret[!!--/-~]/**";
    // It could only match the unstorable `secret.` and `secret `:
    let p = Policy::parse(&format!("public **\nnever {rule}\n")).unwrap();
    assert_eq!(p.classify("secret./f"), Class::Never);
    assert_eq!(p.classify("secret /f"), Class::Never);
    assert_eq!(p.classify("secretx/f"), Class::Public);
    // ...so as a private rule it is refused like `secret[.]/**`.
    assert!(
        Policy::parse(&format!("public **\nprivate {rule}\n")).is_err(),
        "{rule:?} protects no storable path but was accepted"
    );
}

/// RT73-2 (medium; fixed with RT73-1): a part that can only
/// end in a space. Windows drops a trailing space as it drops a trailing
/// dot, so `secret ` is the same folder as `secret`, and the rule misses it.
/// `[!!-~]` leaves controls (ignored) and space.
#[test]
fn rt73_2_space_only_class_is_refused() {
    for rule in [
        "secret[!!-~]/**",
        "{secret[!!-~],keys}/**",
        "secret/a[!!-~]",
    ] {
        assert!(
            Policy::parse(&format!("public **\nprivate {rule}\n")).is_err(),
            "{rule:?} can only end in a space, which no stored name does, but was accepted"
        );
    }
}

/// RT73-3 (low, separate): other unstorable parts `bad_component` refuses
/// are still accepted in a private rule: Windows 8.3 short names (`~1`) and
/// device names. Each protects nothing (and on Windows `SECRE~1` is the
/// long-named folder, which the rule then misses).
#[test]
#[ignore = "RT73-3: open, issue #84"]
fn rt73_3_other_unstorable_parts_are_refused() {
    for rule in ["SECRE~1/**", "a~1", "con/**", "nul.txt", "secret/com1/**"] {
        assert!(
            Policy::parse(&format!("public **\nprivate {rule}\n")).is_err(),
            "{rule:?} names only unstorable paths but was accepted"
        );
    }
}

/// Short differential fuzz: one random ASCII class after `secret`, private.
/// Accepted rules must make some storable `secret<c>` non-public.
#[test]
fn rt73_fuzz_single_class() {
    let mut s: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    // Printable, non-whitespace, no `\`, `[` handled by the parser.
    let pool: Vec<char> = (0x01u8..0x7f)
        .map(char::from)
        .filter(|c| !c.is_whitespace() && *c != '\\' && *c != ']' && *c != '\0')
        .collect();
    let mut holes = Vec::new();
    for _ in 0..1000 {
        let mut body = String::new();
        if next() % 2 == 0 {
            body.push('!');
        }
        for _ in 0..(1 + next() % 3) {
            let a = pool[(next() as usize) % pool.len()];
            let b = pool[(next() as usize) % pool.len()];
            let (a, b) = if a <= b { (a, b) } else { (b, a) };
            body.push(a);
            if next() % 2 == 0 {
                body.push('-');
                body.push(b);
            }
        }
        if body.starts_with("!-") || body.contains("[:") {
            continue;
        }
        let rule = format!("secret[{body}]/**");
        if Policy::parse(&format!("public **\nprivate {rule}\n")).is_ok()
            && storable_hits(&rule).is_empty()
        {
            holes.push(rule);
        }
    }
    assert!(holes.is_empty(), "accepted, protect nothing: {holes:?}");
}
