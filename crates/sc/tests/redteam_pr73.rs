//! Red team of the #73 fix (private rule whose part can only end in `.`).
//! RT73-1 and RT73-2 are fixed with the change; RT73-3 with issue #84.
//! `cargo test -p sc --test redteam_pr73`

use sc::policy::{Class, Policy};

mod growth;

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

/// RT73-3 (low, separate; fixed with #84): other unstorable parts
/// `bad_component` refuses were still accepted in a private rule: Windows
/// 8.3 short names (`~1`) and device names. Each protects nothing (and on
/// Windows `SECRE~1` is the long-named folder, which the rule then misses).
#[test]
fn rt73_3_other_unstorable_parts_are_refused() {
    for rule in ["SECRE~1/**", "a~1", "con/**", "nul.txt", "secret/com1/**"] {
        assert!(
            Policy::parse(&format!("public **\nprivate {rule}\n")).is_err(),
            "{rule:?} names only unstorable paths but was accepted"
        );
    }
}

/// Issue #84: the same names behind wildcards, classes, alternatives and
/// extensions. Each message names the line and what to write instead.
#[test]
fn i84_a_private_part_that_can_only_match_unstorable_names_is_refused() {
    const FULL_NAME: &str = "write the full name";
    const RENAME: &str = "write `never` instead of `private`";
    const DROP: &str = "drop this rule";
    for (rule, advice) in [
        ("SECRE~1/**", FULL_NAME),
        ("docs/*~1*/a.txt", FULL_NAME),
        ("a~[0-9]", FULL_NAME),
        ("a[~][12]?", FULL_NAME),
        ("{keys,SECRE~1}/**", FULL_NAME),
        ("SECRE~{1,2}/**", FULL_NAME),
        ("CON/**", RENAME),
        ("*/con.tar.gz", RENAME),
        ("nul.*", RENAME),
        ("com[1-9]", RENAME),
        ("LPT[1-9].txt", RENAME),
        ("[Cc]on", RENAME),
        ("{keys,a/c{o}n}/**", RENAME),
        ("**/.git/**", DROP),
        (".SC/x", DROP),
    ] {
        let e = Policy::parse(&format!("public **\nprivate {rule}\n"))
            .err()
            .unwrap_or_else(|| panic!("{rule:?} was accepted"))
            .to_string();
        assert!(e.contains("line 2"), "{rule:?}: {e}");
        assert!(e.contains(advice), "{rule:?}: {e}");
    }
    // The message quotes the part at fault as it was written.
    let e = Policy::parse("private docs/{x,b[~]1}/a\n").err().unwrap();
    assert!(e.to_string().contains("\"b[~]1\""), "{e}");
}

/// Issue #84: a part that can also match a name that is stored keeps
/// working, and still makes that name private.
#[test]
fn i84_a_private_part_that_can_match_a_stored_name_stays_accepted() {
    for (rule, stored) in [
        ("con*", "console"),
        ("con*/**", "con-1/a"),
        ("c?n", "can"),
        ("com?", "comx"),
        ("com[0-9x]", "comx"),
        ("com[!0-9]/**", "comx/a"),
        ("com10/**", "com10/a"),
        ("com", "com"),
        ("*.con", "a.con"),
        ("[cx]on", "xon"),
        ("co{n,m}s", "coms"),
        ("aux-files/**", "aux-files/a"),
        ("null.txt", "null.txt"),
        ("backup~/**", "backup~/a"),
        ("~*1", "~a1"),
        ("*~*", "a~b"),
        ("a~[0-9x]", "a~x"),
        ("a~?", "a~x"),
        ("v~{a,b}1", "v~b1"),
        (".git*", ".github/a"),
        (".gitignore", ".gitignore"),
        (".sc-notes/**", ".sc-notes/a"),
        ("con\u{e9}/**", "con\u{e9}/a"),
        // Private use characters, which stand for classes inside the check.
        ("\u{100000}on/**", "\u{100000}on/a"),
        ("[~]\u{100000}1", "~\u{100000}1"),
        ("**", "a"),
    ] {
        let p = Policy::parse(&format!("public **\nprivate {rule}\n"))
            .unwrap_or_else(|e| panic!("{rule:?}: {e}"));
        assert_eq!(p.classify(stored), Class::Private, "{rule:?} on {stored:?}");
    }
}

/// Issue #84: `never` (and `public`) rules may still name such a
/// working-tree file.
#[test]
fn i84_never_rules_may_name_unstorable_parts() {
    for (rule, path) in [
        ("SECRE~1/**", "SECRE~1/a"),
        ("con/**", "con/a"),
        ("nul.txt", "nul.txt"),
        ("com[1-9]", "docs/com3"),
        ("**/.git/**", "x/.git/config"),
    ] {
        let p = Policy::parse(&format!("public **\nnever {rule}\n"))
            .unwrap_or_else(|e| panic!("never {rule:?}: {e}"));
        assert_eq!(p.classify(path), Class::Never, "{rule:?} on {path:?}");
        Policy::parse(&format!("public {rule}\n"))
            .unwrap_or_else(|e| panic!("public {rule:?}: {e}"));
    }
}

/// Issue #84: the check runs for each of up to 1,024 `{a,b}` alternatives,
/// so a rule as long as allowed must still be read in time that grows with
/// its length, for wildcards and classes too.
#[test]
fn i84_long_rules_with_many_alternatives_are_read_in_linear_time() {
    let groups = "{a,b}".repeat(10);
    for unit in ["a", "?", "*a", "[!b]"] {
        let most = (4096 - groups.len()) / unit.len();
        let read = |n: usize| {
            let _ = Policy::parse(&format!("private {groups}{}\n", unit.repeat(n)));
        };
        growth::assert_linear(
            unit,
            std::time::Duration::from_secs(20),
            || read(most / growth::STEP),
            || read(most),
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
