//! Second independent review of PR #68 (dots and slashes spelled as
//! `[...]` classes), at 2ad3732. Each test asserts the safe behaviour; a
//! failing test is a confirmed defect. Reviewer:
//! session_01DUMY7qRgC3ME6nzptZfmSC.

use sc::policy::{Class, Policy};

/// Asserts `rule` is refused in `cls`, or else that it still makes some
/// storable path in `paths` non-public.
fn refused_or_protects(cls: &str, rule: &str, paths: &[String]) {
    match Policy::parse(&format!("public **\n{cls} {rule}\n")) {
        Err(e) => assert!(e.to_string().contains("line 2"), "{cls} {rule:?}: {e}"),
        Ok(p) => assert!(
            paths.iter().any(|x| p.classify(x) != Class::Public),
            "{cls} {rule:?} was accepted but leaves all {} test paths public",
            paths.len()
        ),
    }
}

/// Every storable one-character folder name, as `<c>/secret/a.txt` and
/// `secret/<c>/a.txt`, plus a few non-ASCII ones.
fn paths() -> Vec<String> {
    let mut names: Vec<String> = (0x20u8..0x7f)
        .map(char::from)
        .filter(|&c| !matches!(c, '.' | '/' | ':' | '\\' | ' '))
        .map(String::from)
        .collect();
    names.extend(["é", "å", ";", "`"].map(String::from));
    names
        .iter()
        .flat_map(|n| [format!("{n}/secret/a.txt"), format!("secret/{n}/a.txt")])
        .collect()
}

/// The form check reads the rule as written, but `user_glob` NFC-normalises
/// it before globset builds it. `[e\u{301}]` (e plus a combining acute) has
/// the member `e` to the check, but globset gets `[é]`, which matches one
/// byte of `é` and so no stored folder name: the rule protects nothing.
/// Same for a negated class whose only ordinary survivor is `;` or `` ` ``,
/// when it also lists U+037E or U+1FEF: NFC turns those into `;` and `` ` ``,
/// leaving only `.`.
#[test]
fn rv2_68_01_the_form_check_reads_the_rule_before_nfc() {
    let p = paths();
    for cls in ["private", "never"] {
        for rule in [
            "[e\u{301}]/secret/**",
            "secret/[a\u{30a}]/**",
            "[!\u{0}--/-:<-\u{7f}\u{37e}]/secret/**",
            "[!\u{0}--/-_a-\u{7f}\u{1fef}]/secret/**",
        ] {
            refused_or_protects(cls, rule, &p);
        }
    }
}

/// The Kelvin sign counts as `k` whenever a class *holds* U+212A, so any
/// range that spans it, like `[\u{2100}-\u{2200}]`, reads as an ordinary
/// character. Globset turns that range into a byte class with no ASCII
/// member (NFC only rewrites a lone U+212A, never a range), so the rule
/// matches no stored path.
#[test]
fn rv2_68_02_a_range_spanning_the_kelvin_sign_is_not_k() {
    let p = paths();
    for cls in ["private", "never"] {
        for rule in [
            "[\u{2100}-\u{2200}]/secret/**",
            "secret/[\u{80}-\u{10ffff}]/**",
        ] {
            refused_or_protects(cls, rule, &p);
        }
    }
    // A lone Kelvin sign is NFC'd to K, so it still protects k and K.
    for cls in ["private", "never"] {
        let pol = Policy::parse(&format!("public **\n{cls} [\u{212a}]/secret/**\n")).unwrap();
        assert_ne!(pol.classify("k/secret/a.txt"), Class::Public, "{cls}");
    }
}
