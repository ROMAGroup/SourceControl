//! What a pattern in a rule matches: the one place that reads them, for
//! `.sc-visibility`, `.sc-governance` and imports.
//!
//! Each `{a,b}` choice is spelled out first, and every spelling is read by
//! itself, so a rule that closes something means the same as its spellings
//! on lines of their own. An empty choice is a choice (`{,old-}secret` is `secret` too), and
//! `**` means "any folders" also next to a brace. `*` and `?` stand for
//! characters, not bytes, and ignoring case knows more letters than a to z.
//! A rule that quietly matched less than it says would leave open what
//! somebody meant to close.

use crate::policy::{MAX_ALTERNATIVES, brace_alternatives, class_end, class_members};
use regex::{Regex, RegexBuilder};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::OnceLock;
use unicode_normalization::{IsNormalized, UnicodeNormalization, is_nfc_quick};

/// Longest that all spellings of one pattern can be together, in bytes.
const MAX_SPELLED: usize = 1 << 18;

/// A pattern, ready to match.
#[derive(Clone, Debug)]
pub(crate) struct Pattern(Regex);

impl Pattern {
    /// A path pattern with gitignore-like meaning:
    /// - `*` and `?` never cross `/`; `**` does, as a whole part.
    /// - A pattern with no `/` matches at any depth, and one in front
    ///   anchors to the root.
    /// - It also matches everything under a folder that it names.
    ///
    /// `closes`: a rule that keeps something closed or guarded. It ignores
    /// case, and a `/` in one `{a,b/c}` choice does not anchor the others.
    /// For a rule that opens, it does: in doubt, less is open.
    pub fn path(raw: &str, closes: bool) -> Result<Pattern, String> {
        Self::compile(&Self::path_text(raw, closes)?, closes)
    }

    /// As a [`Pattern::path`] that closes, for a rule from before its form was
    /// looked at. As it stands, `./a`, `a\b` or `a//b` names no path there is,
    /// so it also means what it plainly says: `/a` and `a/b`. A `..` stays: it
    /// leads out of the repository, or says something else than was meant.
    pub fn guard(raw: &str) -> Result<Pattern, String> {
        let (mut re, escapes) = (Self::path_text(raw, true)?, raw.contains('\\'));
        for one in spelled(&raw.replace('\\', "/")).unwrap_or_default() {
            let parts = split(&one);
            let dotted = parts.contains(&".");
            let from_root = one.starts_with('/') || parts[0] == ".";
            let named = |p: &&str| !matches!(*p, "" | ".");
            let plain = parts.into_iter().filter(named).collect::<Vec<_>>();
            let plain = match plain.join("/") {
                // The whole repository.
                p if p.is_empty() && dotted => "**".into(),
                p if p.is_empty() || !escapes && p == one.trim_matches('/') => continue,
                p if from_root => format!("/{p}"),
                p => p,
            };
            if let Ok(more) = Self::path_text(&plain, true) {
                let _ = write!(re, "|{more}");
            }
        }
        Self::compile(&re, true)
    }

    /// The regular expression for a path pattern.
    fn path_text(raw: &str, closes: bool) -> Result<String, String> {
        let norm: String = raw.nfc().collect();
        let mut pat = norm.trim_start_matches('/').trim_end_matches('/');
        if pat.is_empty() {
            pat = "**";
        }
        let rooted = norm.starts_with('/') || !closes && pat.contains('/');
        let mut re = String::from("^(?:");
        for (i, one) in spelled(pat)?.iter().enumerate() {
            re.push_str(if i > 0 { "|" } else { "" });
            let mut one = one.as_str();
            let mut rooted = rooted;
            if closes {
                rooted |= one.starts_with('/');
                one = one.trim_start_matches('/').trim_end_matches('/');
                rooted |= one.contains('/');
            }
            re.push_str(if rooted { "" } else { "(?:.*/)?" });
            path_regex(one, closes, &mut re)?;
        }
        re.push_str(")(?:/.*)?$");
        Ok(re)
    }

    /// A pattern for a name that is no path: `*` stands for anything.
    pub fn name(raw: &str) -> Result<Pattern, String> {
        let mut re = String::from("^(?:");
        for (i, one) in spelled(raw)?.iter().enumerate() {
            re.push_str(if i > 0 { "|" } else { "" });
            part_regex(one, ".", false, &mut re)?;
        }
        re.push_str(")$");
        Self::compile(&re, false)
    }

    /// Everything.
    pub fn all() -> Pattern {
        Pattern(Regex::new("(?s)^.*$").expect("a fixed pattern"))
    }

    fn compile(re: &str, ignore_case: bool) -> Result<Pattern, String> {
        // The flags are in the text too, for whoever reads it there.
        let re = format!("(?s{}){re}", if ignore_case { "i" } else { "" });
        RegexBuilder::new(&re)
            .build()
            .map(Pattern)
            .map_err(|e| match e {
                regex::Error::CompiledTooBig(_) => {
                    "it is too long; split it into several rules".into()
                }
                e => format!("it cannot be read: {e}"),
            })
    }

    pub fn is_match(&self, s: &str) -> bool {
        match is_nfc_quick(s.chars()) {
            IsNormalized::Yes => self.0.is_match(s),
            _ => self.0.is_match(&s.nfc().collect::<String>()),
        }
    }

    /// The same as a regular expression.
    pub fn regex(&self) -> &str {
        self.0.as_str()
    }
}

/// Every way to choose in the `{a,b}` groups of `pat`.
fn spelled(pat: &str) -> Result<Vec<String>, String> {
    let all = brace_alternatives(pat, MAX_ALTERNATIVES)
        .filter(|all| all.iter().map(String::len).sum::<usize>() <= MAX_SPELLED)
        .ok_or("it has too many {a,b} alternatives; split it into several rules")?;
    Ok(all)
}

/// The regular expression for one spelling of a path pattern.
fn path_regex(pat: &str, ignore_case: bool, re: &mut String) -> Result<(), String> {
    let mut parts = split(pat);
    parts.dedup_by(|a, b| *a == "**" && *b == "**");
    let last = parts.len() - 1;
    let mut slash = false;
    for (i, part) in parts.iter().enumerate() {
        match (*part, i) {
            ("**", 0) if last == 0 => re.push_str(".*"),
            ("**", 0) => re.push_str("(?:.*/)?"),
            ("**", i) if i == last => re.push_str("/.*"),
            ("**", _) => {
                re.push_str("/(?:.*/)?");
                slash = false;
            }
            _ => {
                re.push_str(if slash { "/" } else { "" });
                part_regex(part, "[^/]", ignore_case, re)?;
                slash = true;
            }
        }
    }
    Ok(())
}

/// The parts between the `/`s of `pat`, not counting one inside `[...]`.
fn split(pat: &str) -> Vec<&str> {
    let b = pat.as_bytes();
    let (mut parts, mut start, mut i) = (vec![], 0, 0);
    while i < b.len() {
        match b[i] {
            b'[' => i = class_end(b, i).unwrap_or(i),
            b'\\' => i += 1,
            b'/' => {
                parts.push(&pat[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&pat[start.min(pat.len())..]);
    parts
}

/// One part, or a whole name: `any` is what one character can be.
fn part_regex(part: &str, any: &str, ignore_case: bool, re: &mut String) -> Result<(), String> {
    let mut i = 0;
    while let Some(c) = part[i..].chars().next() {
        let mut len = c.len_utf8();
        match c {
            '*' => {
                len = part[i..].bytes().take_while(|b| *b == b'*').count();
                let _ = write!(re, "{any}*");
            }
            '?' => re.push_str(any),
            '[' => {
                let end = class_end(part.as_bytes(), i)
                    .ok_or("a [ is never closed by ]; to match [ itself, write [[]")?;
                class_regex(&part[i + 1..end], any, ignore_case, re)?;
                len = end + 1 - i;
            }
            '{' | '}' => return Err(format!("a {c} has no other half; write [{c}] for it")),
            '\\' => {
                let next = part[i + 1..].chars().next().ok_or("it ends in \\")?;
                re.push_str(&regex::escape(next.encode_utf8(&mut [0; 4])));
                len += next.len_utf8();
            }
            c => re.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
        i += len;
    }
    Ok(())
}

/// The regular expression for `[body]`. Letters in both cases are worked out
/// here when `ignore_case`: a regular expression looks each class up again,
/// and thousands of them in the rules of an import would take minutes.
fn class_regex(body: &str, any: &str, ignore_case: bool, re: &mut String) -> Result<(), String> {
    let (negated, ranges) = class_members(body);
    if ranges.iter().any(|(lo, hi)| lo > hi) {
        return Err(format!("[{body}] has a range that runs backwards"));
    }
    let mut members = String::new();
    let mut add = |lo: char, hi: char| {
        let _ = write!(members, "\\x{{{:x}}}-\\x{{{:x}}}", lo as u32, hi as u32);
    };
    let ranges = merged(ranges);
    if ignore_case {
        for (c, others) in &cases()[..] {
            if within(&ranges, *c) {
                let new = others.iter().filter(|o| !within(&ranges, **o));
                new.for_each(|o| add(*o, *o));
            }
        }
    }
    ranges.iter().for_each(|(lo, hi)| add(*lo, *hi));
    let slash = if any == "." { "" } else { "\\x{2f}" };
    let _ = match (negated, slash) {
        (true, _) => write!(re, "(?-i:[^{members}{slash}])"),
        (false, "") => write!(re, "(?-i:[{members}])"),
        (false, _) => write!(re, "(?-i:[{members}--{slash}])"),
    };
    Ok(())
}

/// `ranges` in order, and none that touch.
fn merged(mut ranges: Vec<(char, char)>) -> Vec<(char, char)> {
    ranges.sort_unstable();
    let mut out: Vec<(char, char)> = Vec::with_capacity(ranges.len());
    for (lo, hi) in ranges {
        match out.last_mut() {
            Some(l) if lo <= l.1 => l.1 = l.1.max(hi),
            _ => out.push((lo, hi)),
        }
    }
    out
}

fn within(merged: &[(char, char)], c: char) -> bool {
    let i = merged.partition_point(|r| r.1 < c);
    merged.get(i).is_some_and(|r| r.0 <= c)
}

/// The letters that differ from `c` only in case.
pub(crate) fn other_cases(c: char) -> &'static [char] {
    match cases().binary_search_by_key(&c, |e| e.0) {
        Ok(i) => &cases()[i].1,
        Err(_) => &[],
    }
}

/// Every letter that has others that differ from it only in case, with them.
fn cases() -> &'static Vec<(char, Vec<char>)> {
    static CASES: OnceLock<Vec<(char, Vec<char>)>> = OnceLock::new();
    CASES.get_or_init(|| {
        let one = |c: char, mut to: Box<dyn Iterator<Item = char>>| match (to.next(), to.next()) {
            (Some(o), None) => o,
            _ => c,
        };
        let mut same: BTreeMap<char, Vec<char>> = BTreeMap::new();
        // No letter with a case is further up.
        for c in '\0'..'\u{20000}' {
            // (The `i` with no dot has `I` for a capital, but is another
            // letter: Unicode does not fold it.)
            if !c.is_alphabetic() && c.is_ascii() || c == '\u{131}' {
                continue;
            }
            let up = one(c, Box::new(c.to_uppercase()));
            same.entry(one(up, Box::new(up.to_lowercase())))
                .or_default()
                .push(c);
        }
        let mut all: Vec<(char, Vec<char>)> = same
            .into_values()
            .filter(|s| s.len() > 1)
            .flat_map(|s| {
                let others = |c| s.iter().copied().filter(|o| *o != c).collect();
                s.iter().map(|c| (*c, others(*c))).collect::<Vec<_>>()
            })
            .collect();
        all.sort_unstable();
        all
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The rule in the simplest words that can be written down, to compare
    /// with: choices tried one by one, parts matched one by one.
    mod plain {
        /// The choices of the first `{}` group, each with the rest behind.
        pub fn spell(p: &str) -> Vec<String> {
            let c: Vec<char> = p.chars().collect();
            let text = |r: &[char]| r.iter().collect::<String>();
            let skip = |mut i: usize| {
                // To the end of a class; its first member can be `]`.
                i += 1;
                i += usize::from(matches!(c[i], '!' | '^'));
                i += 1;
                while c[i] != ']' {
                    i += 1;
                }
                i
            };
            let mut i = 0;
            while i < c.len() && c[i] != '{' {
                i = if c[i] == '[' { skip(i) + 1 } else { i + 1 };
            }
            if i == c.len() {
                return vec![p.into()];
            }
            let (open, mut depth, mut from, mut choices) = (i, 0, i + 1, vec![]);
            loop {
                i += 1;
                match c[i] {
                    '[' => i = skip(i),
                    '{' => depth += 1,
                    '}' if depth > 0 => depth -= 1,
                    ',' if depth == 0 => {
                        choices.push(text(&c[from..i]));
                        from = i + 1;
                    }
                    '}' => {
                        choices.push(text(&c[from..i]));
                        break;
                    }
                    _ => {}
                }
            }
            let whole = |x: String| spell(&format!("{}{x}{}", text(&c[..open]), text(&c[i + 1..])));
            choices.into_iter().flat_map(whole).collect()
        }

        fn same(a: char, b: char, fold: bool) -> bool {
            a == b || fold && a.to_lowercase().eq(b.to_lowercase())
        }

        fn part(p: &[char], s: &[char], fold: bool) -> bool {
            match p {
                [] => s.is_empty(),
                ['*', rest @ ..] => (0..=s.len()).any(|i| part(rest, &s[i..], fold)),
                ['?', rest @ ..] => !s.is_empty() && part(rest, &s[1..], fold),
                ['[', rest @ ..] => {
                    let not = matches!(rest[0], '!' | '^');
                    let rest = &rest[usize::from(not)..];
                    let end = 1 + rest[1..].iter().position(|c| *c == ']').unwrap();
                    let mut has = false;
                    let mut m = &rest[..end];
                    while let [a, tail @ ..] = m {
                        (has, m) = match tail {
                            ['-', b, tail @ ..] => {
                                let in_it = |c: char| *a <= c && c <= *b;
                                let hit = s.first().is_some_and(|c| {
                                    in_it(*c)
                                        || fold
                                            && (c.to_lowercase().any(in_it)
                                                || c.to_uppercase().any(in_it))
                                });
                                (has || hit, tail)
                            }
                            _ => (has || s.first().is_some_and(|c| same(*a, *c, fold)), tail),
                        };
                    }
                    !s.is_empty() && has != not && part(&rest[end + 1..], &s[1..], fold)
                }
                [c, rest @ ..] => {
                    s.first().is_some_and(|x| same(*c, *x, fold)) && part(rest, &s[1..], fold)
                }
            }
        }

        fn parts(p: &[&str], s: &[&str], fold: bool) -> bool {
            let chars = |x: &str| x.chars().collect::<Vec<_>>();
            match p {
                [] => s.is_empty(),
                // What is in a folder, so something.
                ["**"] => !s.is_empty(),
                ["**", rest @ ..] => (0..=s.len()).any(|i| parts(rest, &s[i..], fold)),
                [one, rest @ ..] => {
                    !s.is_empty()
                        && part(&chars(one), &chars(s[0]), fold)
                        && parts(rest, &s[1..], fold)
                }
            }
        }

        pub fn matches(rule: &str, path: &str, closes: bool) -> bool {
            let whole = rule.trim_matches('/');
            let whole = if whole.is_empty() { "**" } else { whole };
            let s: Vec<&str> = path.split('/').collect();
            // It, or a folder that it is in.
            spell(whole).iter().any(|one| {
                // To close, a choice is a rule of its own; to open, it is
                // held to the root by any `/` in the rule.
                let (rule_of, p) = match closes {
                    true => (one.as_str(), one.trim_matches('/')),
                    false => (whole, one.as_str()),
                };
                let deep = !rule.starts_with('/')
                    && !(closes && one.starts_with('/'))
                    && !rule_of.trim_matches('/').contains('/');
                let p = if deep { format!("**/{p}") } else { p.into() };
                let p: Vec<&str> = p.split('/').collect();
                (1..=s.len()).any(|i| parts(&p, &s[..i], closes))
            })
        }
    }

    fn says(rule: &str, path: &str) -> bool {
        Pattern::path(rule, true).unwrap().is_match(path)
    }

    #[test]
    fn an_empty_choice_is_a_choice() {
        for rule in [
            "{,old-}secret/**",
            "{old-,}secret/**",
            "secret/k{,.bak}",
            "**{,/x}",
            "{a,{,b}}secret/**",
            "secret{,/**}",
            "{,**/}secret/**",
        ] {
            assert!(says(rule, "secret/k"), "{rule}");
        }
        assert!(says("{,old-}secret/**", "old-secret/k"));
        assert!(!says("{,old-}secret/**", "new-secret/k"));
    }

    /// Closing, each choice is a rule of its own; opening, none reaches
    /// further than the whole rule says at the least.
    #[test]
    fn a_folder_in_one_choice_does_not_hold_the_others_to_the_root() {
        assert!(says("{secret,a/b}", "docs/secret/k"));
        assert!(says("{secret,a/b}", "a/b"));
        assert!(!says("{secret,a/b}", "docs/a/b"));
        assert!(says("secret{,/}", "docs/secret"));
        assert!(!says("/{secret,a/b}", "docs/secret/k"));
        let open = |p: &str| Pattern::path("{docs,a/b}", false).unwrap().is_match(p);
        assert!(open("docs/k") && open("a/b/k") && !open("x/docs/k"));
    }

    #[test]
    fn any_folders_beside_a_brace_are_any_folders() {
        for (rule, path) in [
            ("{**/secret,x}/k", "a/b/secret/k"),
            ("{**,x}/k", "a/b/k"),
            ("a/{**/k,z}", "a/b/c/k"),
            ("a/{**,z}", "a/b/c"),
        ] {
            assert!(says(rule, path), "{rule} {path}");
        }
    }

    #[test]
    fn characters_are_characters_and_case_is_every_letters() {
        assert!(says("draft?", "draft\u{e9}"));
        assert!(says("draft[!0-9]", "draft\u{e9}"));
        assert!(says("[!a]", "\u{65e5}"));
        assert!(says("\u{c9}cole/**", "\u{e9}cole/k"));
        // Written in two characters, as macOS has it, in either of them.
        assert!(says("e\u{301}cole/**", "\u{e9}cole/k"));
        assert!(says("\u{e9}cole/**", "e\u{301}cole/k"));
        assert!(!Pattern::path("A", false).unwrap().is_match("a"));
    }

    /// The same letters as a regular expression that ignores case itself.
    #[test]
    fn letters_are_the_same_in_both_cases_as_for_regex() {
        let alone = |c: &char| cases().binary_search_by_key(c, |e| e.0).is_err();
        let mut set = String::new();
        // Its tables can be a year behind those here.
        let new = Regex::new(r"^\p{Cn}$").unwrap();
        let new = |c: &char| new.is_match(&c.to_string());
        for (c, others) in cases() {
            let re = Regex::new(&format!("(?i)^\\x{{{:x}}}$", *c as u32)).unwrap();
            for o in others {
                assert!(
                    re.is_match(&o.to_string()) || new(c) || new(o),
                    "{c:?} {o:?}"
                );
            }
        }
        let rest: Vec<char> = ('\0'..=char::MAX).filter(alone).collect();
        for c in &rest {
            let _ = write!(set, "\\x{{{:x}}}", *c as u32);
        }
        let re = RegexBuilder::new(&format!("(?i)^[{set}]$"))
            .size_limit(1 << 28)
            .build()
            .unwrap();
        for (c, _) in cases() {
            assert!(!re.is_match(&c.to_string()), "{c:?} has more");
        }
    }

    #[test]
    fn what_cannot_be_read_is_an_error() {
        for rule in ["{a", "a}", "{a,{b}", "[a", "[z-a]", "[9-/-z]", "a\\"] {
            assert!(Pattern::path(rule, true).is_err(), "{rule}");
        }
        let many = "{a,b}".repeat(12);
        assert!(Pattern::path(&many, true).is_err());
    }

    #[test]
    fn a_name_has_no_folders() {
        let n = |p: &str, s: &str| Pattern::name(p).unwrap().is_match(s);
        assert!(n("*", "a/b"));
        assert!(n("claude{,-*}", "claude"));
        assert!(n("claude{,-*}", "claude-2"));
        assert!(n("[!x]*", "a/b"));
        assert!(!n("claude", "claude-2"));
    }

    fn path() -> impl Strategy<Value = String> {
        let part = prop::sample::select(vec![
            "a", "b", "A", "ab", "ba", "-", "]", "}", "a,b", "\u{e9}", "\u{c9}", "a\u{e9}", ".a",
            "**", "a b", "\u{65e5}",
        ]);
        prop::collection::vec(part, 1..5).prop_map(|p| p.join("/"))
    }

    fn rule() -> impl Strategy<Value = String> {
        let bit = prop::sample::select(vec![
            "a", "b", "A", "/", "/", "*", "**", "?", "[ab]", "[!a]", "[^b-c]", "[]a]", "[a-]",
            "[!-a]", "{", "{,", ",", ",", "}", "}", "{a,b}", "{,a}", "{a,}", "{}", "\u{e9}", ".",
            "-", "/**/", "**/", "/**", "[,}]",
        ]);
        prop::collection::vec(bit, 1..9).prop_map(|b| b.concat())
    }

    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, cases: 6000, ..<_>::default() })]

        /// Two readers written apart agree on whatever is accepted.
        #[test]
        fn it_means_what_the_plain_reading_means(
            rule in rule(), paths in prop::collection::vec(path(), 20), fold: bool,
        ) {
            // Parts that are empty are refused by both rules files.
            let Ok(p) = Pattern::path(&rule, fold) else { return Ok(()) };
            for path in &paths {
                prop_assert_eq!(p.is_match(path), plain::matches(&rule, path, fold), "{} {}", rule, path);
            }
        }

        /// And with globset where that has no doubts: no braces, one byte
        /// to a character.
        #[test]
        fn without_braces_it_is_what_it_was(
            rule in "/?(\\*\\*/)?([ab*?.]|\\[ab\\]|\\[!a\\]){1,3}(/\\*\\*)?(/[ab*?]{1,3}){0,2}(/\\*\\*)?/?",
            paths in prop::collection::vec("[abAB.]{1,2}(/[abAB.]{1,2}){0,3}", 20), fold: bool,
        ) {
            let top = rule.trim_matches('/');
            let top = if rule.starts_with('/') || top.contains('/') { top.into() } else { format!("**/{top}") };
            let old = |p: &str| {
                let mut b = globset::GlobBuilder::new(p);
                b.literal_separator(true).case_insensitive(fold).build().unwrap().compile_matcher()
            };
            let (it, under) = (old(&top), old(&format!("{top}/**")));
            let new = Pattern::path(&rule, fold).unwrap();
            for p in &paths {
                prop_assert_eq!(new.is_match(p), it.is_match(p) || under.is_match(p), "{} {}", rule, p);
            }
        }
    }
}
