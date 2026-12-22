//! Whether a part of a `private` rule can match any name SourceControl
//! stores (issue #84). [`crate::repo::bad_component`] refuses some names
//! everywhere, such as Windows short names (`SECRE~1`) and device names
//! (`con.txt`), so a rule that can only match those protects nothing. On
//! Windows `SECRE~1` even opens the folder with the long name, which the
//! rule then misses.
//!
//! A part can hold `*`, `?` and `[...]` classes, so it is not enough to look
//! at its text: `com[1-9]` can match device names only, `com?` can match
//! `comx` too. This reads the part one item at a time and keeps the set of
//! kinds of name it can have matched so far; at the end, some kind must be
//! storable.

use crate::repo::bad_component;
use std::sync::LazyLock;

/// Why no stored name matches a part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Never {
    /// Every name it matches holds `~` and a digit.
    ShortName,
    /// Every name it matches is a Windows device name.
    Device,
    /// It only matches `.git` or `.sc`.
    OwnFolder,
    /// Every name it matches is empty or ends in `.` or a space.
    Ending,
}

/// A `[...]` class of the rule.
pub(super) struct ClassSet {
    /// Its text, for messages.
    pub(super) text: String,
    /// The kinds of name after one character it matches, by kind.
    next: Vec<u32>,
}

impl ClassSet {
    /// The class written `text`, which matches the ASCII characters whose
    /// bit is set in `members`. Worked out once here, since a rule can spell
    /// out the same class in 1,024 alternatives.
    pub(super) fn new(text: &str, mut members: u128) -> ClassSet {
        let kinds = &*KINDS;
        let mut alike = 0u128;
        while members != 0 {
            alike |= 1 << kinds.alike[members.trailing_zeros() as usize];
            members &= members - 1;
        }
        ClassSet {
            text: text.to_string(),
            next: kinds.next.iter().map(|n| after(n, alike)).collect(),
        }
    }
}

/// The kinds `next` gives for the characters in `members`.
fn after(next: &[u8; 128], mut members: u128) -> u32 {
    let mut kinds = 0;
    while members != 0 {
        kinds |= 1 << next[members.trailing_zeros() as usize];
        members &= members - 1;
    }
    kinds
}

/// Classes stand in a rule as single characters from here on (a private use
/// plane), so the brace scan reads each as one character.
const FIRST_CLASS: u32 = 0x10_0000;

/// The character that stands for class number `k` of a rule.
pub(super) fn class_char(k: usize) -> char {
    u32::try_from(k)
        .ok()
        .and_then(|k| char::from_u32(FIRST_CLASS + k))
        .unwrap_or('x')
}

/// Whether `c`, written literally in a rule, would be read as a class.
pub(super) fn looks_like_class(c: char) -> bool {
    u32::from(c) >= FIRST_CLASS
}

/// The class `c` stands for, if it stands for one.
pub(super) fn class_of(c: char, classes: &[ClassSet]) -> Option<&ClassSet> {
    let k = u32::from(c).checked_sub(FIRST_CLASS)?;
    classes.get(usize::try_from(k).ok()?)
}

/// Names `bad_component` refuses as a whole or as what comes before the
/// first `.`, with every digit as `1`.
const WORDS: [&str; 8] = [".git", ".sc", "aux", "con", "nul", "prn", "com1", "lpt1"];

/// Every kind of name that matters, as a bit in a `u32`.
struct Kinds {
    /// A name of each kind; what follows it is judged the same for all names
    /// of that kind.
    names: Vec<String>,
    /// The kind after one more character, by kind and by ASCII character.
    next: Vec<[u8; 128]>,
    /// For each ASCII character, the first one that every kind reads alike.
    alike: Vec<u8>,
    /// The kinds after one character of any sort, by kind.
    one: Vec<u32>,
    /// The kinds a stored name can be of.
    storable: u32,
}

/// Kinds with no name of their own: nothing that follows makes the name
/// storable again.
const SHORT: usize = 30;
const DEVICE: usize = 31;

/// The kind of `name`, given the kinds that have a name.
fn kind(names: &[String], name: &str) -> usize {
    let name: String = name
        .chars()
        .map(|c| match c {
            '0'..='9' => '1',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    let named = |n: &str| names.iter().position(|k| k == n);
    if name.contains("~1") {
        return SHORT;
    }
    if let Some(k) = named(&name) {
        return k;
    }
    // Not the start of a word any more, so only its end matters, unless it
    // is a device name with an extension.
    if let Some((stem, _)) = name.split_once('.')
        && WORDS.contains(&stem)
    {
        return DEVICE;
    }
    let end = match name.chars().last() {
        Some('~') => "x~",
        Some('.' | ' ') => "x.",
        _ => "x",
    };
    named(end).unwrap_or(DEVICE)
}

static KINDS: LazyLock<Kinds> = LazyLock::new(|| {
    let mut names: Vec<String> = ["", "x", "x~", "x."].map(String::from).to_vec();
    for w in WORDS {
        for end in 1..=w.len() {
            if !names.iter().any(|n| n == &w[..end]) {
                names.push(w[..end].to_string());
            }
        }
    }
    let next: Vec<[u8; 128]> = names
        .iter()
        .map(|n| {
            std::array::from_fn(|c| {
                let c = char::from(u8::try_from(c).unwrap_or(b'x'));
                u8::try_from(kind(&names, &format!("{n}{c}"))).unwrap_or(DEVICE as u8)
            })
        })
        .collect();
    let alike = (0..128u8)
        .map(|c| {
            (0..c)
                .find(|&d| next.iter().all(|n| n[usize::from(c)] == n[usize::from(d)]))
                .unwrap_or(c)
        })
        .collect();
    let one = next.iter().map(|n| after(n, u128::MAX)).collect();
    let storable = names
        .iter()
        .enumerate()
        .filter(|(_, n)| !bad_component(n))
        .fold(0, |s, (k, _)| s | 1 << k);
    Kinds {
        names,
        next,
        alike,
        one,
        storable,
    }
});

/// Why no stored name matches `part` (one path part of a `private` rule, its
/// classes written with [`class_char`]), or `None` when one can. Case does
/// not count, as in a `private` rule.
pub(super) fn never_stored(part: &str, classes: &[ClassSet]) -> Option<Never> {
    let kinds = &*KINDS;
    let dead = 1u32 << SHORT | 1 << DEVICE;
    let mut now = 1u32; // the empty name
    for c in part.chars() {
        let mut then = now & dead;
        let mut left = now & !dead;
        while left != 0 {
            let k = left.trailing_zeros() as usize;
            left &= left - 1;
            then |= match c {
                // `*` is read as one character too: if some text in its
                // place makes a storable name, one ordinary character does.
                '*' | '?' => kinds.one[k],
                c if c.is_ascii() => 1 << kinds.next[k][c as usize],
                // Outside ASCII every character reads alike.
                c => match class_of(c, classes) {
                    Some(class) => class.next[k],
                    None => 1 << kinds.next[k][usize::from(b'x')],
                },
            };
        }
        now = then;
    }
    if now & kinds.storable != 0 {
        return None;
    }
    // A kind that is only wrong in how it ends comes first: `*.` matches
    // `con.` too, but its dot is what to fix.
    let has = |k: usize| now & 1 << k != 0;
    let named = |f: fn(&str) -> bool| (0..kinds.names.len()).any(|k| has(k) && f(&kinds.names[k]));
    Some(if named(|n| !WORDS.contains(&n)) {
        Never::Ending
    } else if has(SHORT) {
        Never::ShortName
    } else if has(DEVICE) || named(|n| !n.starts_with('.')) {
        Never::Device
    } else {
        Never::OwnFolder
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads a part whose classes are written `[abc]` (no ranges).
    fn read(part: &str) -> Option<Never> {
        let (mut out, mut classes) = (String::new(), Vec::new());
        let mut rest = part;
        while let Some((before, after)) = rest.split_once('[') {
            let (body, after) = after.split_once(']').unwrap();
            let members = body.bytes().fold(0u128, |m, b| m | 1 << b);
            out.push_str(before);
            out.push(class_char(classes.len()));
            classes.push(ClassSet::new(&format!("[{body}]"), members));
            rest = after;
        }
        out.push_str(rest);
        never_stored(&out, &classes)
    }

    #[test]
    fn says_why() {
        for (part, why) in [
            ("SECRE~1", Some(Never::ShortName)),
            ("*~[12]*", Some(Never::ShortName)),
            ("con.a~1", Some(Never::Device)),
            ("Com[19].*", Some(Never::Device)),
            ("nul", Some(Never::Device)),
            (".GIT", Some(Never::OwnFolder)),
            ("*.", Some(Never::Ending)),
            ("a[. ]", Some(Never::Ending)),
            ("..", Some(Never::Ending)),
            ("", Some(Never::Ending)),
            ("com[1x]", None),
            ("~*1", None),
            ("**", None),
        ] {
            assert_eq!(read(part), why, "{part:?}");
        }
    }

    /// Every part of up to 5 items over the characters that matter agrees
    /// with trying every name of up to 5 characters (a longer one adds
    /// nothing for so short a part): a part is refused only
    /// if `bad_component` refuses each name it matches.
    #[test]
    fn agrees_with_bad_component() {
        // `x` stands for every other character, `1` for every digit.
        let letters = ["c", "o", "n", "m", "1", "~", ".", "x"];
        let mut names = vec![String::new()];
        let mut good: Vec<Vec<u8>> = Vec::new();
        for _ in 0..5 {
            names = names
                .iter()
                .flat_map(|n| letters.iter().map(move |l| format!("{n}{l}")))
                .collect();
            good.extend(
                names
                    .iter()
                    .filter(|n| !bad_component(n))
                    .map(|n| n.clone().into_bytes()),
            );
        }
        fn matches(part: &[u8], name: &[u8]) -> bool {
            match (part.first(), name.first()) {
                (None, None) => true,
                (Some(b'*'), _) => {
                    matches(&part[1..], name) || (!name.is_empty() && matches(part, &name[1..]))
                }
                (Some(b'?'), Some(_)) => matches(&part[1..], &name[1..]),
                (Some(p), Some(n)) => p == n && matches(&part[1..], &name[1..]),
                _ => false,
            }
        }
        // A pseudo-random sample: all of them would take minutes.
        let items = *b"conm1~.x*?";
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let (mut refused, mut accepted) = (0, 0);
        for _ in 0..3_000 {
            let mut part = Vec::new();
            for _ in 0..5 {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                part.push(items[(s % 10) as usize]);
            }
            part.truncate(1 + (s >> 32) as usize % 5);
            let text = String::from_utf8(part.clone()).unwrap();
            let storable = good.iter().any(|n| matches(&part, n));
            assert_eq!(never_stored(&text, &[]).is_none(), storable, "{text:?}");
            if storable {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
        assert!(refused > 200 && accepted > 1_000, "{refused} {accepted}");
    }
}
