//! Whether new rules let everyone read a path that the old ones kept closed,
//! for any path there could be, not only for files that are there.
//!
//! Every rule is a regular expression over paths, so all of them together
//! are one finite automaton: each of its states says which rules match a
//! path that ends there, and so what the old and the new rules make of it.
//! Looking at every state is looking at every path.

use super::{Agreed, Class, Merged, Policy, Rule, Step};
use regex_automata::dfa::{Automaton, StartKind, dense};
use regex_automata::nfa::thompson;
use regex_automata::{Anchored, Input, MatchKind};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

/// A path a commit can store, as far as it matters here: no empty part, no
/// control character, `:` or `\`, and no part that ends in a dot or a space
/// (so no `.` or `..` either).
const STORABLE: &str = r"^(?:[^/:\\\x00-\x1f\x7f]*[^/:\\\x00-\x1f\x7f. ]/)*[^/:\\\x00-\x1f\x7f]*[^/:\\\x00-\x1f\x7f. ]$";

/// Most memory to spend. Rules that need more count as opening something.
const MEMORY: usize = 16 << 20;

/// Longest pair of rule lists that [`only_closes`] compares, multiplied.
const LISTS: usize = 4_000_000;

/// What `new` lets everyone read that was closed: a line for each pair of
/// rules, the one that kept it closed and the one that opens it. Empty:
/// nothing.
///
/// Closed is what `old` kept private or never stored, unless one of the
/// `agreed` commits opened it. In a merge it is also what the other side
/// closed since the two parted, though it is open on this side.
///
/// The built-in `never` names are not looked at, so taking away a rule that
/// only repeats one of them counts as opening it.
pub(super) fn opened(
    old: &Policy,
    merged: Option<&Merged>,
    agreed: &[Agreed],
    new: &Policy,
) -> Vec<String> {
    if only_closes(old, new) && merged.is_none_or(|m| only_closes(&m.theirs, new)) {
        return vec![];
    }
    match pairs(old, merged, agreed, new) {
        Some(p) => p.into_keys().collect(),
        None => vec!["something: these rules are too many or too intricate to compare".into()],
    }
}

/// `new` is `old` with some `public` rules taken out and some others put
/// in, which opens nothing: the quick answer to most changes, and the only
/// one for very many rules.
fn only_closes(old: &Policy, new: &Policy) -> bool {
    let (old, new) = (&old.rules, &new.rules);
    if (old.len() + 1).saturating_mul(new.len() + 1) > LISTS {
        return false;
    }
    let public = |r: &Rule| r.class == Class::Public;
    // `can[i]`: the first i old rules become the new ones so far.
    let mut can = vec![true; old.len() + 1];
    for i in 0..old.len() {
        can[i + 1] = can[i] && public(&old[i]);
    }
    for n in new {
        let before = std::mem::take(&mut can);
        can = vec![before[0] && !public(n); old.len() + 1];
        for (i, o) in old.iter().enumerate() {
            can[i + 1] = (before[i] && o.text == n.text)
                || (before[i + 1] && !public(n))
                || (can[i] && public(o));
        }
    }
    can[old.len()]
}

/// Rules by the numbers of their patterns.
struct Numbered<'a>(&'a [Rule], Vec<usize>);

impl<'a> Numbered<'a> {
    /// The rule that decides about a path that the patterns `end` match: the
    /// last one, as in `Policy::classify`.
    fn last(&self, end: &BTreeSet<usize>) -> Option<&'a Rule> {
        let i = self.1.iter().rposition(|i| end.contains(i))?;
        self.0.get(i)
    }

    /// That rule as it is written.
    fn words(&self, end: &BTreeSet<usize>) -> Option<&'a str> {
        self.last(end).map(|r| r.text.as_str())
    }

    fn open(&self, end: &BTreeSet<usize>) -> bool {
        self.last(end).is_some_and(|r| r.class == Class::Public)
    }
}

/// A [`Step`] by the numbers of its rules.
type Numbers = (Vec<usize>, Option<usize>);

/// [`opened`], each with a path that shows it. `None`: too much to compare.
fn pairs<'a>(
    old: &'a Policy,
    merged: Option<&'a Merged>,
    agreed: &'a [Agreed],
    new: &'a Policy,
) -> Option<BTreeMap<String, Vec<u8>>> {
    // A rules file is no question: rules have to be written somewhere, and
    // `public .sc-visibility` names it in every folder (and what is under a
    // folder of that name).
    let own = format!("^(?:.*/)?{}(?:/.*)?$", regex::escape(super::POLICY_FILE));
    let mut patterns = vec![STORABLE.to_string(), own];
    let mut ids: HashMap<String, usize> = HashMap::new();
    let mut add = |regex: &str| -> usize {
        *ids.entry(regex.to_string()).or_insert_with(|| {
            patterns.push(regex.to_string());
            patterns.len() - 1
        })
    };
    let mut number = |p: &'a Policy| -> Numbered<'a> {
        let of = |r: &Rule| add(r.pattern.regex());
        Numbered(&p.rules, p.rules.iter().map(of).collect())
    };
    let news = number(new);
    let olds = number(old);
    let merges = merged.map(|m| (number(&m.theirs), m.base.as_ref().map(&mut number)));
    // What commits and branches share is numbered once: `all[i]`.
    let (mut all, mut known) = (Vec::<Numbered>::new(), HashMap::new());
    let mut shared = |p: &'a Rc<Policy>| -> usize {
        *known.entry(Rc::as_ptr(p)).or_insert_with(|| {
            all.push(number(p));
            all.len() - 1
        })
    };
    let mut steps: HashMap<*const Step, Rc<Numbers>> = HashMap::new();
    let mut step = |s: &'a Rc<Step>| {
        let is = steps.entry(Rc::as_ptr(s)).or_insert_with(|| {
            let from = s.from.iter().map(&mut shared).collect();
            Rc::new((from, s.to.as_ref().map(&mut shared)))
        });
        is.clone()
    };
    let mut said = Vec::new();
    for a in agreed {
        let yes = step(&a.yes);
        let after: Vec<_> = a.closed_after.iter().map(&mut step).collect();
        said.push((yes, after, &a.given_at));
    }
    let mut agreed = Vec::new();
    for (yes, after, given_at) in said {
        let mut there = Vec::new();
        for branches in given_at {
            let mut of = Vec::new();
            for g in branches {
                let opened = g.opened.as_ref().map(|(o, n)| (shared(o), shared(n)));
                of.push((shared(&g.now), opened));
            }
            there.push(of);
        }
        agreed.push((yes, after, there));
    }

    let mut out = BTreeMap::new();
    for (end, path) in ends(&patterns)? {
        if !end.contains(&0) || end.contains(&1) {
            continue;
        }
        let open = |n: &Numbered| n.open(&end);
        let Some(by) = news.last(&end).filter(|_| open(&news)) else {
            continue;
        };
        // Did somebody say yes on the way to what kept this closed there, and
        // does that still stand?
        // It was for what kept this closed then. A rule that closes it there
        // and was not there then is one they never saw.
        let seen = RefCell::new(vec![None; all.len()]);
        // The rule of `all[i]` that decides about this path.
        let last = |i: usize| -> Option<&Rule> {
            *seen.borrow_mut()[i].get_or_insert_with(|| all[i].last(&end))
        };
        let is_open = |i: &usize| last(*i).is_some_and(|r| r.class == Class::Public);
        let agreed = |closed: &Numbered| {
            let there = closed.words(&end);
            let opens = |(from, to): &Numbers| {
                to.as_ref().is_some_and(is_open)
                    && (from.iter())
                        .any(|f| !is_open(f) && last(*f).map(|r| r.text.as_str()) == there)
            };
            let closes = |(from, to): &Numbers| {
                !to.as_ref().is_some_and(is_open) && from.iter().any(is_open)
            };
            // Where it was given or taken in, some branch is still open by it.
            let stands = |branches: &Vec<(usize, Option<(usize, usize)>)>| {
                branches.iter().any(|(now, opened)| {
                    is_open(now) && (opened.as_ref()).is_none_or(|(o, n)| !is_open(o) && is_open(n))
                })
            };
            agreed.iter().any(|(yes, after, there)| {
                opens(yes) && !after.iter().any(|a| closes(a)) && there.iter().all(stands)
            })
        };
        // Closed here, or by the other side since the two parted. A yes to
        // one is none to the other.
        let theirs = merges
            .as_ref()
            .filter(|(_, base)| base.as_ref().is_none_or(open));
        let Some(was) = [Some(&olds), theirs.map(|(t, _)| t)]
            .into_iter()
            .flatten()
            .find(|c| !open(c) && !agreed(c))
            .map(|c| c.last(&end))
        else {
            continue;
        };
        let what = match was {
            Some(r) => format!("what `{}` kept closed", r.text),
            None => "what no rule named, so was private".into(),
        };
        out.entry(format!("{what} (now `{}`)", by.text))
            .or_insert(path);
    }
    Some(out)
}

/// The sets of `patterns` that match a path together, each with a shortest
/// path that they do match. `None`: that takes more than [`MEMORY`].
fn ends(patterns: &[String]) -> Option<BTreeMap<BTreeSet<usize>, Vec<u8>>> {
    let dfa = dense::Builder::new()
        .thompson(thompson::Config::new().nfa_size_limit(Some(MEMORY)))
        .configure(
            dense::Config::new()
                .match_kind(MatchKind::All)
                .start_kind(StartKind::Anchored)
                .dfa_size_limit(Some(MEMORY))
                .determinize_size_limit(Some(MEMORY)),
        )
        .build_many(patterns)
        .ok()?;
    let start = dfa
        .start_state_forward(&Input::new("").anchored(Anchored::Yes))
        .ok()?;
    let bytes: Vec<u8> = dfa
        .byte_classes()
        .representatives(0..=u8::MAX)
        .filter_map(|b| b.as_u8())
        .collect();
    // From which state each was first reached, and with which byte.
    let mut from = HashMap::from([(start, None)]);
    let mut todo = VecDeque::from([start]);
    let mut out = BTreeMap::new();
    while let Some(s) = todo.pop_front() {
        let end = dfa.next_eoi_state(s);
        if dfa.is_match_state(end) {
            let set = (0..dfa.match_len(end))
                .map(|i| dfa.match_pattern(end, i).as_usize())
                .collect();
            out.entry(set).or_insert_with(|| {
                let (mut path, mut at) = (vec![], s);
                while let Some((before, b)) = from[&at] {
                    path.push(b);
                    at = before;
                }
                path.reverse();
                path
            });
        }
        for &b in &bytes {
            let next = dfa.next_state(s, b);
            if !dfa.is_dead_state(next) && !from.contains_key(&next) {
                from.insert(next, Some((s, b)));
                todo.push_back(next);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opened(old: &str, new: &str) -> Vec<String> {
        let p = |t| Policy::parse(t).unwrap();
        super::opened(&p(old), None, &[], &p(new))
    }

    #[test]
    fn what_a_rule_kept_closed_is_named_with_what_opens_it() {
        assert_eq!(
            opened("public **\nprivate plans/**\n", "public **\n"),
            ["what `private plans/**` kept closed (now `public **`)"]
        );
        assert_eq!(
            opened("public src/**\n", "public src/**\npublic docs/**\n"),
            ["what no rule named, so was private (now `public docs/**`)"]
        );
    }

    #[test]
    fn what_opens_nothing_is_not_asked_about() {
        let base = "public **\nprivate plans/**\nnever *.psd\n";
        for new in [
            base,
            "# a word\npublic **\n\nprivate plans/**\nnever *.psd\n",
            "public **\nprivate plans/**\nnever *.psd\nprivate art/**\n",
            "private plans/**\n",
            "",
            // Another way to say the same.
            "public **\nprivate plans/*\nnever *.psd\n",
            "public **\nprivate plans/\nnever **/*.psd\n",
            "public **\nprivate {plans,art}/**\nnever *.psd\n",
            "public **\nnever plans/**\nnever *.psd\n",
            // Public again, but only what was.
            "public **\nprivate plans/**\nnever *.psd\npublic src/**\nnever *.psd\n",
        ] {
            assert_eq!(opened(base, new), [""; 0], "{new}");
        }
    }

    #[test]
    fn every_way_to_open_something_is_seen() {
        let base = "public **\nprivate plans/**\nnever *.psd\n";
        for new in [
            "public **\n",
            "public **\nprivate plans/**\n",
            "private plans/**\nnever *.psd\npublic **\n",
            "public **\nprivate plans/**\nnever *.psd\npublic plans/x\n",
            "public **\nprivate plans/a**\nnever *.psd\n",
            "public **\nprivate /plans/**\nnever /*.psd\n",
            "public **\nprivate plans/**\nnever *.psd\npublic **/plans\n",
            // A public rule minds case, and the ones that close do not.
            "public **\nprivate plans/**\nnever *.psd\npublic PLANS/**\n",
        ] {
            assert_ne!(opened(base, new), [""; 0], "{new}");
        }
    }

    const OPEN: &str = "public **\n";
    const SHUT: &str = "public **\nprivate plans/**\n";

    fn step(from: &[&str], to: &str) -> Rc<Step> {
        let p = |t: &&str| Rc::new(Policy::parse(t).unwrap());
        Rc::new(Step {
            from: from.iter().map(p).collect(),
            to: Some(p(&to)),
        })
    }

    #[test]
    fn in_a_merge_the_side_that_closed_something_since_is_heard() {
        let p = |t| Policy::parse(t).unwrap();
        let asks = |ours, theirs, base: Option<_>, yes: bool| {
            let m = Merged {
                theirs: p(theirs),
                base: base.map(p),
            };
            let agreed = yes.then(|| Agreed {
                yes: step(&[SHUT], OPEN),
                ..Default::default()
            });
            let agreed: Vec<_> = agreed.into_iter().collect();
            !super::opened(&p(ours), Some(&m), &agreed, &p(OPEN)).is_empty()
        };
        for base in [Some(OPEN), Some(SHUT), None] {
            assert!(asks(SHUT, SHUT, base, false), "opened by the merge itself");
            assert!(asks(SHUT, OPEN, base, false), "nobody said yes: {base:?}");
            assert!(!asks(SHUT, OPEN, base, true), "opened there: {base:?}");
            assert!(!asks(OPEN, OPEN, base, false), "open on both sides");
        }
        assert!(asks(OPEN, SHUT, Some(OPEN), false), "closed there since");
        assert!(asks(OPEN, SHUT, None, false), "they share nothing");
        assert!(!asks(OPEN, SHUT, Some(SHUT), false), "opened here since");
    }

    #[test]
    fn a_yes_is_for_what_it_opened_and_until_that_is_closed_again() {
        let p = |t| Policy::parse(t).unwrap();
        let both = "public **\nprivate plans/**\nprivate art/**\n";
        let asks = |old, new, agreed: Vec<(Rc<Step>, Vec<Rc<Step>>)>| {
            let agreed: Vec<_> = agreed
                .into_iter()
                .map(|(yes, closed_after)| Agreed {
                    yes,
                    closed_after,
                    ..Default::default()
                })
                .collect();
            !super::opened(&p(old), None, &agreed, &p(new)).is_empty()
        };
        assert!(!asks(SHUT, OPEN, vec![(step(&[SHUT], OPEN), vec![])]));
        // One of two things, or something else.
        let plans = || step(&[both], "public **\nprivate art/**\n");
        let art = || step(&[both], SHUT);
        assert!(asks(both, OPEN, vec![(plans(), vec![])]));
        assert!(!asks(both, OPEN, vec![(plans(), vec![]), (art(), vec![])]));
        assert!(asks(SHUT, OPEN, vec![(art(), vec![])]));
        // It was open already where that commit was made.
        assert!(asks(SHUT, OPEN, vec![(step(&[OPEN], OPEN), vec![])]));
        assert!(!asks(SHUT, OPEN, vec![(step(&[OPEN, SHUT], OPEN), vec![])]));
        // Another rule closes a part of it here, that nobody was shown.
        let part = "public **\nprivate plans/**\nprivate plans/x/**\n";
        let yes = || (step(&[SHUT], OPEN), vec![]);
        assert!(asks(part, OPEN, vec![yes()]));
        assert!(!asks(part, "public **\nprivate plans/x/**\n", vec![yes()]));
        // Closed again later, or something else was.
        let close = || step(&[OPEN], SHUT);
        assert!(asks(SHUT, OPEN, vec![(step(&[SHUT], OPEN), vec![close()])]));
        let other = || step(&[OPEN], "public **\nprivate art/**\n");
        assert!(!asks(
            SHUT,
            OPEN,
            vec![(step(&[SHUT], OPEN), vec![other()])]
        ));
    }

    /// Against `classify`, on many paths under made-up rules.
    #[test]
    fn it_agrees_with_what_the_rules_say_of_each_path() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestRunner};
        let part = prop::sample::select(vec![
            "a", "b", "*", "**", "?", "a*", "*b", "[ab]", "[!a]", "{a,b/a}", "A", ".env", "\u{e9}",
        ]);
        let glob = (
            any::<bool>(),
            prop::collection::vec(part, 1..4),
            any::<bool>(),
        )
            .prop_map(|(root, parts, dir)| {
                let (r, d) = (if root { "/" } else { "" }, if dir { "/" } else { "" });
                format!("{r}{}{d}", parts.join("/"))
            });
        let class = prop::sample::select(vec!["public", "public", "private", "never"]);
        let rules = prop::collection::vec((class, glob), 0..5).prop_map(|r| {
            let lines = r.iter().map(|(c, g)| format!("{c} {g}\n"));
            lines.collect::<String>()
        });
        let names = ["a", "b", "A", "ab", "ba", "c", ".env", "\u{e9}"];
        let mut paths: Vec<String> = names.map(String::from).to_vec();
        for _ in 0..2 {
            let deeper: Vec<String> = paths
                .iter()
                .flat_map(|p| names.map(|n| format!("{p}/{n}")))
                .collect();
            paths.extend(deeper);
        }
        let mut runner = TestRunner::new(Config::with_cases(150));
        runner
            .run(&(rules.clone(), rules), |(old, new)| {
                let (Ok(old), Ok(new)) = (Policy::parse(&old), Policy::parse(&new)) else {
                    return Ok(());
                };
                let found = paths
                    .iter()
                    .find(|p| new.classify(p) == Class::Public && old.classify(p) != Class::Public);
                let told = super::opened(&old, None, &[], &new);
                // Every pair comes with a path that shows it, so the other
                // way round is checked too.
                prop_assert!(found.is_none() || !told.is_empty(), "{found:?}");
                prop_assert!(
                    !only_closes(&old, &new) || pairs(&old, None, &[], &new).unwrap().is_empty()
                );
                for (pair, path) in pairs(&old, None, &[], &new).unwrap() {
                    let path = String::from_utf8_lossy(&path).into_owned();
                    let builtin = new.never.is_match(&path) || path.contains('\u{fffd}');
                    prop_assert!(
                        builtin
                            || new.classify(&path) == Class::Public
                                && old.classify(&path) != Class::Public,
                        "{pair}: {path:?}"
                    );
                }
                Ok(())
            })
            .unwrap();
    }

    /// Rules are read from commits that others made: never slow, and what
    /// is too much is asked about.
    #[test]
    fn many_rules_end_in_time() {
        let many: String = (0..300)
            .map(|i| format!("private team{i}/**/draft*{i}/*.x{i}\n"))
            .collect();
        let old = format!("public **\n{many}");
        let t = std::time::Instant::now();
        assert_ne!(opened(&old, "public **\n"), [""; 0]);
        assert_ne!(opened(&old, &format!("{old}public team7/**\n")), [""; 0]);
        // Closing more is seen as that however many there are.
        assert_eq!(opened(&old, &format!("{old}private team7/**\n")), [""; 0]);
        eprintln!("many rules: {:?}", t.elapsed());
    }
}
