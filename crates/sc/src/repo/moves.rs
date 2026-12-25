//! The one place where a branch gets another tip.
//!
//! However the new tip came about (a commit, a merge, a push, a pull, an
//! import, an undo), its rules must not let everyone read what those at the
//! old tip kept closed, unless a person said yes to that. For a branch that
//! was never here, that is where it left the others. So [`Refs`] lets
//! nobody else change a tip, [`Repo::move_branch`] takes only a [`Cleared`]
//! move, and that comes from [`Repo::may_move`] or from a commit that asked
//! by itself. A new way to move a branch is a new [`Way`], and the test
//! below has to say what happens on it.

use super::held::MoreOpen;
use super::*;
use std::ops::Deref;
use std::rc::Rc;

/// Room in `refs.json` for the ends of removed branches, beside the 8 MB a
/// host takes for those that are there: 64 MB of it can be read.
const GONE: usize = 8 << 20;

/// The branches, and which one is current.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(super) struct Refs {
    pub head: String,
    pub branches: Tips,
    /// Where branches that were taken away ended: what is made later is
    /// compared with them as with the branches that are there.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    gone: BTreeMap<String, String>,
}

impl Refs {
    /// No branch yet; the first commit makes `head`.
    pub fn new(head: &str) -> Refs {
        Refs {
            head: head.into(),
            ..Default::default()
        }
    }

    /// Those of a carrier: a parcel says where branches of another repository
    /// are, and none of its own ever moves.
    pub fn carried(head: &str, branches: &BTreeMap<String, String>) -> Refs {
        Refs {
            branches: Tips(branches.clone()),
            ..Refs::new(head)
        }
    }

    /// Where the current branch ended, if it was here and has no commit now.
    pub fn ended(&self) -> Option<&str> {
        self.gone.get(&self.head).map(String::as_str)
    }
}

/// The newest commit of each branch. For everyone else this is to be read.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(transparent)]
pub(super) struct Tips(BTreeMap<String, String>);

impl Deref for Tips {
    type Target = BTreeMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'a> IntoIterator for &'a Tips {
    type Item = (&'a String, &'a String);
    type IntoIter = std::collections::btree_map::Iter<'a, String, String>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// Branches as they would be after a move, to judge others by. Cannot be
/// written.
pub(super) struct Pretend(Refs);

impl Pretend {
    pub fn new(refs: &Refs) -> Pretend {
        Pretend(refs.clone())
    }
    pub fn at(&mut self, branch: &str, tip: &str) {
        self.0.branches.0.insert(branch.into(), tip.into());
    }
}

impl Deref for Pretend {
    type Target = Refs;
    fn deref(&self) -> &Refs {
        &self.0
    }
}

/// How a branch moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Way {
    /// A commit, also one that ends a merge.
    Commit,
    FastForward,
    Undo,
    /// Sent here by another repository.
    Push,
    /// Merged by the repository it was sent to.
    Land,
    Pull,
    /// From Git.
    Import,
    /// Goes along with a history that was rewritten on GitHub.
    Rewritten,
    /// A new branch.
    Branch,
    /// A new branch that keeps what another one leaves.
    Backup,
    /// A scratch branch of the lander's own copy.
    Bench,
    /// Encrypted files were added to [`SEALED`].
    Seal,
    /// Taken away ([`Repo::remove_branch`]).
    Remove,
}

impl Way {
    /// What the journal calls it.
    pub(super) fn word(self) -> &'static str {
        match self {
            Way::Commit => "commit",
            Way::FastForward => "fast-forward",
            Way::Undo => "undo",
            Way::Push => "push",
            Way::Land => "land",
            Way::Pull => "pull",
            Way::Import => "import",
            Way::Rewritten => "rewritten",
            Way::Branch => "branch",
            Way::Backup => "backup",
            Way::Bench => "queue",
            Way::Seal => "seal",
            Way::Remove => "remove",
        }
    }
}

/// What a person's yes in the commits that a move brings is worth.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Yes {
    /// Nothing: an undo takes it back.
    None,
    /// What the commits say. The shared repository, where a pull gets them,
    /// has judged the rest.
    AsWritten,
    /// And it was not taken back where it was given.
    Standing,
}

/// What one question about a move read, so that many commits with a yes cost
/// no more than each of them once. Commits never change; the branches and the
/// journal are those of the moment they were first asked for.
#[derive(Default)]
struct Asked {
    /// Where the commits come from, and where they go.
    from: Seen,
    to: Seen,
    rules: Texts,
    /// The rules of a commit, as far as they can be read.
    of: HashMap<String, Rc<Policy>>,
    /// Steps by their rules. (Those are in `rules`, so the same text is the
    /// same rules.)
    steps: HashMap<(Vec<*const Policy>, *const Policy), Rc<policy::Step>>,
    /// Whether a commit's rules are not those of every parent.
    changed: HashMap<String, bool>,
    /// Commits that an undo took away, here or there.
    undone: Option<HashSet<String>>,
}

/// Rules by their text. Those that make no sense keep everything private.
#[derive(Default)]
struct Texts(HashMap<String, Rc<Policy>>);

impl Texts {
    fn parse(&mut self, text: &str) -> Result<Rc<Policy>> {
        if let Some(p) = self.0.get(text) {
            return Ok(p.clone());
        }
        let p = Policy::parse(text).or_else(|_| Policy::parse(""))?;
        let p = Rc::new(p);
        self.0.insert(text.into(), p.clone());
        Ok(p)
    }
}

impl Asked {
    /// As [`Repo::rules_or_private`].
    fn rules_of(&mut self, r: &Repo, id: &str, v: Option<&Vault>) -> Result<Rc<Policy>> {
        if let Some(p) = self.of.get(id) {
            return Ok(p.clone());
        }
        let text = r.policy_text(&r.snapshot_visible(id, v)?, v);
        let p = self.rules.parse(&text.unwrap_or_default())?;
        self.of.insert(id.into(), p.clone());
        Ok(p)
    }

    fn step(&mut self, r: &Repo, id: &str, v: Option<&Vault>) -> Result<Rc<policy::Step>> {
        let parents = r.read_commit(id)?.parents;
        let from: Vec<Rc<Policy>> = (parents.iter())
            .map(|p| self.rules_of(r, p, v))
            .collect::<Result<_>>()?;
        let to = self.rules_of(r, id, v)?;
        let key = (from.iter().map(Rc::as_ptr).collect(), Rc::as_ptr(&to));
        let new = || Rc::new(policy::Step { from, to: Some(to) });
        Ok(self.steps.entry(key).or_insert_with(new).clone())
    }

    fn changed(&mut self, r: &Repo, id: &str, parents: &[String]) -> Result<bool> {
        if let Some(is) = self.changed.get(id) {
            return Ok(*is);
        }
        let mut is = false;
        for p in parents {
            is = is || !r.same_policy_file(p, id)?;
        }
        self.changed.insert(id.into(), is);
        Ok(is)
    }
}

/// What [`Asked`] read in one repository.
#[derive(Default)]
struct Seen {
    refs: Option<Refs>,
    moves: Option<Rc<Moves>>,
    history: History,
    /// The text of the rules in a commit.
    text_of: HashMap<String, String>,
    /// [`Repo::given_at`] of a commit with a yes.
    given: HashMap<String, Given>,
}

/// What [`Repo::given_at`] answers.
type Given = Option<(bool, Vec<policy::GivenAt>)>;

/// The journal, with the numbers that [`History`] has for its commits.
struct Moves {
    /// Each move of a branch to a commit: its place in the journal, from where
    /// and to where. (Approvals and check results name no branch.)
    all: Vec<(usize, Option<usize>, usize)>,
    journal: Vec<JournalEntry>,
    /// Where each branch ended last.
    ended: HashMap<String, usize>,
}

impl Seen {
    fn refs(&mut self, r: &Repo) -> Result<&Refs> {
        if self.refs.is_none() {
            self.refs = Some(r.read_refs()?);
        }
        Ok(self.refs.as_ref().expect("just read"))
    }

    fn moves(&mut self, r: &Repo) -> Result<Rc<Moves>> {
        if let Some(m) = &self.moves {
            return Ok(m.clone());
        }
        let journal = r.journal_entries()?;
        let (mut all, mut ended) = (vec![], HashMap::new());
        for (n, e) in journal.iter().enumerate() {
            match &e.new {
                None => drop(ended.insert(e.branch.clone(), n)),
                Some(_) if e.branch.is_empty() => {}
                Some(new) => {
                    let old = e.old.as_deref().map(|old| self.history.number(old));
                    all.push((n, old, self.history.number(new)));
                }
            }
        }
        let m = Rc::new(Moves {
            all,
            journal,
            ended,
        });
        self.moves = Some(m.clone());
        Ok(m)
    }
}

/// Commits by number and what they come from, each read once.
#[derive(Default)]
struct History {
    numbers: HashMap<String, usize>,
    names: Vec<String>,
    parents: Vec<Option<Vec<usize>>>,
}

impl History {
    fn number(&mut self, id: &str) -> usize {
        if let Some(n) = self.numbers.get(id) {
            return *n;
        }
        self.numbers.insert(id.into(), self.names.len());
        self.names.push(id.into());
        self.parents.push(None);
        self.names.len() - 1
    }

    /// Whether a commit is `at` or below it. `known` is what that is so for
    /// already: at first the commit itself. `read` says what a commit comes
    /// from. (An old journal can name one that is no longer here: nothing.)
    fn is_below(
        &mut self,
        known: &mut Vec<Option<bool>>,
        at: usize,
        read: impl Fn(&str) -> Vec<String>,
    ) -> bool {
        let mut look = vec![(at, false)];
        while let Some((c, parents_done)) = look.pop() {
            if known.get(c).is_some_and(|k| k.is_some()) {
                continue;
            }
            if self.parents[c].is_none() {
                let of = read(&self.names[c]);
                self.parents[c] = Some(of.iter().map(|p| self.number(p)).collect());
            }
            let parents = self.parents[c].as_deref().unwrap_or_default();
            if parents_done {
                let is = (parents.iter()).any(|p| known.get(*p).copied().flatten() == Some(true));
                set(known, c, is);
            } else {
                look.push((c, true));
                look.extend(parents.iter().map(|p| (*p, false)));
            }
        }
        known[at] == Some(true)
    }
}

fn set(known: &mut Vec<Option<bool>>, n: usize, is: bool) {
    if known.len() <= n {
        known.resize(n + 1, None);
    }
    known[n] = Some(is);
}

/// Whose rules a move is compared with.
struct Before {
    at: String,
    /// What is merged into that on the way: what it closed since the two
    /// parted counts too, as in a merge here.
    side: Option<String>,
}

impl Before {
    fn at(id: &str) -> Before {
        Before {
            at: id.into(),
            side: None,
        }
    }

    fn ids(&self) -> impl Iterator<Item = &String> {
        [&self.at].into_iter().chain(&self.side)
    }
}

/// A move that may happen: nobody can read more after it than before, or a
/// person said yes to that.
#[derive(Debug)]
#[must_use]
pub(super) struct Cleared {
    branch: String,
    old: Option<String>,
    new: Option<String>,
    way: Way,
    /// [`JournalEntry::yes_brought`].
    yes: Vec<String>,
}

impl Cleared {
    /// A commit on `branch` was asked about before it was made: `_more` is
    /// what came out.
    pub fn commit(refs: &Refs, id: &str, _more: &MoreOpen) -> Cleared {
        Cleared {
            branch: refs.head.clone(),
            old: refs.branches.get(&refs.head).cloned(),
            new: Some(id.into()),
            way: Way::Commit,
            yes: vec![],
        }
    }

    /// On the lander's bench, a copy nobody works in: what it lands is pushed,
    /// and asked about there.
    pub fn bench(refs: &Refs, branch: &str, new: &str) -> Cleared {
        Cleared {
            branch: branch.into(),
            old: refs.branches.get(branch).cloned(),
            new: Some(new.into()),
            way: Way::Bench,
            yes: vec![],
        }
    }

    /// [`SEALED`] holds encrypted files and no rules, so nothing on it can
    /// open anything. What may go there says [`Repo::check_sealed`].
    pub fn sealed(refs: &Refs, new: Option<&str>, way: Way) -> Cleared {
        Cleared {
            branch: SEALED.into(),
            old: refs.branches.get(SEALED).cloned(),
            new: new.map(String::from),
            way,
            yes: vec![],
        }
    }

    /// What fills a new clone: all of it is on that branch where it comes
    /// from, and was asked about there.
    pub fn clone(branch: &str, new: &str) -> Cleared {
        Cleared {
            branch: branch.into(),
            old: None,
            new: Some(new.into()),
            way: Way::Pull,
            yes: vec![],
        }
    }

    /// Takes back the last move of the current branch, by who made all of it.
    fn own(refs: &Refs, new: Option<&str>) -> Cleared {
        Cleared {
            branch: refs.head.clone(),
            old: refs.branches.get(&refs.head).cloned(),
            new: new.map(String::from),
            way: Way::Undo,
            yes: vec![],
        }
    }
}

/// How many commits a move names in the journal ([`JournalEntry::yes_brought`]).
const MOST_NOTED: usize = 1000;

/// Whether a person agreed to what this commit makes public. `sc` lets only a
/// person get past that question, and notes what it was about: files, or the
/// rules file. So one that says it of an agent's commit, or of nobody's, says
/// nothing. (That a client says it of a person's, nobody can tell until people
/// sign: T45.)
fn gives_yes(c: &Commit) -> bool {
    let person = c.by.person.as_ref().filter(|p| !p.trim().is_empty());
    !c.exposed.is_empty() && c.by.agent.is_none() && person.is_some()
}

impl Repo {
    /// Whether `branch` may move to `new`. Ask before anything is written:
    /// the answer is no when that would let everyone read what the rules at
    /// the old tip kept closed, and no commit on the way says that a person
    /// agreed. Then an agent is refused, and a person has to say so
    /// ([`Repo::confirm_exposure`]).
    pub(super) fn may_move(
        &self,
        refs: &Refs,
        branch: &str,
        new: Option<&str>,
        way: Way,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<Cleared> {
        let old = refs.branches.get(branch).cloned();
        let cleared = Cleared {
            branch: branch.into(),
            old: old.clone(),
            new: new.map(String::from),
            way,
            yes: match new {
                Some(new) => self.yes_of_others(refs, branch, new, way, by)?,
                None => vec![],
            },
        };
        let Some(new) = new else {
            return Ok(cleared);
        };
        // It only follows GitHub: nobody can commit there, and what goes
        // from there into another branch is asked about then.
        if way == Way::Import && self.check_not_followed(branch).is_err() {
            return Ok(cleared);
        }
        let before = self.compared_with(self, refs, branch, new)?;
        // A working copy may have pulled what closed one branch before what
        // opened another.
        let yes = match way {
            Way::Undo => Yes::None,
            Way::Pull if !self.is_shared() => Yes::AsWritten,
            _ => Yes::Standing,
        };
        let opens = self.opens_here(self, &before, new, yes, v)?;
        if opens.is_empty() {
            return Ok(cleared);
        }
        if self.exposure_ok && by.agent.is_none() {
            self.say_opened(opens.into_iter().map(|o| format!("{o}, on {branch}")));
            return Ok(cleared);
        }
        Err(self.rules_arrive(refs, branch, opens, by))
    }

    /// The commits that somebody else than `by` made, that come to `branch` of
    /// this shared repository with a push or pull, and that carry a person's
    /// yes to what they make public. Such a yes counts as it is, so whoever
    /// brings it has to hear of it: those that are new here, and where the
    /// rules on this branch change, those that were on another one as well.
    fn yes_of_others(
        &self,
        refs: &Refs,
        branch: &str,
        new: &str,
        way: Way,
        by: &By,
    ) -> Result<Vec<String>> {
        if !matches!(way, Way::Push | Way::Pull) || !self.is_shared() {
            return Ok(vec![]);
        }
        let old = refs.branches.get(branch);
        let there: Vec<&String> = old
            .into_iter()
            .chain(refs.branches.get(&refs.head))
            .collect();
        let mut found = Vec::new();
        for id in self.new_to(self, &there, new)? {
            let c = self.read_commit(&id)?;
            let own = by.agent.is_none() && c.by.person == by.person;
            if !own && gives_yes(&c) {
                found.push((id, c));
            }
        }
        let changes = match old {
            Some(old) => !self.same_policy_file(old, new)?,
            None => false,
        };
        if !found.is_empty() && !changes {
            let tips: Vec<&str> = refs.branches.values().map(String::as_str).collect();
            let mut only = Vec::new();
            for (id, c) in found {
                if !self.is_on_any(&tips, &id)? {
                    only.push((id, c));
                }
            }
            found = only;
        }
        let more = found.len().saturating_sub(MOST_NOTED);
        found.truncate(MOST_NOTED);
        let mut out: Vec<String> = (found.iter())
            .map(|(id, c)| {
                // Whoever made the commit chose the name.
                let name: String = c.by.display().chars().take(80).collect();
                format!("{id} by {}", crate::access::clean_line(&name))
            })
            .collect();
        if more > 0 {
            out.push(format!("and {more} more"));
        }
        Ok(out)
    }

    /// [`JournalEntry::yes_brought`] of the last branch that moved here.
    pub(super) fn yes_brought(&self) -> Vec<String> {
        let last = self.yes_brought.lock();
        last.unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The same for a push of `new` from here to `to`, before any of it is
    /// there: what a refused push left behind could be read. `to` asks again.
    pub(super) fn may_send(
        &self,
        to: &Repo,
        refs: &Refs,
        branch: &str,
        new: &str,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<()> {
        if self.exposure_ok && by.agent.is_none() {
            return Ok(());
        }
        let mut before = self.compared_with(to, refs, branch, new)?;
        // One that is not here is for `to` to compare with.
        before.retain(|b| b.ids().all(|id| self.has_object(id)));
        let opens = self.opens_here(to, &before, new, Yes::Standing, v)?;
        if opens.is_empty() {
            return Ok(());
        }
        Err(self.rules_arrive(refs, branch, opens, by))
    }

    fn rules_arrive(&self, refs: &Refs, branch: &str, opens: Vec<String>, by: &By) -> RepoError {
        RepoError::RulesArrive {
            branch: branch.into(),
            is_new: !refs.branches.contains_key(branch),
            opens,
            agent: by.agent.is_some(),
            served: self.served,
        }
    }

    /// What the rules at `new` are compared with when `branch` moves there. A
    /// branch that is there: where it is, and what it takes in from others on
    /// the way. A branch that was never there: where it left the others, all
    /// of them, so that nobody picks one that was open; one that is gone, also
    /// where it ended. `self` has `new`: `to` itself, or who sends it.
    fn compared_with(
        &self,
        to: &Repo,
        refs: &Refs,
        branch: &str,
        new: &str,
    ) -> Result<Vec<Before>> {
        let here = refs.branches.get(branch);
        if let Some(own) = here
            && !(self.has_object(own) && self.is_ancestor(own, new)? && self.merges(own, new)?)
        {
            // Nothing comes in from the side, or this replaces its history.
            return Ok(vec![Before::at(own)]);
        }
        // Not those that follow GitHub: nobody was asked what they open.
        let mut there: Vec<&String> = (refs.branches.iter())
            .filter(|(b, _)| to.check_not_followed(b).is_ok())
            .map(|(_, tip)| tip)
            .chain(refs.gone.values())
            .collect();
        there.sort_unstable();
        there.dedup();
        let brought: HashSet<String> = self.new_to(to, &there, new)?.into_iter().collect();
        let mut left = Vec::new();
        for id in &brought {
            for p in self.read_commit(id)?.parents {
                if !brought.contains(&p) {
                    left.push((self.generation(&p)?, p));
                }
            }
        }
        // The newest of them. One before another says nothing: what it kept
        // open may be closed since.
        left.sort_unstable();
        left.dedup();
        let mut newest: Vec<String> = here.into_iter().cloned().collect();
        // A few are compared one by one. For many that would read the history
        // for each pair, so all that is below those found is read once.
        let mut below = (left.len() > 4).then(HashSet::new);
        if let (Some(b), Some(own)) = (&mut below, here) {
            b.extend(self.ancestors_but(&[own], &HashSet::new())?);
        }
        'next: for (_, id) in left.into_iter().rev() {
            match &mut below {
                Some(b) if b.contains(&id) => continue,
                Some(b) => {
                    let more = self.ancestors_but(&[&id], b)?;
                    b.extend(more);
                }
                None => {
                    for n in &newest {
                        if self.is_ancestor(&id, n)? {
                            continue 'next;
                        }
                    }
                }
            }
            newest.push(id);
        }
        if let Some(own) = here {
            let side = |id: &String| Before {
                side: Some(id.clone()),
                ..Before::at(own)
            };
            let sides = newest[1..].iter().map(side);
            return Ok([Before::at(own)].into_iter().chain(sides).collect());
        }
        if newest.is_empty() && !brought.is_empty() {
            // A history of its own: every branch is heard.
            newest = there.into_iter().cloned().collect();
        }
        newest.extend(refs.gone.get(branch).cloned());
        Ok(newest.iter().map(|id| Before::at(id)).collect())
    }

    /// Whether this one holds the rules itself: it is bare, or has no remote.
    fn is_shared(&self) -> bool {
        self.bare || self.remote().is_none()
    }

    /// Takes a branch away. `closes`: what is public changed on it, so what
    /// goes on from its commits later is still compared with where it ended.
    pub(super) fn take_away(
        &self,
        refs: &mut Refs,
        to: Cleared,
        closes: bool,
        by: &By,
    ) -> Result<()> {
        let had: usize = refs.gone.keys().map(|b| b.len() + 70).sum();
        if closes && had > GONE {
            return Err(RepoError::Usage(
                "too many branches that change .sc-visibility were removed here: merge this one, or leave it".into(),
            ));
        }
        let branch = to.branch.clone();
        self.journal_move(std::slice::from_ref(&to), by)?;
        Repo::set_one(refs, to)?;
        if !closes {
            refs.gone.remove(&branch);
        }
        self.write_refs(refs)
    }

    /// Whether a merge is among the commits that `new` has and `old` has not.
    fn merges(&self, old: &str, new: &str) -> Result<bool> {
        for id in self.range_from(&[old], &[new])? {
            if self.read_commit(&id)?.parents.len() > 1 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// What the rules at `new` open that those at any of `before` kept closed.
    fn opens_here(
        &self,
        to: &Repo,
        before: &[Before],
        new: &str,
        yes: Yes,
        v: Option<&Vault>,
    ) -> Result<Vec<String>> {
        let mut all = Vec::new();
        let mut asked = Asked::default();
        for old in before {
            for o in self.opens_between(&mut asked, to, old, new, yes, v)? {
                if !all.contains(&o) {
                    all.push(o);
                }
            }
        }
        Ok(all)
    }

    /// Whether `by` may take back `last`, the last move of the current branch.
    /// Going back to before a rule closed something opens it. Everyone may
    /// take back their own mistake, not what others decided: not when any
    /// commit that goes is another's, though they brought it here themselves
    /// (a merge, a pull, a push).
    pub(super) fn may_undo(
        &self,
        refs: &Refs,
        last: &JournalEntry,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<Cleared> {
        let to = last.old.as_deref();
        match self.may_move(refs, &refs.head, to, Way::Undo, by, v) {
            Err(RepoError::RulesArrive { .. })
                if *by == last.by && self.all_by(last.new.as_deref(), to, by)? =>
            {
                Ok(Cleared::own(refs, to))
            }
            asked => asked,
        }
    }

    /// Every commit that `from` has and `to` has not is by `by`.
    fn all_by(&self, from: Option<&str>, to: Option<&str>, by: &By) -> Result<bool> {
        let of = |tip: Option<&str>| match tip {
            Some(t) => self.ancestors(t),
            None => Ok(HashSet::new()),
        };
        let stays = of(to)?;
        for id in of(from)? {
            if !stays.contains(&id) && self.read_commit(&id)?.by != *by {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// What the rules at `new` let everyone read that those `before` kept
    /// closed. Not what a person agreed to in between, as far as `yes` goes,
    /// and did not undo here or in `to`.
    fn opens_between(
        &self,
        asked: &mut Asked,
        to: &Repo,
        before: &Before,
        new: &str,
        yes: Yes,
        v: Option<&Vault>,
    ) -> Result<Vec<String>> {
        let mut same = true;
        for id in before.ids() {
            same &= self.same_policy_file(id, new)?;
        }
        if same {
            return Ok(vec![]);
        }
        let rules = |id: &str| self.rules_or_private(&self.snapshot_visible(id, v)?, v);
        let (was, now) = (rules(&before.at)?, rules(new)?);
        let merged = match &before.side {
            Some(side) => Some(policy::Merged {
                theirs: rules(side)?,
                base: match self.merge_base(&before.at, side)? {
                    Some(b) => Some(rules(&b)?),
                    None => None,
                },
            }),
            None => None,
        };
        let opens = now.opens(&was, merged.as_ref(), &[]);
        if opens.is_empty() || yes == Yes::None {
            return Ok(opens);
        }
        let standing = yes == Yes::Standing;
        match self.agreed_before(asked, to, Some(&before.at), new, standing, v)? {
            a if a.is_empty() => Ok(opens),
            a => Ok(now.opens(&was, merged.as_ref(), &a)),
        }
    }

    /// Whether two commits hold the same `.sc-visibility`. `false` when that
    /// takes more than a look.
    pub(super) fn same_policy_file(&self, a: &str, b: &str) -> Result<bool> {
        let (a, b) = (self.read_commit(a)?, self.read_commit(b)?);
        let public = |c: &Commit| -> Result<Option<String>> {
            Ok(self
                .read_tree_node(&c.tree)?
                .files
                .get(policy::POLICY_FILE)
                .cloned())
        };
        Ok(match (public(&a)?, public(&b)?) {
            (Some(a), Some(b)) => a == b,
            // Neither has one, or it is private and nothing private changed.
            (None, None) => a.private == b.private,
            _ => false,
        })
    }

    /// The commits that `new` has and `old` has not, for which a person said
    /// yes to what they open, each with the later ones that closed something
    /// again. Not one that was undone here or in `to` since, and is not back.
    /// `standing`: also where those that were known here or in `to` opened a
    /// branch ([`Repo::given_at`]).
    pub(super) fn agreed(
        &self,
        to: &Repo,
        old: Option<&str>,
        new: &str,
        standing: bool,
        v: Option<&Vault>,
    ) -> Result<Vec<policy::Agreed>> {
        self.agreed_before(&mut Asked::default(), to, old, new, standing, v)
    }

    /// The same as a part of a longer question.
    fn agreed_before(
        &self,
        asked: &mut Asked,
        to: &Repo,
        old: Option<&str>,
        new: &str,
        standing: bool,
        v: Option<&Vault>,
    ) -> Result<Vec<policy::Agreed>> {
        let had = match old {
            Some(o) => self.ancestors(o)?,
            None => HashSet::new(),
        };
        let mut yes = vec![];
        // Their rules are not those of every parent.
        let mut changed = vec![];
        let mut parents: HashMap<String, Vec<String>> = HashMap::new();
        for id in self.ancestors(new)? {
            if had.contains(&id) {
                continue;
            }
            let c = self.read_commit(&id)?;
            if gives_yes(&c) {
                yes.push(id.clone());
            }
            if asked.changed(self, &id, &c.parents)? {
                changed.push(id.clone());
            }
            // Nothing below `old` comes after one of these.
            let new = c.parents.into_iter().filter(|p| !had.contains(p));
            parents.insert(id, new.collect());
        }
        yes.retain(|c| asked.changed.get(c) == Some(&true));
        if yes.is_empty() {
            return Ok(vec![]);
        }
        if asked.undone.is_none() {
            let mut undone = self.undone(&mut asked.from)?;
            if self.root != to.root {
                undone.extend(to.undone(&mut asked.to)?);
            }
            asked.undone = Some(undone);
        }
        let one = self.root == to.root;
        let line = to.main_line(if one { &mut asked.from } else { &mut asked.to })?;
        let mut order = History::default();
        let changed = (changed.iter())
            .map(|d| Ok((order.number(d), asked.step(self, d, v)?)))
            .collect::<Result<Vec<_>>>()?;
        let mut out = vec![];
        for c in &yes {
            if asked.undone.as_ref().is_some_and(|u| u.contains(c)) {
                continue;
            }
            let (own, mut below) = (order.number(c), vec![]);
            set(&mut below, own, true);
            let mut closed_after: Vec<Rc<policy::Step>> = vec![];
            let mut has = HashSet::new();
            for (d, step) in &changed {
                // One that does the same as another says nothing new.
                if *d != own
                    && order.is_below(&mut below, *d, |id| parents[id].clone())
                    && has.insert(Rc::as_ptr(step))
                {
                    closed_after.push(step.clone());
                }
            }
            let mut given_at = vec![];
            if standing {
                let by = self.read_commit(c)?.by;
                let at = if one { &mut asked.from } else { &mut asked.to };
                let there = to.given_at(at, &mut asked.rules, c, &by, &line, v)?;
                let known = there.is_some();
                given_at.extend(there.map(|t| t.1));
                if !one {
                    let (seen, rules) = (&mut asked.from, &mut asked.rules);
                    // What came here by a pull is for the other side to say.
                    if let Some((pulled, here)) = self.given_at(seen, rules, c, &by, &line, v)?
                        && !(pulled && known)
                    {
                        given_at.push(here);
                    }
                }
            }
            out.push(policy::Agreed {
                yes: asked.step(self, c, v)?,
                closed_after,
                given_at,
            });
        }
        Ok(out)
    }

    /// The branch that everybody's work ends up on. A shared repository says
    /// which it is. Where people work, its `head` is only where they are now:
    /// there it is `main`, and if there is none, that branch, because a merge
    /// goes to the branch one is on.
    fn main_line(&self, seen: &mut Seen) -> Result<String> {
        let refs = seen.refs(self)?;
        Ok(match !self.bare && refs.branches.contains_key("main") {
            true => "main".into(),
            false => refs.head.clone(),
        })
    }

    /// The branches that the yes in commit `yes`, by `who`, opened here, and
    /// whether it first came with a pull. `None`: it was never here.
    ///
    /// A yes is taken back by closing again what it opened, and that is a
    /// later commit: whoever merges the older one brings the yes without it.
    /// So the journal says where the yes was given, and the branch there, as
    /// it is now, whether it stands:
    ///
    /// - the branch on which the commit first got here (after a pull of many,
    ///   any of them: nobody can tell which was first where they come from);
    /// - in a working copy, each it got by a pull: the shared repository
    ///   judged those, and says no to a push where this one is wrong;
    /// - one that the person who said it put it on, also later;
    /// - the main line `line`, if that was closed and took it in: that was
    ///   judged then, so the yes stood. (The branch it came from may close
    ///   again, and `main` stays open.)
    ///
    /// Not another branch that took it in: that would keep the yes for whoever
    /// wants to bring it somewhere else once it is taken back. Not a branch
    /// that somebody else began there: a branch may begin at any old commit,
    /// and would bring back every yes there ever was. Nor one that was removed
    /// since, whoever began another of the same name.
    fn given_at(
        &self,
        seen: &mut Seen,
        rules: &mut Texts,
        yes: &str,
        who: &By,
        line: &str,
        v: Option<&Vault>,
    ) -> Result<Given> {
        if let Some(known) = seen.given.get(yes) {
            return Ok(known.clone());
        }
        const JUDGED: [Way; 5] = [
            Way::Commit,
            Way::FastForward,
            Way::Push,
            Way::Land,
            Way::Pull,
        ];
        let judged = |action: &str| action == "merge" || JUDGED.iter().any(|w| w.word() == action);
        let copy = !self.is_shared();
        let mut has = vec![];
        set(&mut has, seen.history.number(yes), true);
        let mut first_pulled = None;
        let mut found = BTreeSet::new();
        let moves = seen.moves(self)?;
        for (n, old, new) in &moves.all {
            let from = |c: &str| self.read_commit(c).map(|c| c.parents).unwrap_or_default();
            let had = old.is_some_and(|old| seen.history.is_below(&mut has, old, from));
            if had || !seen.history.is_below(&mut has, *new, from) {
                continue;
            }
            let e = &moves.journal[*n];
            let new = e.new.as_deref().unwrap_or_default();
            let pull = e.action == Way::Pull.word();
            let first = first_pulled.is_none();
            let pulled = *first_pulled.get_or_insert(pull);
            let theirs = e.by.agent.is_none() && e.by.person == who.person;
            let opened = if first || pull && (pulled || copy) || theirs && judged(&e.action) {
                None
            } else if let Some(old) =
                (e.old.as_deref()).filter(|_| e.branch == line && judged(&e.action))
            {
                let was = self.rules_text(seen, old, v)?;
                Some((was, self.rules_text(seen, new, v)?))
            } else {
                continue;
            };
            // Nobody was asked what one that follows GitHub opens.
            if self.check_not_followed(&e.branch).is_err() {
                continue;
            }
            // It ended with the branch: a new one of that name is another.
            if moves.ended.get(&e.branch).is_some_and(|end| n < end) {
                continue;
            }
            // One that is gone, as it was at its end.
            let refs = seen.refs(self)?;
            let now = (refs.branches.get(&e.branch)).or_else(|| refs.gone.get(&e.branch));
            let Some(now) = now.cloned() else {
                continue;
            };
            found.insert((self.rules_text(seen, &now, v)?, opened));
        }
        let mut out = vec![];
        for (now, opened) in found {
            out.push(policy::GivenAt {
                now: rules.parse(&now)?,
                opened: match opened {
                    Some((was, then)) => Some((rules.parse(&was)?, rules.parse(&then)?)),
                    None => None,
                },
            });
        }
        let out = first_pulled.map(|pulled| (pulled, out));
        seen.given.insert(yes.into(), out.clone());
        Ok(out)
    }

    /// The text of the rules in a commit, "" where they cannot be read: then
    /// everything is private.
    fn rules_text(&self, seen: &mut Seen, id: &str, v: Option<&Vault>) -> Result<String> {
        if let Some(text) = seen.text_of.get(id) {
            return Ok(text.clone());
        }
        let own = self.read_tree_node(&self.read_commit(id)?.tree)?;
        let from = match own.files.get(policy::POLICY_FILE) {
            Some(blob) => blob.clone(),
            None => id.to_string(),
        };
        let text = match own.files.contains_key(policy::POLICY_FILE) {
            true => String::from_utf8_lossy(&self.get_object("blob", &from)?).into_owned(),
            false => (self.policy_text(&self.snapshot_visible(id, v)?, v)).unwrap_or_default(),
        };
        seen.text_of.insert(id.into(), text.clone());
        Ok(text)
    }

    /// Every commit that an undo took off a branch, and that is not on that
    /// branch now.
    fn undone(&self, seen: &mut Seen) -> Result<HashSet<String>> {
        let moves = seen.moves(self)?;
        let tips = &seen.refs(self)?.branches;
        let mut out = HashSet::new();
        for e in &moves.journal {
            let ("undo", Some(from)) = (e.action.as_str(), &e.old) else {
                continue;
            };
            // Of an old journal, maybe one that is no longer here.
            let Ok(took) = self.ancestors(from) else {
                continue;
            };
            let mut has = HashSet::new();
            for tip in e.new.iter().chain(tips.get(&e.branch)) {
                has.extend(self.ancestors(tip)?);
            }
            out.extend(took.into_iter().filter(|c| !has.contains(c)));
        }
        Ok(out)
    }

    /// Moves a branch and records it in the journal. Journal first: if we
    /// crash between the two, the journal names a move that did not happen,
    /// which `undo` handles; the other order could lose the old commit id.
    pub(super) fn move_branch(&self, refs: &mut Refs, to: Cleared, by: &By) -> Result<()> {
        self.move_branches(refs, vec![to], by)
    }

    /// [`Repo::move_branch`] of many in one write.
    pub(super) fn move_branches(&self, refs: &mut Refs, to: Vec<Cleared>, by: &By) -> Result<()> {
        self.journal_move(&to, by)?;
        for one in to {
            Repo::set_one(refs, one)?;
        }
        self.write_refs(refs)
    }

    fn journal_move(&self, to: &[Cleared], by: &By) -> Result<()> {
        let mut let_in = self.note_let_in();
        let entries: Vec<JournalEntry> = to
            .iter()
            .map(|to| JournalEntry {
                time: now(),
                branch: to.branch.clone(),
                old: to.old.clone(),
                new: to.new.clone(),
                action: to.way.word().to_string(),
                by: by.clone(),
                prev: String::new(),
                secrets_allowed: std::mem::take(&mut let_in),
                yes_brought: to.yes.clone(),
            })
            .collect();
        self.journal_all(&entries)?;
        if let Some(last) = entries.into_iter().next_back() {
            let mut yes = self.yes_brought.lock().unwrap_or_else(|e| e.into_inner());
            *yes = last.yes_brought;
        }
        // Every caller holds the lock: remember the generations worked out.
        self.save_graph();
        Ok(())
    }

    /// The same for one that is in the journal already.
    pub(super) fn set_tip(&self, refs: &mut Refs, to: Cleared) -> Result<()> {
        Repo::set_one(refs, to)?;
        self.write_refs(refs)
    }

    fn set_one(refs: &mut Refs, to: Cleared) -> Result<()> {
        if refs.branches.get(&to.branch) != to.old.as_ref() {
            return Err(RepoError::Usage(format!(
                "{} moved meanwhile. Nothing was changed; run it again",
                to.branch
            )));
        }
        match to.new {
            Some(id) => {
                // Where it ended stays known, unless it goes on from there: under
                // a name that no branch can have.
                if let Some(old) = refs.gone.remove(&to.branch).filter(|old| *old != id) {
                    refs.gone.insert(format!("{} {old}", to.branch), old);
                }
                refs.branches.0.insert(to.branch, id);
            }
            None => {
                if let Some(old) = refs.branches.0.remove(&to.branch) {
                    refs.gone.insert(to.branch, old);
                }
            }
        }
        Ok(())
    }

    /// Writes which branch is current. (The tips in `refs` are those that
    /// were read: nothing else can change them.)
    pub(super) fn write_refs(&self, refs: &Refs) -> Result<()> {
        let data =
            serde_json::to_vec_pretty(refs).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        self.put("refs.json", &data)
    }

    /// A person says that this run may let everyone read what was closed
    /// before (`--allow-exposure`). From an agent it counts for nothing.
    pub fn confirm_exposure(&mut self) {
        self.exposure_ok = true;
    }

    /// What the yes of [`Repo::confirm_exposure`] was used for: a person may
    /// have given it before they were asked.
    pub fn opened(&self) -> Vec<String> {
        self.opened
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn say_opened(&self, what: impl Iterator<Item = String>) {
        let mut all = self.opened.lock().unwrap_or_else(|e| e.into_inner());
        all.extend(what);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::{CommitOpts, ImportOpts};
    use std::process::Command;

    const OPEN: &str = "public **\n";
    const SHUT: &str = "public **\nprivate plans/**\n";

    impl Way {
        const ALL: [Way; 12] = [
            Way::Bench,
            Way::Commit,
            Way::FastForward,
            Way::Undo,
            Way::Push,
            Way::Land,
            Way::Pull,
            Way::Import,
            Way::Rewritten,
            Way::Branch,
            Way::Backup,
            Way::Remove,
        ];
    }

    fn who(person: &str, agent: Option<&str>) -> By {
        By {
            person: Some(person.into()),
            agent: agent.map(String::from),
            model: None,
        }
    }

    struct T {
        top: tempfile::TempDir,
        repo: Repo,
    }

    impl T {
        /// `main` with open rules, `old` there, and then closed ones.
        fn new() -> T {
            let top = tempfile::tempdir().unwrap();
            let root = top.path().join("r");
            fs::create_dir_all(&root).unwrap();
            let t = T {
                repo: Repo::init(&root).unwrap(),
                top,
            };
            t.put("a.txt", "a\n");
            t.rules(OPEN);
            t.repo.create_branch("old", None, &who("p", None)).unwrap();
            t.rules(SHUT);
            t
        }
        fn put(&self, p: &str, s: &str) {
            fs::write(self.repo.root().join(p), s).unwrap();
        }
        fn commit(&self, by: &By) -> Result<String> {
            let opts = CommitOpts {
                message: "m".into(),
                by: by.clone(),
                ..Default::default()
            };
            Ok(self.repo.commit(&opts, None)?.id)
        }
        fn rules(&self, s: &str) -> String {
            self.put(policy::POLICY_FILE, s);
            self.commit(&who("p", None)).unwrap()
        }
        fn tip(&self, b: &str) -> String {
            self.repo.branches().unwrap()[b].clone()
        }
        /// A commit by nobody who was asked, with `rules`, after `parents`:
        /// as an older `sc`, another program or an import makes it.
        fn unasked(&self, rules: &str, parents: &[&str]) -> String {
            let mut batch = vec![];
            let full = framed("blob", rules.as_bytes());
            let blob = crypto::hex(&crypto::public_id(&full));
            batch.push((blob.clone(), full));
            let files = BTreeMap::from([(policy::POLICY_FILE.to_string(), blob)]);
            let tree = self.repo.write_tree(&files, &mut batch).unwrap();
            let c = Commit {
                format: FORMAT,
                parents: parents.iter().map(|p| p.to_string()).collect(),
                tree,
                private: None,
                replaces_private: false,
                message: "m".into(),
                by: who("somebody", None),
                time: now(),
                exposed: vec![],
                git: None,
            };
            let full = framed("commit", &serde_json::to_vec(&c).unwrap());
            let id = crypto::hex(&crypto::public_id(&full));
            batch.push((id.clone(), full));
            self.repo.write_in_order(&batch).unwrap();
            id
        }
        /// The same, by `by` and with a yes to what its rules open.
        fn agreed(&self, by: By, rules: &str, parents: &[&str]) -> String {
            let c = Commit {
                by,
                exposed: vec![policy::POLICY_FILE.into()],
                ..self
                    .repo
                    .read_commit(&self.unasked(rules, parents))
                    .unwrap()
            };
            let full = framed("commit", &serde_json::to_vec(&c).unwrap());
            let id = crypto::hex(&crypto::public_id(&full));
            self.repo.write_in_order(&[(id.clone(), full)]).unwrap();
            id
        }
        /// Puts a branch somewhere unasked, to start a case from.
        fn at(&self, branch: &str, tip: &str) {
            let mut refs = self.repo.read_refs().unwrap();
            refs.branches.0.insert(branch.into(), tip.into());
            self.repo.write_refs(&refs).unwrap();
        }
        fn open(&self, branch: &str) -> bool {
            let at = self.repo.snapshot(&self.tip(branch), None).unwrap();
            let rules = self.repo.rules_or_private(&at, None).unwrap();
            rules.classify("plans/x") == Class::Public
        }
    }

    /// Every way a branch can move, each with rules at its end that nobody
    /// agreed to. A new one does not compile until it is in the `match`.
    #[test]
    fn no_way_opens_a_branch_unasked() {
        for way in Way::ALL {
            // An agent, also one that says it may; a person; and a person
            // who agrees.
            for (by, yes) in [
                (who("p", Some("bot")), false),
                (who("p", Some("bot")), true),
                (who("p", None), false),
                (who("p", None), true),
            ] {
                let mut t = T::new();
                t.repo.exposure_ok = yes;
                let agreed = yes && by.agent.is_none();
                // The branch that is to stay closed, and what was said.
                let (branch, said) = go(way, &mut t, &by);
                let name = format!("{way:?} {by:?} {yes}");
                assert_eq!(t.open(&branch), agreed, "{name}: {said:?}");
                assert_eq!(said.is_none(), agreed, "{name}: {said:?}");
                let said = said.unwrap_or_default();
                let asks = said.contains("--allow-exposure") || said.contains("a person must");
                assert!(agreed || asks, "{name}: {said}");
                // Nothing is half done, and the way on is free.
                if !agreed && !t.repo.is_bare() {
                    let left = t.repo.status().unwrap();
                    assert!(way == Way::Commit || left.is_empty(), "{name}: {left:?}");
                }
            }
        }
    }

    fn go(way: Way, t: &mut T, by: &By) -> (String, Option<String>) {
        let main = || "main".to_string();
        let said = |r: Result<()>| r.err().map(|e| e.to_string());
        let shut = t.tip("main");
        match way {
            Way::Commit => {
                t.put(policy::POLICY_FILE, OPEN);
                (main(), said(t.commit(by).map(drop)))
            }
            Way::FastForward => {
                // An older `sc` let this merge keep the open rules.
                let old = t.tip("old");
                let m = t.unasked(OPEN, &[&old, &shut]);
                t.at("old", &m);
                (main(), said(t.repo.merge("old", by, None).map(drop)))
            }
            Way::Undo => {
                // The person who closed it was somebody else.
                let last = t.repo.journal_entries().unwrap().pop().unwrap();
                let of = JournalEntry {
                    by: who("q", None),
                    ..last
                };
                t.repo.journal(&of).unwrap();
                let r = t.repo.undo(by, None).map(drop);
                if r.is_ok() {
                    t.put(policy::POLICY_FILE, OPEN);
                }
                (main(), said(r))
            }
            // (What the bench lands is a push, asked there.)
            Way::Push | Way::Pull | Way::Land | Way::Bench => {
                // What the other repository has came about unasked.
                let hub = t.top.path().join("hub");
                fs::create_dir_all(&hub).unwrap();
                Repo::init_bare(&hub, None).unwrap();
                let nobody = who("p", None);
                t.repo.push(&hub, "main", &nobody, None, None).unwrap();
                let id = t.unasked(OPEN, &[&shut]);
                t.at("side", &id);
                // On a branch of its own, by somebody who agrees to that.
                let mut agrees = Repo::open(t.repo.root()).unwrap();
                agrees.exposure_ok = true;
                agrees.push(&hub, "side", &nobody, None, None).unwrap();
                if way == Way::Pull {
                    let mut far = Repo::open(&hub).unwrap();
                    far.exposure_ok = true;
                    let mut refs = far.read_refs().unwrap();
                    let to = far.may_move(&refs, "main", Some(&id), Way::Push, &nobody, None);
                    far.move_branch(&mut refs, to.unwrap(), &nobody).unwrap();
                    let r = t.repo.pull(&hub, "main", false, by, None, None);
                    return (main(), said(r.map(drop)));
                }
                if way == Way::Land {
                    // The hub lands no other rules at all, asked or not.
                    let r = t.repo.land(&hub, "side", "main", by, None, None);
                    let why = r.unwrap_err().to_string();
                    assert!(why.contains(policy::POLICY_FILE), "{why}");
                }
                t.at("main", &id);
                let r = t.repo.push(&hub, "main", by, None, None).map(drop);
                t.at("main", &shut);
                assert_eq!(r.is_ok(), !t.repo.opened().is_empty(), "told here");
                t.repo = Repo::open(&hub).unwrap();
                (main(), said(r))
            }
            Way::Import => {
                let g = t.top.path().join("g");
                fs::create_dir_all(&g).unwrap();
                let git = |a: &[&str]| {
                    let o = Command::new("git")
                        .args(["-c", "user.name=t", "-c", "user.email=t@studio.example"])
                        .args(a)
                        .current_dir(&g)
                        .env("GIT_CONFIG_GLOBAL", "/dev/null")
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .output()
                        .unwrap();
                    assert!(o.status.success(), "{o:?}");
                };
                let save = |rules: &str| {
                    fs::write(g.join(policy::POLICY_FILE), rules).unwrap();
                    git(&["add", "."]);
                    git(&["commit", "-q", "-m", "m"]);
                };
                git(&["init", "-q", "-b", "git"]);
                save(SHUT);
                let opts = ImportOpts::default();
                t.repo.import_git(&g, &opts, &who("p", None), None).unwrap();
                save(OPEN);
                git(&["branch", "other"]);
                let r = t.repo.import_git(&g, &opts, by, None).unwrap();
                // What is new comes in all the same, on no branch.
                let agreed = r.asks.is_empty();
                let other = t.repo.branches().unwrap().contains_key("other");
                assert_eq!(other, agreed, "nor on another one");
                assert_eq!(r.commits, 1);
                ("git".into(), r.asks.first().cloned())
            }
            Way::Rewritten => {
                let new = t.unasked(OPEN, &[]);
                let go = |over| t.repo.follow_rewrite("main", &shut, &new, over, by, None);
                if by.agent.is_some() || !t.repo.exposure_ok {
                    // By itself it only says that a person decides.
                    assert!(!go(false).unwrap());
                }
                (main(), said(go(true).map(drop)))
            }
            Way::Seal => unreachable!("holds no rules: t3xx in sealed.rs"),
            Way::Remove => {
                // What it closed is known when its commits come back by
                // another name, also after one of its own name was made.
                t.at("main", &t.tip("old"));
                let kept = t.unasked(SHUT, &[&t.tip("old")]);
                let p = who("p", None);
                t.at("kept", &kept);
                t.repo.remove_branch("kept", None, true, &p, None).unwrap();
                let other = t.unasked(SHUT, &[]);
                t.repo.create_branch("kept", Some(&other), &p).unwrap();
                t.repo.remove_branch("kept", None, true, &p, None).unwrap();
                let new = t.unasked(OPEN, &[&kept]);
                let mut refs = t.repo.read_refs().unwrap();
                let r = (t.repo)
                    .may_move(&refs, "back", Some(&new), Way::Push, by, None)
                    .and_then(|to| t.repo.move_branch(&mut refs, to, by));
                if r.is_err() {
                    t.at("back", &kept);
                }
                t.at("main", &shut);
                ("back".into(), said(r))
            }
            Way::Branch | Way::Backup => {
                // One of this name was here, and was closed.
                t.repo.create_branch("again", None, by).unwrap();
                let mut refs = t.repo.read_refs().unwrap();
                let to = Cleared {
                    branch: "again".into(),
                    old: Some(shut.clone()),
                    new: None,
                    way: Way::Undo,
                    yes: vec![],
                };
                t.repo.move_branch(&mut refs, to, by).unwrap();
                let old = t.tip("old");
                let r = match way {
                    Way::Branch => t.repo.create_branch("again", Some(&old), by).map(drop),
                    _ => t
                        .repo
                        .may_move(&refs, "again", Some(&old), way, by, None)
                        .and_then(|to| t.repo.move_branch(&mut refs, to, by)),
                };
                if r.is_err() {
                    t.at("again", &shut);
                }
                ("again".into(), said(r))
            }
        }
    }

    /// A branch that was never here is compared with where it left the
    /// others, by every way to make one.
    #[test]
    fn no_way_makes_an_open_branch_unasked() {
        for way in [Way::Push, Way::Pull, Way::Import, Way::Branch, Way::Backup] {
            for (by, yes) in [
                (who("p", Some("bot")), true),
                (who("p", None), false),
                (who("p", None), true),
            ] {
                let mut t = T::new();
                t.repo.exposure_ok = yes;
                let agreed = yes && by.agent.is_none();
                let refs = t.repo.read_refs().unwrap();
                let (old, shut) = (t.tip("old"), t.tip("main"));
                let kept = t.unasked(SHUT, &[&old]);
                let asks = |new: &str| {
                    let r = t.repo.may_move(&refs, "new", Some(new), way, &by, None);
                    let name = format!("{way:?} {by:?} {yes}: {r:?}");
                    let arrive = matches!(
                        r,
                        Err(RepoError::RulesArrive { is_new: true, agent, .. })
                            if agent == by.agent.is_some()
                    );
                    assert!(r.is_ok() || arrive, "{name}");
                    assert!(r.is_ok() || !agreed, "{name}");
                    r.is_err()
                };
                // Closed where it left, by itself or with work in between.
                let open = t.unasked(OPEN, &[&shut]);
                assert_eq!(asks(&open), !agreed);
                let more = t.unasked(OPEN, &[&t.unasked(SHUT, &[&shut])]);
                assert_eq!(asks(&more), !agreed);
                // Left where it was open, and took in what closed it.
                let left = t.unasked(OPEN, &[&old]);
                assert_eq!(asks(&t.unasked(OPEN, &[&left, &shut])), !agreed);
                assert_eq!(asks(&t.unasked(OPEN, &[&shut, &left])), !agreed);
                // A history of its own.
                assert_eq!(asks(&t.unasked(OPEN, &[])), !agreed);
                // As it was where it left, or closed: nothing to ask. Nor
                // where another branch is already.
                assert!(!asks(&left) && !asks(&old) && !asks(&shut));
                assert!(!asks(&t.unasked(SHUT, &[&open])));
                // One before another says nothing: `main` opened it since.
                t.at("main", &open);
                let refs = t.repo.read_refs().unwrap();
                let took_in = t.unasked(OPEN, &[&t.unasked(SHUT, &[&shut]), &open]);
                let r = t
                    .repo
                    .may_move(&refs, "new", Some(&took_in), way, &by, None);
                assert!(r.is_ok(), "{way:?}: {r:?}");
                // One that joins two others hears both, whichever is longer.
                for (long, short) in [(&left, &shut), (&shut, &left)] {
                    let long = t.unasked(
                        if *long == left { OPEN } else { SHUT },
                        &[&t.unasked(if *long == left { OPEN } else { SHUT }, &[long])],
                    );
                    t.at("one", &long);
                    t.at("two", short);
                    t.at("main", &old);
                    let refs = t.repo.read_refs().unwrap();
                    for both in [[&long, short], [short, &long]] {
                        let new = t.unasked(OPEN, &[both[0], both[1]]);
                        let r = t.repo.may_move(&refs, "new", Some(&new), way, &by, None);
                        assert_eq!(r.is_err(), !agreed, "{way:?} {r:?}");
                    }
                }
                t.repo.write_refs(&Refs::new("main")).unwrap();
                // Every branch counts, not only `main`.
                t.at("kept", &kept);
                t.at("main", &old);
                let refs = t.repo.read_refs().unwrap();
                let open = t.unasked(OPEN, &[&kept]);
                let r = t.repo.may_move(&refs, "new", Some(&open), way, &by, None);
                assert_eq!(r.is_err(), !agreed);
            }
        }
    }

    /// A branch from before `main` closed something takes `main` in: that
    /// counts, though the branch itself was open.
    #[test]
    fn what_a_branch_takes_in_is_heard() {
        let mut t = T::new();
        let (old, shut) = (t.tip("old"), t.tip("main"));
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        let here = t.unasked(OPEN, &[&old]);
        t.at("x", &here);
        let refs = t.repo.read_refs().unwrap();
        let ways = [Way::Push, Way::Pull, Way::Import, Way::FastForward];
        let asks = |t: &T, refs: &Refs, new: &str, by: &By| {
            ways.map(|way| {
                let r = t.repo.may_move(refs, "x", Some(new), way, by, None);
                let arrive = matches!(r, Err(RepoError::RulesArrive { is_new: false, .. }));
                assert!(r.is_ok() || arrive, "{r:?}");
                r.is_err()
            })
        };
        let joined = t.unasked(OPEN, &[&here, &shut]);
        let turned = t.unasked(OPEN, &[&shut, &here]);
        // Not where it takes `main`'s side in, or nothing.
        let closed = t.unasked(SHUT, &[&here, &shut]);
        let more = t.unasked(OPEN, &[&t.unasked(OPEN, &[&here])]);
        for by in [&p, &bot] {
            for new in [&joined, &turned, &t.unasked(OPEN, &[&joined])] {
                assert_eq!(asks(&t, &refs, new, by), [true; 4], "{by:?}");
            }
            for new in [&closed, &more] {
                assert_eq!(asks(&t, &refs, new, by), [false; 4], "{by:?}");
            }
        }
        // Once a person let it, taking in more of `main` asks nothing new.
        t.at("x", &joined);
        let later = t.unasked(SHUT, &[&shut]);
        t.at("main", &later);
        let refs = t.repo.read_refs().unwrap();
        let again = t.unasked(OPEN, &[&joined, &later]);
        assert_eq!(asks(&t, &refs, &again, &bot), [false; 4]);
        // Nor does an open `main` ask when it takes in a branch from before
        // a person opened it.
        t.at("x", &t.unasked(OPEN, &[&shut]));
        let refs = t.repo.read_refs().unwrap();
        let took = t.unasked(OPEN, &[&t.tip("x"), &later]);
        assert_eq!(asks(&t, &refs, &took, &bot), [false; 4]);
        // A history that is replaced by another took nothing in.
        t.at("x", &here);
        let refs = t.repo.read_refs().unwrap();
        let other = t.unasked(OPEN, &[&t.unasked(OPEN, &[]), &later]);
        assert_eq!(asks(&t, &refs, &other, &bot), [false; 4]);
        // The yes.
        t.repo.exposure_ok = true;
        t.at("x", &here);
        let refs = t.repo.read_refs().unwrap();
        assert_eq!(asks(&t, &refs, &joined, &p), [false; 4]);
        assert_eq!(asks(&t, &refs, &joined, &bot), [true; 4]);
    }

    /// Who ends such a merge with a yes has given it for the push too, and
    /// for what agents do with the branch.
    #[test]
    fn a_yes_at_a_merge_is_heard_at_the_push() {
        let mut t = T::new();
        let hub = t.top.path().join("hub");
        fs::create_dir_all(&hub).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        t.repo.push(&hub, "main", &bot, None, None).unwrap();
        t.repo.switch("old", None, false, &p).unwrap();
        t.rules("public **\n# x\n");
        t.repo.push(&hub, "old", &bot, None, None).unwrap();
        t.repo.merge("main", &bot, None).unwrap();
        (t.repo)
            .resolve_conflict(policy::POLICY_FILE, crate::merge::Take::Ours, None)
            .unwrap();
        assert!(t.commit(&p).is_err() && t.commit(&bot).is_err());
        t.repo.exposure_ok = true;
        let yes = t.commit(&p).unwrap();
        t.repo.exposure_ok = false;
        assert_eq!(t.repo.read_commit(&yes).unwrap().parents.len(), 2);
        t.put("a.txt", "more\n");
        t.commit(&bot).unwrap();
        t.repo.push(&hub, "old", &bot, None, None).unwrap();
        assert_eq!(
            Repo::open(&hub).unwrap().branches().unwrap()["old"],
            t.tip("old")
        );
    }

    /// And for nothing else: not for what is closed later, by another rule,
    /// or again.
    #[test]
    fn a_yes_at_a_merge_is_for_what_that_closed() {
        const MORE: &str = "public **\nprivate plans/**\nprivate art/**\n";
        const OTHER: &str = "public **\nprivate plans/x\n";
        let t = T::new();
        let (old, shut) = (t.tip("old"), t.tip("main"));
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        let here = t.unasked(OPEN, &[&old]);
        let asks = |from: &str, new: &str| {
            t.at("x", from);
            let refs = t.repo.read_refs().unwrap();
            [Way::Push, Way::Pull, Way::FastForward].map(|way| {
                let r = t.repo.may_move(&refs, "x", Some(new), way, &bot, None);
                r.is_err()
            })
        };
        let yes = t.agreed(p.clone(), OPEN, &[&here, &shut]);
        assert_eq!(asks(&here, &yes), [false; 3]);
        assert_eq!(asks(&here, &t.unasked(OPEN, &[&yes])), [false; 3]);
        let by_bot = t.agreed(bot.clone(), OPEN, &[&here, &shut]);
        assert_eq!(asks(&here, &by_bot), [true; 3]);
        // `main` closed more since, or that branch did and opened it again.
        let more = t.unasked(MORE, &[&shut]);
        t.at("main", &more);
        assert_eq!(asks(&here, &t.unasked(OPEN, &[&yes, &more])), [true; 3]);
        let again = t.unasked(OPEN, &[&t.unasked(SHUT, &[&yes])]);
        assert_eq!(asks(&here, &again), [true; 3]);
        t.at("main", &shut);
        // Closed on both sides, by rules of their own: a yes to the one that
        // was here says nothing of the other.
        let own = t.unasked(SHUT, &[&old]);
        let yes = t.agreed(p, OPEN, &[&own]);
        assert_eq!(asks(&own, &yes), [false; 3]);
        let same = t.unasked(OPEN, &[&yes, &shut]);
        assert_eq!(asks(&own, &same), [false; 3]);
        let other = t.unasked(OTHER, &[&old]);
        t.at("main", &other);
        assert_eq!(asks(&own, &t.unasked(OPEN, &[&yes, &other])), [true; 3]);
    }

    /// `main` closed at `shut`, and beside it `side`, where p said yes to
    /// opening it again with `yes`: all in a shared repository.
    fn said_on_side(t: &T) -> (Repo, String, String) {
        let hub = t.top.path().join("hub");
        fs::create_dir_all(&hub).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        let (p, shut) = (who("p", None), t.tip("main"));
        t.repo.push(&hub, "main", &p, None, None).unwrap();
        let yes = t.agreed(p.clone(), OPEN, &[&shut]);
        let hub = Repo::open(&hub).unwrap();
        assert!(sends(t, &hub, "side", &yes, &p));
        (hub, shut, yes)
    }

    /// Whether `branch` of the shared repository goes to `tip`: asked where it
    /// comes from, and where it arrives (a changed client does not ask).
    fn sends(t: &T, hub: &Repo, branch: &str, tip: &str, by: &By) -> bool {
        t.at(branch, tip);
        t.repo.send_objects(hub, tip).unwrap();
        let refs = hub.read_refs().unwrap();
        let may = t.repo.may_send(hub, &refs, branch, tip, by, None);
        let there = hub.receive(branch, tip, by, None);
        let refused = |e: &RepoError| matches!(e, RepoError::RulesArrive { .. });
        assert!(there.as_ref().err().is_none_or(refused), "{there:?}");
        let pushed = t.repo.push(hub.root(), branch, by, None, None);
        for asked in [may, pushed.map(drop)] {
            assert_eq!(asked.is_ok(), there.is_ok(), "{asked:?} {there:?}");
        }
        there.is_ok()
    }

    /// T401: a yes that was taken back where it was given is one no more, for
    /// whoever brings the older commit without what closed it again.
    #[test]
    fn t401_a_yes_that_was_taken_back_counts_no_more() {
        let (p, bot, q) = (who("p", None), who("p", Some("bot")), who("q", None));
        // Closed again with the same words, with others, in part, by a merge.
        for again in [
            SHUT,
            "public **\nprivate plans/\n",
            "public **\nprivate plans/a/**\n",
            "",
        ] {
            let t = T::new();
            let (hub, shut, yes) = said_on_side(&t);
            // Made while it stood, and moved by nobody who agreed.
            assert!(sends(&t, &hub, "before", &yes, &bot));
            let closed = match again {
                "" => t.unasked(SHUT, &[&yes, &t.unasked(SHUT, &[&shut])]),
                _ => t.unasked(again, &[&yes]),
            };
            assert!(sends(&t, &hub, "side", &closed, &p));
            // A branch may begin at any old commit, and work go on there. One
            // that was open before all this takes it in with nobody asked.
            assert!(sends(&t, &hub, "after", &yes, &bot));
            let more = t.unasked("public **\n# more\n", &[&yes]);
            assert!(sends(&t, &hub, "after", &more, &bot));
            assert!(sends(&t, &hub, "early", &t.tip("old"), &bot));
            assert!(sends(&t, &hub, "early", &yes, &bot));
            for by in [&bot, &q] {
                for new in [
                    t.unasked(OPEN, &[&shut, &yes]),
                    t.unasked(OPEN, &[&yes, &shut]),
                    t.unasked(OPEN, &[&shut, &more]),
                    t.unasked(OPEN, &[&t.unasked(OPEN, &[&shut, &yes])]),
                    yes.clone(),
                    more.clone(),
                ] {
                    assert!(!sends(&t, &hub, "main", &new, by), "{again:?} {by:?}");
                }
            }
            // Nor for a new branch that joins the two, once `main` goes on.
            let main = t.unasked(SHUT, &[&shut]);
            assert!(sends(&t, &hub, "main", &main, &p));
            for by in [&bot, &q] {
                for branch in ["main", "new"] {
                    let new = t.unasked(OPEN, &[&main, &yes]);
                    assert!(!sends(&t, &hub, branch, &new, by), "{again:?} {by:?}");
                }
            }
            // Who agrees says so again, and that counts.
            let new = t.agreed(p.clone(), OPEN, &[&main, &yes]);
            assert!(sends(&t, &hub, "main", &new, &bot), "{again:?}");
        }
    }

    /// T401: the same in one repository, by a merge that only moves the branch
    /// and by one that makes a commit.
    #[test]
    fn t401_a_yes_taken_back_here_counts_for_no_merge() {
        let mut t = T::new();
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        t.repo.switch("side", None, true, &p).unwrap();
        t.repo.exposure_ok = true;
        let yes = t.rules(OPEN);
        t.repo.exposure_ok = false;
        t.rules(SHUT);
        t.repo.switch("main", None, false, &p).unwrap();
        let shut = t.tip("main");
        for apart in [false, true] {
            if apart {
                t.put("b.txt", "b");
                t.commit(&bot).unwrap();
            }
            for by in [&bot, &p] {
                let r = t.repo.merge(&yes, by, None).map(|m| m.outcome);
                assert!(r.is_err(), "{apart} {by:?}: {r:?}");
                assert!(!t.open("main"));
                if t.repo.merging().is_some() {
                    t.repo.merge_abort(None).unwrap();
                }
            }
        }
        // As it is now, `side` opens nothing.
        t.repo.merge("side", &bot, None).unwrap();
        assert!(!t.open("main") && t.tip("main") != shut);
    }

    /// T401: and one that was not taken back goes on counting, for agents too,
    /// whatever others close elsewhere.
    #[test]
    fn t401_a_yes_that_stands_is_asked_about_once() {
        const ART: &str = "public **\nprivate art/**\n";
        const BOTH: &str = "public **\nprivate art/**\nprivate plans/**\n";
        let (p, bot, q) = (who("p", None), who("p", Some("bot")), who("q", None));
        let t = T::new();
        let (hub, shut, yes) = said_on_side(&t);
        // Somebody closes it on a branch of their own, and something else is
        // closed on this one.
        let own = t.unasked(SHUT, &[&yes]);
        assert!(sends(&t, &hub, "own", &own, &q));
        let art = t.unasked(ART, &[&yes]);
        assert!(sends(&t, &hub, "side", &art, &bot));
        // Both ways: it takes `main` in, and `main` takes it.
        let main = t.unasked(SHUT, &[&shut]);
        assert!(sends(&t, &hub, "main", &main, &p));
        let both = t.unasked(ART, &[&art, &main]);
        assert!(sends(&t, &hub, "side", &both, &bot));
        let took = t.unasked(ART, &[&main, &both]);
        assert!(sends(&t, &hub, "main", &took, &bot));
        // `side` is closed. `main` stays open, and what takes it in asks nobody.
        let closed = t.unasked(BOTH, &[&both]);
        assert!(sends(&t, &hub, "side", &closed, &p));
        let work = t.unasked(SHUT, &[&shut]);
        for (branch, by) in [("work", &bot), ("theirs", &q)] {
            assert!(sends(&t, &hub, branch, &work, by));
            let new = t.unasked(ART, &[&work, &took]);
            assert!(sends(&t, &hub, branch, &new, by));
            let shut = t.unasked(BOTH, &[&new]);
            assert!(sends(&t, &hub, branch, &shut, by));
        }
        // But once `main` closes it too, the older commits bring nothing back.
        assert!(sends(&t, &hub, "main", &t.unasked(BOTH, &[&took]), &p));
        assert!(sends(&t, &hub, "last", &work, &bot));
        for old in [&yes, &took] {
            let new = t.unasked(OPEN, &[&work, old]);
            assert!(!sends(&t, &hub, "last", &new, &bot), "{old}");
        }
        // Opened again there with a yes, it is open again.
        let again = t.agreed(p.clone(), OPEN, &[&closed]);
        assert!(sends(&t, &hub, "side", &again, &p));
        for on in [&again, &yes] {
            let new = t.unasked(OPEN, &[&work, on]);
            let name = format!("x{}", &on[..6]);
            assert!(sends(&t, &hub, &name, &new, &bot), "{on}");
        }
    }

    /// T401: nor does a branch of the same name bring it back, once the one
    /// where it was given and taken back is removed.
    #[test]
    fn t401_a_yes_ends_with_the_branch_it_was_given_on() {
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        let t = T::new();
        let (hub, shut, yes) = said_on_side(&t);
        let closed = t.unasked(SHUT, &[&yes]);
        assert!(sends(&t, &hub, "side", &closed, &p));
        let main = t.unasked(SHUT, &[&shut]);
        assert!(sends(&t, &hub, "main", &main, &p));
        // All of it is on another branch, so an agent may remove this one.
        assert!(sends(&t, &hub, "kept", &closed, &p));
        hub.remove_branch("side", None, false, &bot, None).unwrap();
        assert!(sends(&t, &hub, "side", &yes, &bot));
        let new = t.unasked(OPEN, &[&main, &yes]);
        for branch in ["main", "new"] {
            assert!(!sends(&t, &hub, branch, &new, &bot), "{branch}");
        }
        // What took it in while it stood is not less open for it.
        let t = T::new();
        let (hub, shut, yes) = said_on_side(&t);
        let took = t.unasked(OPEN, &[&t.unasked(SHUT, &[&shut]), &yes]);
        assert!(sends(&t, &hub, "main", &took, &bot));
        hub.remove_branch("side", None, false, &bot, None).unwrap();
        let work = t.unasked(SHUT, &[&shut]);
        assert!(sends(&t, &hub, "work", &work, &bot));
        let new = t.unasked(OPEN, &[&work, &took]);
        assert!(sends(&t, &hub, "work", &new, &bot));
    }

    /// T401: only the main line keeps a yes alive by taking it in. Another
    /// branch that did does not bring it anywhere once it is taken back.
    #[test]
    fn t401_only_the_main_line_takes_a_yes_in() {
        let (p, bot, q) = (who("p", None), who("p", Some("bot")), who("q", None));
        for line in ["main", "trunk"] {
            let t = T::new();
            let (hub, shut, yes) = said_on_side(&t);
            if line != "main" {
                assert!(sends(&t, &hub, line, &shut, &p));
                let mut refs = hub.read_refs().unwrap();
                refs.head = line.into();
                hub.write_refs(&refs).unwrap();
            }
            // While it stands, a closed branch takes it in with nobody asked.
            let work = t.unasked(SHUT, &[&shut]);
            assert!(sends(&t, &hub, "work", &work, &q));
            let took = t.unasked(OPEN, &[&work, &yes]);
            assert!(sends(&t, &hub, "work", &took, &q));
            // And so may the main line still, by way of that one.
            let on = t.unasked(&format!("{SHUT}# on\n"), &[&shut]);
            assert!(sends(&t, &hub, "spare", &on, &bot));
            assert!(sends(
                &t,
                &hub,
                "spare",
                &t.unasked(OPEN, &[&on, &took]),
                &bot
            ));
            // Taken back where it was given: `work` is open, and stays alone.
            assert!(sends(&t, &hub, "side", &t.unasked(SHUT, &[&yes]), &p));
            let more = t.unasked(SHUT, &[&on]);
            let new = t.unasked(OPEN, &[&more, &took]);
            for by in [&bot, &q] {
                for (branch, tip) in [
                    ("main", &took),
                    ("main", &new),
                    (line, &took),
                    (line, &new),
                    ("new", &new),
                ] {
                    let name = format!("{line} {branch} {tip} {by:?}");
                    assert!(!sends(&t, &hub, branch, tip, by), "{name}");
                }
            }
            // What the main line took in stands, also for the others, and also
            // when the branch it was given on is gone.
            let again = t.agreed(p.clone(), OPEN, &[&on]);
            assert!(sends(&t, &hub, "given", &again, &p));
            let took = t.unasked(OPEN, &[&on, &again]);
            assert!(sends(&t, &hub, line, &took, &bot));
            if line == "main" {
                hub.remove_branch("given", None, false, &p, None).unwrap();
            } else {
                assert!(sends(&t, &hub, "given", &t.unasked(SHUT, &[&again]), &p));
            }
            let late = t.unasked(SHUT, &[&on]);
            assert!(sends(&t, &hub, "late", &late, &bot));
            assert!(sends(
                &t,
                &hub,
                "late",
                &t.unasked(OPEN, &[&late, &took]),
                &bot
            ));
        }
    }

    /// T401: the same where there is no shared repository. `main` is the main
    /// line there, and with none of that name the branch that is merged into.
    #[test]
    fn t401_only_the_main_line_takes_a_yes_in_here() {
        for line in ["main", "trunk"] {
            let mut t = T::new();
            let (p, bot) = (who("p", None), who("p", Some("bot")));
            let shut = t.tip("main");
            if line != "main" {
                t.repo.switch(line, None, true, &p).unwrap();
                let mut refs = t.repo.read_refs().unwrap();
                refs.branches.0.remove("main");
                t.repo.write_refs(&refs).unwrap();
            }
            t.repo.switch("side", None, true, &p).unwrap();
            t.repo.exposure_ok = true;
            let yes = t.rules(OPEN);
            t.repo.exposure_ok = false;
            t.at("work", &shut);
            t.repo.switch("work", None, false, &bot).unwrap();
            t.repo.merge("side", &bot, None).unwrap();
            assert!(t.open("work"));
            t.put("w.txt", "w");
            t.commit(&bot).unwrap();
            t.repo.switch("side", None, false, &p).unwrap();
            t.rules(SHUT);
            t.repo.switch(line, None, false, &p).unwrap();
            for from in ["work", &yes] {
                let r = t.repo.merge(from, &bot, None).map(|m| m.outcome);
                assert!(r.is_err(), "{line} {from}: {r:?}");
                assert!(!t.open(line));
            }
        }
    }

    /// T401: and what `main` took in there stands for the other branches, also
    /// for whoever is on one of them.
    #[test]
    fn t401_what_main_took_in_stands_on_other_branches_here() {
        let mut t = T::new();
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        let shut = t.tip("main");
        t.repo.switch("side", None, true, &p).unwrap();
        t.repo.exposure_ok = true;
        t.rules(OPEN);
        t.repo.exposure_ok = false;
        // So that `main` takes it in by a merge, and doesn't just move there.
        t.repo.switch("main", None, false, &p).unwrap();
        t.put("m.txt", "m");
        t.commit(&p).unwrap();
        t.repo.merge("side", &bot, None).unwrap();
        t.repo.switch("side", None, false, &p).unwrap();
        t.rules(SHUT);
        t.at("late", &shut);
        t.repo.switch("late", None, false, &bot).unwrap();
        t.put("l.txt", "l");
        t.commit(&bot).unwrap();
        t.repo.merge("main", &bot, None).unwrap();
        assert!(t.open("late"));
    }

    /// Rules that many commits share are read and compared once.
    #[test]
    fn t401_what_was_read_is_not_read_again() {
        let t = T::new();
        let shut = t.tip("main");
        let one = t.unasked(OPEN, &[&shut]);
        let two = t.unasked(OPEN, &[&one]);
        let back = t.unasked(SHUT, &[&two]);
        let again = t.unasked(OPEN, &[&back]);
        let mut asked = Asked::default();
        let first = asked.step(&t.repo, &one, None).unwrap();
        for id in [&one, &again] {
            let next = asked.step(&t.repo, id, None).unwrap();
            assert!(Rc::ptr_eq(&first, &next));
        }
        // One that has none of these commits: only what is known can answer.
        let none = t.top.path().join("none");
        fs::create_dir_all(&none).unwrap();
        let none = Repo::init_bare(&none, None).unwrap();
        let rules = asked.rules_of(&none, &one, None).unwrap();
        assert!(Rc::ptr_eq(&rules, first.to.as_ref().unwrap()));
        assert!(asked.rules_of(&none, &two, None).is_err());
        assert!(
            asked
                .changed(&t.repo, &one, std::slice::from_ref(&shut))
                .unwrap()
        );
        assert!(asked.changed(&none, &one, &[shut]).unwrap());
    }

    /// `n` commits in a row with a yes: of files that were closed again
    /// meanwhile, or (`apart`) each of others. All of them are on a branch of
    /// the shared repository, and the last may go to its `main`.
    fn many_yeses(n: usize, apart: bool) -> (T, Repo, String, String) {
        let t = T::new();
        let p = who("p", None);
        let (hub, mut tip, _) = said_on_side(&t);
        let shut = |from: usize| {
            let each = (from..n).map(|i| format!("private x{i}/**\n"));
            format!("{SHUT}{}", each.collect::<String>())
        };
        if apart {
            tip = t.unasked(&shut(0), &[&tip]);
            assert!(sends(&t, &hub, "main", &tip, &p));
        }
        let from = tip.clone();
        for i in 0..n {
            let last = match apart {
                true => tip,
                false => t.unasked(SHUT, &[&tip]),
            };
            let opens = if apart { &shut(i + 1) } else { OPEN };
            tip = t.agreed(p.clone(), opens, &[&last]);
        }
        t.repo.send_objects(&hub, &tip).unwrap();
        hub.receive("many", &tip, &p, None).unwrap();
        (t, hub, from, tip)
    }

    /// T401: many of them in one push are judged in the time it takes to look
    /// at each. Forty took seconds, and four times as many a minute.
    #[test]
    fn t401_many_yeses_are_each_read_once() {
        let judge = |(_t, hub, _, tip): &(T, Repo, String, String)| {
            // As the push does: nothing is known from before.
            let hub = Repo::open(hub.root()).unwrap();
            let refs = hub.read_refs().unwrap();
            let bot = who("p", Some("bot"));
            let may = hub.may_move(&refs, "main", Some(tip), Way::Push, &bot, None);
            assert!(may.is_ok(), "{may:?}");
        };
        let (few, many) = (many_yeses(40, false), many_yeses(160, false));
        let most = std::time::Duration::from_secs(60);
        crate::scan::growth::assert_linear("yeses", most, || judge(&few), || judge(&many));
        // Each about files of its own: none stands for another.
        judge(&many_yeses(12, true));
        let (t, hub, _, tip) = many_yeses(12, true);
        let shut = t.unasked(&format!("{SHUT}private x7/**\n"), &[&tip]);
        assert!(sends(&t, &hub, "many", &shut, &who("p", None)));
        let bot = who("p", Some("bot"));
        assert!(!sends(&t, &hub, "main", &tip, &bot));
        assert!(sends(&t, &hub, "main", &shut, &bot));
    }

    /// T401: a copy gets the branches one after the other, first the one that
    /// was closed again, and no agent in it is stopped by that.
    #[test]
    fn t401_a_copy_pulls_what_the_shared_repository_let_in() {
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        let t = T::new();
        let (hub, shut, yes) = said_on_side(&t);
        let to = t.top.path().join("copy");
        let (copy, _) = Repo::clone_from(hub.root(), &to, &bot, None, None).unwrap();
        let took = t.unasked(OPEN, &[&shut, &yes]);
        assert!(sends(&t, &hub, "main", &took, &bot));
        assert!(sends(&t, &hub, "side", &t.unasked(SHUT, &[&yes]), &p));
        let pulls = |c: &Repo, b: &str| c.pull(hub.root(), b, false, &bot, None, None);
        pulls(&copy, "side").unwrap();
        copy.switch("work", None, true, &bot).unwrap();
        fs::write(copy.root().join("b.txt"), "b").unwrap();
        let opts = CommitOpts {
            message: "m".into(),
            by: bot.clone(),
            ..Default::default()
        };
        copy.commit(&opts, None).unwrap();
        pulls(&copy, "main").unwrap();
        assert_eq!(copy.merge("main", &bot, None).unwrap().outcome, "merged");
        copy.push(hub.root(), "work", &bot, None, None).unwrap();
        // Once `main` closes it as well, it does not get back there from here.
        let end = t.unasked(SHUT, &[&took]);
        assert!(sends(&t, &hub, "main", &end, &p));
        assert!(sends(&t, &hub, "again", &shut, &bot));
        pulls(&copy, "again").unwrap();
        copy.switch("again", None, false, &bot).unwrap();
        fs::write(copy.root().join("c.txt"), "c").unwrap();
        copy.commit(&opts, None).unwrap();
        assert_eq!(copy.merge(&yes, &bot, None).unwrap().outcome, "merged");
        let no = copy.push(hub.root(), "again", &bot, None, None);
        assert!(matches!(no, Err(RepoError::RulesArrive { .. })), "{no:?}");
    }

    /// T402: whoever brings somebody else's yes hears whose it is, and the
    /// journal keeps it. Not for one's own, nor twice for the same branch.
    #[test]
    fn t402_a_yes_that_others_gave_is_named() {
        let t = T::new();
        let hub = t.top.path().join("hub");
        fs::create_dir_all(&hub).unwrap();
        let hub = Repo::init_bare(&hub, None).unwrap();
        t.repo
            .push(hub.root(), "old", &who("p", None), None, None)
            .unwrap();
        let hub = Repo::open(hub.root()).unwrap();
        let (p, bot, q) = (who("p", None), who("p", Some("bot")), who("q", None));
        let push = |branch: &str, tip: &str, by: &By| {
            t.at(branch, tip);
            let r = t.repo.push(hub.root(), branch, by, None, None).unwrap();
            let last = hub.journal_entries().unwrap().pop().unwrap();
            assert_eq!(
                (last.branch.as_str(), last.new.as_deref()),
                (branch, Some(tip))
            );
            assert_eq!(r.notes.len(), last.yes_brought.len());
            for (note, kept) in r.notes.iter().zip(&last.yes_brought) {
                assert!(note.contains(kept), "{note} {kept}");
            }
            last.yes_brought
        };
        let shut = t.tip("main");
        assert!(push("main", &shut, &q).is_empty());
        // As every line was before there was anything to name.
        let old = fs::read_to_string(hub.dir.join("journal.jsonl")).unwrap();
        assert!(!old.contains("yes_brought"), "{old}");
        // A person's own, and the same by an agent or somebody else.
        let yes = |n: &str| t.agreed(p.clone(), &format!("{OPEN}# {n}\n"), &[&shut]);
        assert!(push("a", &yes("a"), &p).is_empty());
        for (b, by) in [("b", &bot), ("c", &q)] {
            let id = yes(b);
            assert_eq!(push(b, &id, by), [format!("{id} by p")]);
            // More on that branch says nothing new, nor does another branch
            // that starts there.
            let more = t.unasked(&format!("{OPEN}# {b}\n"), &[&id]);
            assert!(push(b, &more, by).is_empty());
            assert!(push(&format!("{b}2"), &more, by).is_empty());
            // Where it opens another one, it counts once more.
            let x = format!("{b}3");
            assert!(push(&x, &shut, by).is_empty());
            assert_eq!(push(&x, &more, by), [format!("{id} by p")]);
        }
        // A name is a commit's to choose, and no place for tricks.
        let odd = who("p\u{1b}[2J\u{202e}\nx", None);
        let id = t.agreed(odd, OPEN, &[&shut]);
        assert_eq!(push("d", &id, &q), [format!("{id} by p [2J x")]);
        assert!(hub.audit().unwrap().ok);
        // By a pull there as well.
        let id = yes("e");
        t.at("e", &id);
        let r = hub.pull(t.repo.root(), "e", false, &q, None, None).unwrap();
        assert!(r.notes[0].contains(&id), "{:?}", r.notes);
        assert_eq!(
            hub.journal_entries()
                .unwrap()
                .pop()
                .unwrap()
                .yes_brought
                .len(),
            1
        );
    }

    /// A push that is refused for its rules leaves nothing there to read.
    #[test]
    fn a_refused_push_sent_nothing() {
        let t = T::new();
        let hub = t.top.path().join("hub");
        fs::create_dir_all(&hub).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        let p = who("p", None);
        for b in ["main", "b"] {
            t.at(b, &t.tip("main"));
            t.repo.push(&hub, b, &p, None, None).unwrap();
        }
        let open = t.unasked(OPEN, &[&t.tip("main")]);
        for b in ["b", "new"] {
            t.at(b, &open);
            for by in [&p, &who("p", Some("bot"))] {
                let no = t.repo.push(&hub, b, by, None, None).unwrap_err();
                assert!(matches!(no, RepoError::RulesArrive { .. }), "{no}");
                assert!(!Repo::open(&hub).unwrap().has_object(&open));
            }
        }
    }

    /// Whoever can read the shared repository can clone it, with a branch that
    /// a person let in there.
    #[test]
    fn a_clone_gets_every_branch_unasked() {
        let mut t = T::new();
        let hub = t.top.path().join("hub");
        fs::create_dir_all(&hub).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        t.at("opens", &t.unasked(OPEN, &[&t.tip("main")]));
        t.repo.exposure_ok = true;
        for b in ["main", "opens"] {
            t.repo.push(&hub, b, &p, None, None).unwrap();
        }
        let to = t.top.path().join("clone");
        let (c, _) = Repo::clone_from(&hub, &to, &bot, None, None).unwrap();
        assert_eq!(c.branches().unwrap()["opens"], t.tip("opens"));
    }

    /// Others landed since, and a history of its own is compared with that:
    /// the shared repository does it, where the sender cannot.
    #[test]
    fn a_sender_that_is_behind_is_judged_there() {
        let t = T::new();
        let (hub, to) = (t.top.path().join("hub"), t.top.path().join("other"));
        fs::create_dir_all(&hub).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        let p = who("p", None);
        t.repo.push(&hub, "main", &p, None, None).unwrap();
        let (repo, _) = Repo::clone_from(&hub, &to, &p, None, None).unwrap();
        fs::write(to.join("a.txt"), "theirs\n").unwrap();
        let opts = CommitOpts {
            message: "m".into(),
            by: p.clone(),
            ..Default::default()
        };
        repo.commit(&opts, None).unwrap();
        repo.push(&hub, "main", &p, None, None).unwrap();
        t.at("open", &t.unasked(OPEN, &[]));
        let no = t.repo.push(&hub, "open", &p, None, None).unwrap_err();
        assert!(matches!(no, RepoError::RulesArrive { .. }), "{no}");
        t.at("shut", &t.unasked(SHUT, &[]));
        t.repo.push(&hub, "shut", &p, None, None).unwrap();
    }

    /// `sc` notes no yes on what an agent commits. One that is there was
    /// written by something else.
    #[test]
    fn a_yes_on_a_commit_of_an_agent_or_nobody_is_none() {
        let mut t = T::new();
        let shut = t.tip("main");
        let says = |by: By| t.agreed(by, OPEN, &[&shut]);
        let (bots, ones) = (says(who("p", Some("bot"))), says(who("p", None)));
        let nobodys = [By::default(), who(" ", None)].map(says);
        let refs = t.repo.read_refs().unwrap();
        for branch in ["main", "new"] {
            for by in [who("p", Some("bot")), who("p", None)] {
                let ask = |id: &str| {
                    let r = t
                        .repo
                        .may_move(&refs, branch, Some(id), Way::Push, &by, None);
                    r.is_err()
                };
                assert!(ask(&bots) && !ask(&ones), "{branch} {by:?}");
                assert!(nobodys.iter().all(|id| ask(id)), "{branch} {by:?}");
            }
        }
        // A person can still say yes to it.
        t.repo.exposure_ok = true;
        let p = who("p", None);
        let r = t
            .repo
            .may_move(&refs, "main", Some(&bots), Way::Push, &p, None);
        assert!(r.is_ok());
    }

    /// A yes goes with its commit wherever that goes, until it is undone.
    #[test]
    fn a_yes_travels_with_the_commit_and_ends_with_an_undo() {
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        let mut t = T::new();
        t.repo.switch("side", None, true, &bot).unwrap();
        t.put(policy::POLICY_FILE, OPEN);
        t.repo.exposure_ok = true;
        let yes = t.commit(&p).unwrap();
        t.repo.exposure_ok = false;
        assert_eq!(
            t.repo.read_commit(&yes).unwrap().exposed,
            [policy::POLICY_FILE]
        );
        t.put("a.txt", "more\n");
        t.commit(&bot).unwrap();
        t.repo.create_branch("copy", None, &bot).unwrap();

        // Regretted: what still holds that commit asks again.
        t.repo.undo(&bot, None).unwrap();
        t.put("a.txt", "a\n");
        let mut refs = t.repo.read_refs().unwrap();
        let back = t
            .repo
            .may_move(&refs, "side", Some(&t.tip("main")), Way::Undo, &p, None);
        t.repo.move_branch(&mut refs, back.unwrap(), &p).unwrap();
        t.put(policy::POLICY_FILE, SHUT);
        t.repo.switch("main", None, false, &bot).unwrap();
        let no = t.repo.merge("copy", &bot, None).unwrap_err();
        assert!(
            matches!(no, RepoError::RulesArrive { agent: true, .. }),
            "{no}"
        );
        assert!(!t.open("main"));
        // Also when it is sent somewhere that knows nothing of the undo.
        let hub = t.top.path().join("hub");
        fs::create_dir_all(&hub).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        t.repo.push(&hub, "main", &bot, None, None).unwrap();
        let send = |t: &T| t.repo.push(&hub, "copy", &bot, None, None);
        let no = send(&t).unwrap_err();
        assert!(matches!(no, RepoError::RulesArrive { .. }), "{no}");

        // Brought back, it is what a person agreed to once more.
        t.at("side", &yes);
        t.repo.merge("copy", &bot, None).unwrap();
        assert!(t.open("main"));
        send(&t).unwrap();
    }

    /// Closed again after that yes, and then opened with nobody asked.
    #[test]
    fn a_yes_does_not_outlast_a_later_closing() {
        let p = who("p", None);
        let mut t = T::new();
        t.repo.switch("side", None, true, &p).unwrap();
        t.repo.exposure_ok = true;
        t.rules(OPEN);
        t.repo.exposure_ok = false;
        let shut = t.rules(SHUT);
        t.repo.switch("main", None, false, &p).unwrap();
        t.at("side", &t.unasked(OPEN, &[&shut]));
        let no = t.repo.merge("side", &p, None).unwrap_err();
        assert!(matches!(no, RepoError::RulesArrive { .. }), "{no}");
    }

    /// The history with that yes was left for one that is closed: an undo
    /// does not bring it back because somebody agreed once.
    #[test]
    fn an_undo_does_not_go_by_an_old_yes() {
        let (p, bot) = (who("p", None), who("p", Some("bot")));
        let mut t = T::new();
        t.repo.exposure_ok = true;
        let yes = t.rules(OPEN);
        t.repo.exposure_ok = false;
        let new = t.unasked(SHUT, &[]);
        t.put("a.txt", "a\n");
        let r = t.repo.follow_rewrite("main", &yes, &new, true, &p, None);
        assert!(r.unwrap());
        assert!(!t.open("main"));
        let no = t.repo.undo(&bot, None).unwrap_err();
        assert!(matches!(no, RepoError::RulesArrive { .. }), "{no}");
        // Nor does a person who only went along with it.
        assert!(t.repo.undo(&p, None).is_err());
        t.repo.exposure_ok = true;
        t.repo.undo(&p, None).unwrap();
        assert!(t.open("main"));
        let told = t.repo.opened().pop().unwrap();
        assert!(told.contains("private plans/**") && told.ends_with("on main"));
    }

    /// One takes back one's own mistake, also one that closed something; not
    /// what somebody else did in between, nor by a way round.
    #[test]
    fn only_all_ones_own_is_taken_back_unasked() {
        let bot = who("p", Some("bot"));
        let t = T::new();
        t.at("main", &t.tip("old"));
        let refused = |t: &T, by: &By| {
            let no = t.repo.undo(by, None).unwrap_err();
            assert!(matches!(no, RepoError::RulesArrive { .. }), "{no}");
            assert!(!t.open("main"));
        };
        // Its own commit, there and back and there.
        t.put(policy::POLICY_FILE, SHUT);
        let own = t.commit(&bot).unwrap();
        t.repo.undo(&bot, None).unwrap();
        assert!(t.open("main"));
        t.repo.undo(&bot, None).unwrap();
        assert_eq!(t.tip("main"), own);
        refused(&t, &who("p", Some("other")));
        refused(&t, &who("q", None));
        t.repo.undo(&bot, None).unwrap();

        // The same rules by a person, brought in by the agent: on the way
        // it adds a commit of its own.
        t.at("side", &t.unasked(SHUT, &[&t.tip("main")]));
        t.put(policy::POLICY_FILE, OPEN);
        t.repo.merge("side", &bot, None).unwrap();
        refused(&t, &bot);
        t.put("a.txt", "bot\n");
        t.commit(&bot).unwrap();
        for _ in 0..4 {
            t.repo.undo(&bot, None).unwrap();
            assert!(!t.open("main"));
        }
    }

    /// What was judged is one move, from one place to another.
    #[test]
    fn a_move_that_was_judged_is_not_used_for_another() {
        let p = who("p", None);
        let t = T::new();
        let mut refs = t.repo.read_refs().unwrap();
        let to = |refs: &Refs| {
            t.repo
                .may_move(refs, "old", Some(&t.tip("main")), Way::Push, &p, None)
        };
        let (once, twice) = (to(&refs).unwrap(), to(&refs).unwrap());
        t.repo.move_branch(&mut refs, once, &p).unwrap();
        let no = t.repo.move_branch(&mut refs, twice, &p).unwrap_err();
        assert!(no.to_string().contains("moved meanwhile"), "{no}");
    }

    /// The one way past [`Repo::may_move`] that others can use is for a commit,
    /// which asked by itself. (An undo of one's own is judged in this file.)
    #[test]
    fn only_a_commit_skips_the_question() {
        let mut commit = 0;
        for (name, text) in sources() {
            // A bench is nobody's repository: what it lands is pushed.
            if name != "moves.rs" {
                let bench = text.matches("Cleared::bench(").count();
                assert_eq!(bench, usize::from(name == "lander.rs"), "{name}");
            }
            if name == "moves.rs" {
                let code = text.split("#[cfg(test)]").next().unwrap();
                assert_eq!(code.matches("Cleared::own(").count(), 1, "only an undo");
            } else {
                assert!(!text.contains("Cleared::own("), "{name}");
                // The current branch, and in one go all the others of a clone
                // from a host.
                let clone = text.matches("Cleared::clone(").count();
                let fills = name == "repo.rs" || name == "parcel.rs";
                assert_eq!(clone, usize::from(fills), "{name}: a new clone");
                commit += text.matches("Cleared::commit(").count();
            }
        }
        assert_eq!(commit, 1, "a new way asks `may_move`");
    }

    /// Where files of the repository are written past links that lead out of
    /// it (`Repo::put`), the list of branches is one of them. Until both are
    /// here this says nothing.
    #[test]
    fn the_branches_are_written_like_every_other_file() {
        let all = sources();
        if all.iter().any(|(name, _)| name == "within.rs") {
            let moves = &all.iter().find(|(n, _)| n == "moves.rs").unwrap().1;
            let code = moves.split("#[cfg(test)]").next().unwrap();
            assert!(
                code.contains(r#"self.put("refs.json", "#),
                "see `write_refs`"
            );
            assert!(!code.contains("write_atomic"), "see `write_refs`");
        }
    }

    /// Every source file: its name and what is in it.
    fn sources() -> Vec<(String, String)> {
        let mut todo = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut out = vec![];
        while let Some(d) = todo.pop() {
            for e in fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    todo.push(p);
                } else {
                    let name = p.file_name().unwrap().to_string_lossy().into_owned();
                    out.push((name, fs::read_to_string(&p).unwrap()));
                }
            }
        }
        out
    }

    /// Nothing outside this file can put a branch somewhere: the tips are
    /// private to it. This is for a file that writes `refs.json` by itself.
    #[test]
    fn only_this_file_writes_the_branches() {
        let mut writes = sources();
        writes.retain(|(_, text)| text.contains("refs.json"));
        let mut writes: Vec<_> = writes.into_iter().map(|(name, _)| name).collect();
        writes.sort();
        assert_eq!(writes, ["moves.rs", "repo.rs"], "repo.rs only reads it");
    }
}
