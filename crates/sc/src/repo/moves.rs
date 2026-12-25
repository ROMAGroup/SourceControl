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

/// The branches, and which one is current.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(super) struct Refs {
    pub head: String,
    pub branches: Tips,
    /// Where branches that were taken away ended: one of that name made
    /// later is compared with it.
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
}

impl Way {
    /// What the journal calls it.
    fn word(self) -> &'static str {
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
        }
    }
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
        }
    }

    /// Takes back the last move of the current branch, by who made all of it.
    fn own(refs: &Refs, new: Option<&str>) -> Cleared {
        Cleared {
            branch: refs.head.clone(),
            old: refs.branches.get(&refs.head).cloned(),
            new: new.map(String::from),
            way: Way::Undo,
        }
    }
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
        let opens = self.opens_here(self, &before, new, way != Way::Undo, v)?;
        if opens.is_empty() {
            return Ok(cleared);
        }
        if self.exposure_ok && by.agent.is_none() {
            self.say_opened(opens.into_iter().map(|o| format!("{o}, on {branch}")));
            return Ok(cleared);
        }
        Err(self.rules_arrive(refs, branch, opens, by))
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
        let opens = self.opens_here(to, &before, new, true, v)?;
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
        yes: bool,
        v: Option<&Vault>,
    ) -> Result<Vec<String>> {
        let mut all = Vec::new();
        for old in before {
            for o in self.opens_between(to, old, new, yes, v)? {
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
    /// closed. With `yes`, not what a person agreed to in between, and did
    /// not undo here or in `to`.
    fn opens_between(
        &self,
        to: &Repo,
        before: &Before,
        new: &str,
        yes: bool,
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
        if opens.is_empty() || !yes {
            return Ok(opens);
        }
        match self.agreed(to, Some(&before.at), new, v)? {
            a if a.is_empty() => Ok(opens),
            a => Ok(now.opens(&was, merged.as_ref(), &a)),
        }
    }

    /// Whether two commits hold the same `.sc-visibility`. `false` when that
    /// takes more than a look.
    fn same_policy_file(&self, a: &str, b: &str) -> Result<bool> {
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
    pub(super) fn agreed(
        &self,
        to: &Repo,
        old: Option<&str>,
        new: &str,
        v: Option<&Vault>,
    ) -> Result<Vec<policy::Agreed>> {
        let had = match old {
            Some(o) => self.ancestors(o)?,
            None => HashSet::new(),
        };
        let mut yes = vec![];
        // Their rules are not those of every parent.
        let mut changed = vec![];
        for id in self.ancestors(new)? {
            if had.contains(&id) {
                continue;
            }
            let c = self.read_commit(&id)?;
            // `sc` lets only a person get past a question, and notes what it
            // was about: files, or the rules file. So one that says it of an
            // agent's commit, or of nobody's, says nothing. (That a client says
            // it of a person's, nobody can tell until people sign: T45.)
            let person = c.by.person.as_ref().filter(|p| !p.trim().is_empty());
            if !c.exposed.is_empty() && c.by.agent.is_none() && person.is_some() {
                yes.push(id.clone());
            }
            for p in &c.parents {
                if !self.same_policy_file(p, &id)? {
                    changed.push(id);
                    break;
                }
            }
        }
        yes.retain(|c| changed.contains(c));
        if yes.is_empty() {
            return Ok(vec![]);
        }
        let mut undone = self.undone()?;
        if self.root != to.root {
            undone.extend(to.undone()?);
        }
        let step = |id: &str| -> Result<policy::Step> {
            let rules = |id: &str| self.rules_or_private(&self.snapshot_visible(id, v)?, v);
            let from = self.read_commit(id)?.parents;
            Ok(policy::Step {
                from: from.iter().map(|p| rules(p)).collect::<Result<_>>()?,
                to: Some(rules(id)?),
            })
        };
        let mut out = vec![];
        for c in &yes {
            if undone.contains(c) {
                continue;
            }
            let mut closed_after = vec![];
            for d in &changed {
                if d != c && self.is_ancestor(c, d)? {
                    closed_after.push(step(d)?);
                }
            }
            out.push(policy::Agreed {
                yes: step(c)?,
                closed_after,
            });
        }
        Ok(out)
    }

    /// Every commit that an undo took off a branch, and that is not on that
    /// branch now.
    fn undone(&self) -> Result<HashSet<String>> {
        let tips = self.read_refs()?.branches;
        let mut out = HashSet::new();
        for e in self.journal_entries()? {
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
            })
            .collect();
        self.journal_all(&entries)?;
        // Every caller holds the lock: remember the generations worked out.
        self.save_graph();
        for one in to {
            Repo::set_one(refs, one)?;
        }
        self.write_refs(refs)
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
                refs.gone.remove(&to.branch);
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
        const ALL: [Way; 11] = [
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
            Way::Branch | Way::Backup => {
                // One of this name was here, and was closed.
                t.repo.create_branch("again", None, by).unwrap();
                let mut refs = t.repo.read_refs().unwrap();
                let to = Cleared {
                    branch: "again".into(),
                    old: Some(shut.clone()),
                    new: None,
                    way: Way::Undo,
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
