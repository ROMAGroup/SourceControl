//! Taking a branch away, and bringing it back (docs/design.md, "Removing a
//! branch"). Only the name goes: the journal keeps where it ended, by whom and
//! when, and its commits stay in the repository like every object.
//!
//! What is on no other branch goes out of everybody's sight with it. So this
//! is judged like a change to each file of those commits.

use super::*;

/// What [`Repo::remove_branch`] and [`Repo::restore_branch`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Removed {
    /// The branch.
    pub branch: String,
    /// The commit it was at, or is at again.
    pub tip: String,
    /// How many commits up to there are on no other branch.
    pub only_there: usize,
}

/// Where a branch was when somebody removed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    /// The commit.
    pub tip: String,
    /// Who removed it there, the last time.
    pub by: String,
    /// When that was.
    pub time: u64,
}

/// So many ends of one name are listed, the newest.
const MOST_ENDS: usize = 20;

impl Repo {
    /// The shared repository of this copy, a directory.
    pub fn shared_directory(&self) -> Result<Repo> {
        let at = self.remote().ok_or_else(|| {
            RepoError::Usage("no remote: set one with `sc remote <directory>`".into())
        })?;
        let to = Repo::open(&at)?;
        if to.id != self.id {
            return Err(RepoError::Usage(
                "the remote is a different repository; only clones of one repository sync".into(),
            ));
        }
        Ok(to)
    }

    /// Whether whoever works here knows what is on `branch`, now at `there`,
    /// before they take it away: `at` names that commit (its first 12
    /// characters or more), or it is here.
    pub fn knows_tip(&self, branch: &str, there: &str, at: Option<&str>) -> Result<()> {
        let short = &there[..12.min(there.len())];
        match at {
            Some(a) if a.len() >= 12 && there.starts_with(&a.to_ascii_lowercase()) => Ok(()),
            Some(a) => Err(RepoError::Behind(format!(
                "{branch} is at {short} there, not at {a:?}. Nothing was removed"
            ))),
            None if self.has_object(there) => Ok(()),
            None => Err(RepoError::Behind(format!(
                "{branch} has commits there that are not here. Nothing was removed. Look at them (`sc pull {branch}`), or say that you mean this one: --at {short}"
            ))),
        }
    }

    /// Takes `branch` away. `tip` is the commit it is at as far as who asks
    /// knows: if it moved since, nothing happens. The rules that hold for
    /// moving it hold here, and no approval lifts them. `others`: also when
    /// commits of someone else are on no other branch (never for an agent).
    pub fn remove_branch(
        &self,
        branch: &str,
        tip: Option<&str>,
        others: bool,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<Removed> {
        check_branch_name(branch)?;
        let usage = |m: String| Err(RepoError::Usage(m));
        let rule = |m: String| Err(RepoError::Governance(m));
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        let rest: Vec<String> = (refs.branches.iter())
            .filter(|(b, _)| *b != branch)
            .map(|(_, t)| t.clone())
            .collect();
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        let Some(at) = refs.branches.get(branch).cloned() else {
            // Asked again, after the answer was lost.
            if let (Some(tip), Some(e)) = (tip, self.last_removal(branch)?)
                && e.old.as_deref() == Some(tip)
                && e.by == *by
            {
                return Ok(Removed {
                    branch: branch.into(),
                    tip: tip.into(),
                    only_there: self.only_at(tip, &rest)?.len(),
                });
            }
            return usage(format!("no branch named {branch:?}: nothing to remove"));
        };
        if let Some(tip) = tip.filter(|t| *t != at) {
            return Err(RepoError::Behind(format!(
                "{branch} moved meanwhile: it is at {}, not at {}. Nothing was removed. Look at what came, then ask again",
                &at[..12],
                tip.get(..12).unwrap_or(tip)
            )));
        }
        self.check_not_followed(branch)?;
        if branch == "main" {
            return usage("main stays: its rules hold for every other branch".into());
        }
        if refs.head == branch {
            return usage(match self.bare {
                true => format!("{branch} stays: it is the main line of this repository"),
                false => format!("you are on {branch}: `sc switch` to another branch first"),
            });
        }
        if !refs.branches.keys().any(|b| b != branch && b != SEALED) {
            return usage(format!("{branch} stays: it is the only branch"));
        }
        if self.merging().as_deref() == Some(branch) {
            return usage(format!(
                "a merge of {branch} is in progress: commit or `sc merge --abort` first"
            ));
        }
        if let Some(e) = self.in_line(branch)? {
            return usage(format!(
                "{e} is in the landing queue: take it out first (`sc queue remove`)"
            ));
        }

        let gov = self.branch_rules(branch, Some(&at), v)?;
        let today = (now() / 86_400) as i64;
        if gov.hold {
            return rule("a legal hold is on: no branch is removed".into());
        }
        if gov.is_protected_branch(branch) {
            return rule(format!(
                "{branch} is protected: its history only moves forward, so it is not removed. A person can take its `branch` line out of the rules first"
            ));
        }
        if let Some(f) = gov.frozen(branch, today) {
            return rule(format!(
                "{branch} is frozen (line {}): it is not removed before that is over",
                f.line
            ));
        }
        // A freeze in any branch's rules keeps others from being made
        // (`check_received_rules`), and would end with that branch.
        if let Some(own) = self.own_rules(Some(&at), v)? {
            let main = match refs.branches.get("main") {
                Some(m) => self.own_rules(Some(m), v)?,
                None => None,
            };
            let held = |b: &str| main.as_ref().is_some_and(|m| m.frozen(b, today).is_some());
            if let Some(f) = own.freezes_on(today).find(|f| !held(&f.branch)) {
                return rule(format!(
                    "the rules on {branch} freeze {} (line {}), and main's do not: it is not removed before that is over",
                    f.branch, f.line
                ));
            }
        }

        let only = self.only_at(&at, &rest)?;
        for id in &only {
            let who = self.read_commit(id)?.by;
            let own = who.person == by.person && (by.agent.is_none() || who.agent == by.agent);
            if !own && (!others || by.agent.is_some()) && !self.is_on_any(&rest, id)? {
                return rule(format!(
                    "commit {} is by {} and on no other branch: only they, or a person with admin rights here, remove {branch}",
                    &id[..12],
                    who.display()
                ));
            }
        }
        if by.agent.is_some() {
            self.check_agents_may(&gov, branch, &only, false, v)?;
        }
        self.check_locks_on(&only, &rest, branch, by)?;

        let closes = self.changes_rules(&only)?;
        let done = Removed {
            branch: branch.into(),
            tip: at,
            only_there: only.len(),
        };
        let to = self.may_move(&refs, branch, None, Way::Remove, by, v)?;
        self.take_away(&mut refs, to, closes, by)?;
        Ok(done)
    }

    /// Puts a branch that [`Repo::remove_branch`] took away back where it
    /// was the last time, by the rules for a new branch.
    pub fn restore_branch(&self, branch: &str, by: &By, v: Option<&Vault>) -> Result<Removed> {
        self.restore_branch_at(branch, None, by, v)
    }

    /// The same for any time it was removed: `at` is the commit it was at then
    /// (its first 12 characters or more).
    pub fn restore_branch_at(
        &self,
        branch: &str,
        at: Option<&str>,
        by: &By,
        v: Option<&Vault>,
    ) -> Result<Removed> {
        check_branch_name(branch)?;
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        let was = match at {
            None => self.last_removal(branch)?.and_then(|e| e.old),
            Some(at) => self.end_at(branch, at)?,
        };
        let here = refs.branches.get(branch).cloned();
        let tip = match (was, here) {
            (Some(was), Some(at)) if was == at => at,
            (_, Some(_)) => {
                return Err(RepoError::Usage(format!("there is a branch {branch:?}")));
            }
            (None, None) => {
                return Err(RepoError::Usage(format!(
                    "no branch named {branch:?} was removed here"
                )));
            }
            (Some(was), None) => {
                self.read_commit(&was)?;
                self.check_not_followed(branch)?;
                if self.bare {
                    self.receive_locked(&mut refs, branch, &was, by, v)?;
                } else {
                    self.check_rules_parse(branch, &was, v)?;
                    self.check_new_protected_branch(&refs, branch, &was)?;
                    if self.remote().is_none() {
                        self.check_received_locks(&refs, None, &was)?;
                    }
                    let to = self.may_move(&refs, branch, Some(&was), Way::Branch, by, v)?;
                    self.move_branch(&mut refs, to, by)?;
                }
                was
            }
        };
        let rest = (refs.branches.iter()).filter(|(b, _)| *b != branch);
        let rest: Vec<&str> = rest.map(|(_, t)| t.as_str()).collect();
        Ok(Removed {
            branch: branch.into(),
            only_there: self.only_at(&tip, &rest)?.len(),
            tip,
        })
    }

    /// The end of `branch` that `at` names. `None`: it was never removed.
    fn end_at(&self, branch: &str, at: &str) -> Result<Option<String>> {
        let ends = self.all_ends(branch)?;
        let id = at.to_ascii_lowercase();
        if id.len() < 12 {
            return Err(RepoError::Usage(format!(
                "{at:?} is too short for a commit: 12 characters or more"
            )));
        }
        let mut found = ends.iter().filter(|e| e.tip.starts_with(&id));
        match (found.next(), found.next()) {
            (Some(one), None) => Ok(Some(one.tip.clone())),
            (None, _) if ends.is_empty() => Ok(None),
            (one, _) => {
                let ends = ends.iter().take(MOST_ENDS).map(|e| &e.tip[..12]);
                Err(RepoError::Usage(format!(
                    "{at:?} names {} of {branch}, which was removed at {}",
                    if one.is_some() { "two ends" } else { "no end" },
                    ends.collect::<Vec<_>>().join(", ")
                )))
            }
        }
    }

    /// Where `branch` was when it was removed, other than at `tip`: each commit
    /// once, the newest removal first, 20 of them at most.
    pub fn other_ends(&self, branch: &str, tip: &str) -> Result<Vec<Ended>> {
        let mut all = self.all_ends(branch)?;
        all.retain(|e| e.tip != tip);
        all.truncate(MOST_ENDS);
        Ok(all)
    }

    fn all_ends(&self, branch: &str) -> Result<Vec<Ended>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for e in self.journal_entries()?.into_iter().rev() {
            if e.branch != branch || e.action != Way::Remove.word() {
                continue;
            }
            if let Some(tip) = e.old.filter(|t| is_id(t) && seen.insert(t.clone())) {
                out.push(Ended {
                    tip,
                    by: e.by.display(),
                    time: e.time,
                });
            }
        }
        Ok(out)
    }

    /// The journal's last word on `branch` being removed.
    fn last_removal(&self, branch: &str) -> Result<Option<JournalEntry>> {
        let all = self.journal_entries()?;
        let gone = |e: &JournalEntry| e.branch == branch && e.action == Way::Remove.word();
        Ok(all.into_iter().rev().find(gone))
    }

    /// The commits of `tip` that none of `rest` has.
    fn only_at(&self, tip: &str, rest: &[&str]) -> Result<Vec<String>> {
        self.range_from(rest, &[tip])
    }

    /// Whether the rules on what is public are not, at each of `commits`,
    /// those of every parent.
    fn changes_rules(&self, commits: &[String]) -> Result<bool> {
        for id in commits {
            let parents = self.read_commit(id)?.parents;
            if parents.is_empty() {
                return Ok(true);
            }
            for p in &parents {
                if !self.same_policy_file(p, id)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Refuses when one of `commits` changed a file that someone else than
    /// `by` has locked: it may be the work that the lock is for.
    fn check_locks_on(
        &self,
        commits: &[String],
        rest: &[&str],
        branch: &str,
        by: &By,
    ) -> Result<()> {
        if !self.bare && self.remote().is_some() {
            return Ok(()); // Only a copy: the shared one is asked for its own.
        }
        let locks: Vec<FileLock> = self.file_locks()?;
        let locks: HashMap<String, FileLock> = (locks.into_iter())
            .filter(|l| !locks::same_holder(&l.by, by))
            .map(|l| (fold_name(&l.path), l))
            .collect();
        if locks.is_empty() {
            return Ok(());
        }
        for id in commits {
            let c = self.read_commit(id)?;
            let mut touched = Vec::new();
            for p in &c.parents {
                touched.extend(self.tree_changes(&self.read_commit(p)?.tree, &c.tree)?);
            }
            if c.parents.is_empty() {
                touched.extend(self.read_tree(&c.tree)?.into_keys());
            }
            let hit = touched.iter().find_map(|p| locks.get(&fold_name(p)));
            if let Some(l) = hit
                && !self.is_on_any(rest, id)?
            {
                return Err(RepoError::FileLocked(format!(
                    "commit {} changes {}, which {} has locked, and is on no other branch than {branch}: it stays until `sc unlock`",
                    &id[..12],
                    l.path,
                    l.by.display()
                )));
            }
        }
        Ok(())
    }
}
