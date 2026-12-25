//! `sc private restore`: going on after a commit whose private files nobody
//! here can open. Whoever may push can make one, on purpose or because their
//! vault was lost, and until then every folder lacks the private files and
//! nobody can commit next to them (docs/private-files.md).

use super::*;

/// What [`Repo::restore_private`] did.
#[derive(Debug, Clone, Serialize)]
pub struct Restored {
    /// The branch.
    pub branch: String,
    /// The new commit.
    pub commit: String,
    /// The commit whose private files it has.
    pub from: String,
    /// Who made that one.
    pub from_by: String,
    /// How many there are.
    pub files: usize,
    /// Commits that changed private files and whose change is not in it: each
    /// with who made it, and why.
    pub left_out: Vec<(String, String, String)>,
}

impl Repo {
    /// Makes a commit on the current branch with the public files of its tip
    /// and the private files of `rev`, or of the newest commit before the tip
    /// whose private files this person can read. The other commits stay in the
    /// history. Whoever was taken out of those who can read has to name `rev`:
    /// what they cannot open can be good. In the folder, private files that differ from the tip's stop
    /// this, and so does any file that stands where one is to go.
    pub fn restore_private(&self, rev: Option<&str>, by: &By, vault: &Vault) -> Result<Restored> {
        let v = Some(vault);
        let _lock = self.lock()?;
        let mut refs = self.read_refs()?;
        self.check_not_followed(&refs.head)?;
        let usage = |m: String| Err(RepoError::Usage(m));
        if self.read_merge_state().is_some() {
            return usage("a merge is in progress: commit or `sc merge --abort` first".into());
        }
        let Some(tip) = refs.branches.get(&refs.head).cloned() else {
            return usage("there is no commit here yet".into());
        };
        let reads = |id: &str, c: &Commit| match self.read_private(c, id, v) {
            Ok(m) => Ok(Some(m)),
            Err(RepoError::NotShared(..) | RepoError::Vault(VaultError::NotFound(_))) => Ok(None),
            Err(e) => Err(e),
        };
        let old = self.read_commit(&tip)?;
        let line = self.log(&tip, usize::MAX)?;
        let from = match rev {
            Some(r) => self.resolve(r)?,
            None if reads(&tip, &old)?.is_some() => {
                return usage(format!(
                    "you can read the private files of {}, or it has none: nothing to restore. Those of another commit: `sc private restore <commit>`",
                    &tip[..12]
                ));
            }
            None => {
                let mut found = None;
                for (id, c) in &line {
                    if c.private.is_some() && reads(id, c)?.is_some() {
                        found = Some(id.clone());
                        break;
                    }
                }
                if let (Some(id), Some(by)) = (&found, self.left_out_by(vault)?) {
                    return usage(format!(
                        "it seems that {by} took you out of those who can read the private files. Then those of {} are good, and this would put older ones in their place for everybody: ask {by}. If they are not, name the commit to go on from: `sc private restore {}`",
                        &tip[..12],
                        &id[..12]
                    ));
                }
                let Some(id) = found else {
                    return usage(
                        "there is no commit before this one whose private files you can read: ask someone who can for `sc private share` (docs/private-files.md)".into(),
                    );
                };
                id
            }
        };
        let source = self.read_commit(&from)?;
        let Some(files) = reads(&from, &source)?.filter(|m| !m.files.is_empty()) else {
            return usage(format!(
                "commit {} has no private files that you can read",
                &from[..12]
            ));
        };
        if source.private == old.private {
            return usage(format!(
                "{} has the private files of {} already",
                &tip[..12],
                &from[..12]
            ));
        }

        let public = (*self.public_snapshot(&tip, &old)?).clone();
        let mut next = public.clone();
        for (p, key) in &files.files {
            let class = Class::Private;
            let key = key.clone();
            if next.insert(p.clone(), Entry { class, key }).is_some() {
                return usage(format!(
                    "{p} is a public file in {}: remove it in a commit of its own first (`sc commit --skip-private`), then run this again",
                    &tip[..12]
                ));
            }
        }
        // By the rules that are to hold for them from now on.
        let rules = self.rules_or_private(&next, v)?;
        let open = |p: &&String| rules.classify(p) != Class::Private;
        let open: Vec<&str> = files.files.keys().filter(open).map(|p| &p[..]).collect();
        if !open.is_empty() {
            return usage(format!(
                "the rules in {} do not say that these files are private: {}. Put the rule back in {} first (`sc commit --skip-private`), then run this again",
                &tip[..12],
                open.join(", "),
                policy::POLICY_FILE
            ));
        }
        check_checkout_paths("what comes out", next.keys(), true)
            .map_err(|e| RepoError::Usage(e.to_string()))?;
        let mut before = self.head_here_visible(v)?;
        let gov = self.branch_rules(&refs.head, Some(&tip), v)?;
        let changes = diff_snapshots(&before, &next);
        self.enforce_commit_rules(&refs, &gov, Some(&tip), &changes, &next, &[], by, None)?;

        let commit = Commit {
            format: FORMAT,
            parents: vec![tip.clone()],
            tree: old.tree.clone(),
            private: source.private.clone(),
            // Whoever runs this means to, also where they cannot be read.
            replaces_private: old.private.is_some(),
            message: format!("Restore the private files of {}", &from[..12]),
            by: by.clone(),
            time: now(),
            exposed: Vec::new(),
            git: None,
        };
        let raw = serde_json::to_vec(&commit).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        let full = framed("commit", &raw);
        let id = crypto::hex(&crypto::public_id(&full));
        self.write_in_order(&[(id.clone(), full)])?;
        let to = self.may_move(&refs, &refs.head, Some(&id), moves::Way::Commit, by, v)?;
        // The folder first: a file in the way stops this before anything
        // moved, and stopped after it, the same again finds its own files.
        let work = if self.lacks_private()? {
            self.head_and_working()?.1
        } else {
            self.clean_or_going_on(&mut before, &next)?
        };
        self.checkout(&before, &next, &BTreeMap::new(), &work, v)?;
        self.save_local_private(&id, &files)?;
        self.note_next(&id, &next)?;
        self.move_branch(&mut refs, to, by)?;
        self.landed(&next)?;

        let kept = self.ancestors(&from)?;
        let mut left_out = Vec::new();
        for (id, c) in &line {
            let same = c.private == source.private || kept.contains(id);
            let mut changed = c.parents.is_empty();
            for p in &c.parents {
                changed |= self.read_commit(p)?.private != c.private;
            }
            if !same && changed {
                let why = match reads(id, c)? {
                    Some(_) => "you can read them: merge or copy what is needed",
                    None => "you cannot read them",
                };
                left_out.push((id.clone(), c.by.display(), why.into()));
            }
        }
        Ok(Restored {
            branch: refs.head.clone(),
            commit: id,
            from,
            from_by: source.by.display(),
            files: files.files.len(),
            left_out,
        })
    }
}
