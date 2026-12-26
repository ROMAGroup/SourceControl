//! Private files out of sight.
//!
//! Somebody can work in a repository whose private files they cannot read, or
//! not all of them: without the vault, or with one that nobody let in yet.
//! They see a commit with those files missing. The one rule here:
//!
//! **A private file that somebody cannot read is never taken for deleted.**
//!
//! Whatever writes this folder or a commit asks one of the three questions
//! below first, and so does what foretells it ([`Repo::foresee`]):
//! - [`Repo::folder_keeps`]: the folder goes to another commit,
//! - [`Repo::merge_keeps`]: two commits become one,
//! - [`Repo::commit_keeps`]: the folder becomes a commit, and
//!   [`Repo::may_delete`]: it lacks private files that this side knows of.
//!
//! A file that a readable list no longer names was deleted by somebody, and
//! goes like any other.
//!
//! And whatever these missed, [`Repo::new_commit`] refuses: every commit is
//! made there, and none has fewer private files than the lists that are known
//! say, unless somebody who can read them deleted those.

use super::*;

/// Who decided which private files a new commit has.
pub(super) enum Whose<'a> {
    /// A person, by what is in the folder.
    Folder,
    /// Nobody: `sc` worked it out from both sides.
    Merge,
    /// Git, whose commits these are that were made in this run.
    Git(&'a HashMap<String, (Option<String>, PrivateManifest)>),
    /// Whoever runs `sc private restore`, also where they cannot be read.
    Restore,
}

/// The private files of a commit, each with the hash of its contents.
pub(super) type Private = BTreeMap<String, String>;

impl Repo {
    /// Before the folder, with the private files `had`, goes to `to`. Refuses
    /// when nothing says which private files `to` has, and `v` could not bring
    /// all of `had` back: here may be the last ones that somebody can read.
    pub(super) fn folder_keeps(&self, had: &Private, to: &str, v: Option<&Vault>) -> Result<()> {
        if had.is_empty() || self.private_seen(to, v)?.is_some() {
            return Ok(());
        }
        let gone = self.beyond(had.values(), v)?;
        match had.values().filter(|k| gone.contains(*k)).count() {
            0 => Ok(()),
            n => Err(RepoError::PrivateDiffer(to[..12].to_string(), n)),
        }
    }

    /// Before `theirs` is merged into `ours`, whose private files here are
    /// `had`: those that cannot be read would count as deleted on that side,
    /// and go from what comes out. `goes_on`: theirs goes on from ours;
    /// `may_move`: so what comes out is theirs as it is.
    pub(super) fn merge_keeps(
        &self,
        (ours, theirs, branch): (&str, &str, &str),
        had: &Private,
        (goes_on, may_move): (bool, bool),
        v: Option<&Vault>,
    ) -> Result<()> {
        if goes_on && may_move {
            return Ok(());
        }
        let locked = |id: &str| match self.private_of(id, v) {
            Err(RepoError::NotShared(_, reads)) => Ok(Some(reads)),
            Err(RepoError::OnlyInVault) => Ok(Some(false)),
            Err(e) => Err(e),
            Ok(_) => Ok(None),
        };
        // (Only what is to be mended is mended on that branch.)
        if let Some(reads) = locked(theirs)?.filter(|reads| *reads || !had.is_empty()) {
            let on = reads.then(|| branch.to_string());
            return Err(RepoError::MergesLocked(theirs.into(), on, reads));
        }
        // (Where theirs goes on from ours, it is what mends ours.)
        if !goes_on && locked(ours)? == Some(true) {
            return Err(RepoError::MergesLocked(ours.into(), None, true));
        }
        Ok(())
    }

    /// Whether nobody changed a private file on either side of a merge, and
    /// they never came to this folder, nor can `v` bring them all: then nothing
    /// in it is about them, however many of their lists somebody with the key
    /// left here.
    pub(super) fn alike_and_away(
        &self,
        ours: &str,
        theirs: &str,
        base: Option<&str>,
        v: Option<&Vault>,
    ) -> Result<bool> {
        let token = self.read_commit(ours)?.private;
        for id in base.into_iter().chain([theirs]) {
            if self.read_commit(id)?.private != token {
                return Ok(false);
            }
        }
        if !self.lacks_private()? {
            return Ok(false);
        }
        Ok(match self.lists(&[ours, theirs], v)?.swap_remove(0) {
            Some(files) => !self.beyond(files.values(), v)?.is_empty(),
            None => true,
        })
    }

    /// Whether these `conflicts` of a merge are all about public files, and
    /// whoever settles them can end the merge without the key. `o`, `t`: the
    /// files of ours and theirs, as far as they are known.
    ///
    /// A side that lacks such a file, and changed private ones, may have made
    /// it private: that is not told from deleted. And of two sides that both
    /// changed private files, no commit without the key keeps both.
    pub(super) fn told_in_public(
        &self,
        ours: &str,
        theirs: &str,
        base: Option<&str>,
        conflicts: &[Conflict],
        [o, t]: [&Snapshot; 2],
    ) -> Result<bool> {
        let had = match base {
            Some(base) => self.read_commit(base)?.private,
            None => None,
        };
        let ours = self.read_commit(ours)?.private;
        let theirs = self.read_commit(theirs)?.private;
        if ours != had && theirs != had && ours != theirs {
            return Ok(false);
        }
        let public = |side: &Snapshot, same: bool, path: &str| match side.get(path) {
            Some(e) => e.class == Class::Public,
            None => same,
        };
        Ok(conflicts
            .iter()
            .all(|c| public(o, ours == had, &c.path) && public(t, theirs == had, &c.path)))
    }

    /// In a merge where the private files of both `sides` are known, and those
    /// of `base`, where the two parted, are not: the files of which nothing
    /// tells whether one side deleted them or the other added them.
    pub(super) fn not_told(
        &self,
        base: &str,
        [(ours, o), (theirs, t)]: [(&str, &Private); 2],
        v: Option<&Vault>,
    ) -> Result<BTreeSet<String>> {
        let mut unsure = BTreeSet::new();
        for (side, has, lacks) in [(ours, o, t), (theirs, t, o)] {
            let mut only = has.keys().filter(|p| !lacks.contains_key(*p)).peekable();
            if only.peek().is_some() {
                let first = self.first_seen(base, side, v)?;
                // One that came to its side after that is new there.
                let old = only.filter(|p| first.as_ref().is_none_or(|f| f.contains_key(*p)));
                unsure.extend(old.cloned());
            }
        }
        Ok(unsure)
    }

    /// The first private files that can be read on the way from `base`, whose
    /// own cannot, to `tip`. `None`: it is not known where that way began.
    fn first_seen(&self, base: &str, tip: &str, v: Option<&Vault>) -> Result<Option<Private>> {
        let (mut way, mut at) = (Vec::new(), tip.to_string());
        while at != base {
            let first = self.read_commit(&at)?.parents.into_iter().next();
            way.push(at);
            match first {
                Some(p) => at = p,
                None => return Ok(None),
            }
        }
        for id in way.iter().rev() {
            if let Some(files) = self.private_seen(id, v)? {
                return Ok(Some(files));
            }
        }
        Ok(None)
    }

    /// Before the folder becomes a commit after `parent`, and ends `merge`:
    /// what is not in the folder is deleted by that. Refuses when private files
    /// are not in it because they never came. (A commit with `--skip-private`
    /// takes none from the folder, and does not ask.)
    pub(super) fn commit_keeps(
        &self,
        parent: &str,
        merge: Option<&LocalMerge>,
        v: Option<&Vault>,
    ) -> Result<()> {
        let changed = match merge {
            Some(m) => self.changed_there(parent, &m.theirs)?,
            None => false,
        };
        // (Readable by now: too late for a merge that was worked out without.)
        let unread = |id: &str| match self.private_of(id, v) {
            Err(e @ (RepoError::OnlyInVault | RepoError::NotShared(..))) => e,
            _ if changed => RepoError::MergeAgain,
            _ => RepoError::OnlyInVault,
        };
        let mut mended = false;
        if let Some(m) = merge {
            let came = !m.unseen.1 && self.private_seen(&m.theirs, v)?.is_some();
            if self.read_commit(&m.theirs)?.private.is_some() && changed && !came {
                return Err(unread(&m.theirs));
            }
            // Theirs goes on from this commit, and says which there are.
            mended = came && self.merge_base(parent, &m.theirs)?.as_deref() == Some(parent);
        }
        if !mended && self.lacks_private()? {
            return Err(unread(parent));
        }
        Ok(())
    }

    /// Whether `theirs` has other private files than when it and `ours` parted.
    fn changed_there(&self, ours: &str, theirs: &str) -> Result<bool> {
        let token = |id: &str| Ok::<_, RepoError>(self.read_commit(id)?.private);
        Ok(match self.merge_base(ours, theirs)? {
            Some(base) => token(theirs)? != token(&base)?,
            None => true,
        })
    }

    /// Whether a merge waits here that was worked out without the private files
    /// of the current commit, and theirs changed some. Then those of this side
    /// stay away until it is over: in the folder they would be what comes out,
    /// and what theirs did to them would be undone.
    pub(super) fn merged_without(&self) -> Result<bool> {
        match (self.head()?, self.read_merge_state()) {
            (Some(head), Some(m)) => {
                Ok(self.lacks_private()? && self.changed_there(&head, &m.theirs)?)
            }
            _ => Ok(false),
        }
    }

    /// Before that commit, when the private files `gone` of `parent` are not in
    /// the folder: whoever deletes one can read which there are, with their own
    /// vault. Knowing the names is not enough: somebody else may have looked
    /// here. But what theirs deleted in a merge, somebody who could did.
    pub(super) fn may_delete<'a>(
        &self,
        parent: &str,
        gone: impl Iterator<Item = &'a String>,
        merge: Option<&LocalMerge>,
        v: Option<&Vault>,
    ) -> Result<()> {
        let mut gone = gone.peekable();
        if gone.peek().is_none() || self.has_list(parent, v)? {
            return Ok(());
        }
        let left = match merge {
            Some(m) => self.not_deleted_there(parent, &m.theirs, gone, v)?.len(),
            None => gone.count(),
        };
        match (left, v) {
            (0, _) => Ok(()),
            (_, Some(v)) if self.maybe_not_let_in()? => {
                let reads = crate::ring::Kept::find(v, &self.id)?.is_some();
                Err(RepoError::CommitLocked(parent.into(), reads))
            }
            (n, _) => Err(RepoError::NeedVault(n)),
        }
    }

    /// Those of the private files `gone` of `ours` that nothing says `theirs`
    /// deleted since the two parted: it has them, or its list, or that of
    /// where they parted, is not known or never had them.
    fn not_deleted_there<'a>(
        &self,
        ours: &str,
        theirs: &str,
        gone: impl Iterator<Item = &'a String>,
        v: Option<&Vault>,
    ) -> Result<Vec<&'a String>> {
        let base = self.merge_base(ours, theirs)?;
        let ids: Vec<&str> = std::iter::once(theirs).chain(base.as_deref()).collect();
        let mut lists = self.lists(&ids, v)?.into_iter();
        let (Some(Some(t)), Some(Some(b))) = (lists.next(), lists.next()) else {
            return Ok(gone.collect());
        };
        Ok(gone
            .filter(|p| !b.contains_key(*p) || t.contains_key(*p))
            .collect())
    }

    /// The private files of these commits, as far as they are known, each also
    /// through another of them: the same token names the same files.
    pub(super) fn lists(&self, ids: &[&str], v: Option<&Vault>) -> Result<Vec<Option<Private>>> {
        let mut all = Vec::new();
        for id in ids {
            all.push((self.read_commit(id)?.private, self.private_seen(id, v)?));
        }
        let through = |token: &Option<String>| {
            let mut same = all.iter().filter(|(t, _)| t == token);
            same.find_map(|(_, files)| files.clone())
        };
        Ok(all
            .iter()
            .map(|(token, files)| files.clone().or_else(|| through(token)))
            .collect())
    }

    /// A new commit: its id and its object. Every one is made here, whatever
    /// command makes it, and refused when it has fewer private files than a
    /// parent, unless
    /// - only the other side of a merge changed any since the two parted: then
    ///   the same is asked of that one;
    /// - the other side of the merge deleted them since;
    /// - `whose` could read which there are, and left them out.
    ///
    /// `files`: its list, where it has one of its own. `None`: it has the
    /// private files of a parent as they are.
    pub(super) fn new_commit(
        &self,
        c: &Commit,
        files: Option<&Private>,
        whose: Whose<'_>,
        v: Option<&Vault>,
    ) -> Result<(String, Vec<u8>)> {
        for p in &c.parents {
            let had = self.token_of(p, &whose)?;
            if had.is_none() || had == c.private || matches!(whose, Whose::Restore) {
                continue;
            }
            let mut others: Vec<&String> = c.parents.iter().filter(|q| *q != p).collect();
            // One of this run of an import: Git says what it had.
            if let Whose::Git(made) = &whose {
                if made.contains_key(p) || self.has_list(p, v)? {
                    continue;
                }
                others.clear(); // Not written yet.
            }
            // It changed none since the two parted and the other one did, so
            // the other's are right: that one is asked.
            let mut settled = false;
            for q in &others {
                if let Some(base) = self.merge_base(p, q)? {
                    let same = self.read_commit(&base)?.private == had;
                    settled |= same && self.read_commit(q)?.private != had;
                }
            }
            if settled || matches!(whose, Whose::Folder) && self.has_list(p, v)? {
                continue;
            }
            let ids: Vec<&str> = std::iter::once(p)
                .chain(others.iter().copied())
                .map(|s| &**s)
                .collect();
            let known = self.lists(&ids, v)?.swap_remove(0);
            // Nothing says which there were, or are: they may be fewer.
            let (Some(known), Some(files)) = (&known, files) else {
                return Err(RepoError::WouldLose(p.clone()));
            };
            let mut lost: Vec<&String> = known.keys().filter(|f| !files.contains_key(*f)).collect();
            for q in &others {
                lost = self.not_deleted_there(p, q, lost.into_iter(), v)?;
            }
            if !lost.is_empty() {
                return Err(RepoError::WouldLose(p.clone()));
            }
        }
        let raw = serde_json::to_vec(c).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        let full = framed("commit", &raw);
        Ok((crypto::hex(&crypto::public_id(&full)), full))
    }

    fn token_of(&self, id: &str, whose: &Whose<'_>) -> Result<Option<String>> {
        if let Whose::Git(made) = whose
            && let Some((token, _)) = made.get(id)
        {
            return Ok(token.clone());
        }
        Ok(self.read_commit(id)?.private)
    }

    /// Whether `v` has the list of this commit's private files, or it has none.
    pub(super) fn has_list(&self, commit: &str, v: Option<&Vault>) -> Result<bool> {
        match (self.read_commit(commit)?.private, v) {
            (None, _) => Ok(true),
            (Some(token), Some(v)) => Ok(v.contains(&manifest_name(&self.id, &token))?),
            (Some(_), None) => Ok(false),
        }
    }

    /// Those of these private contents that `v` cannot give: all, without one.
    pub(super) fn beyond<'a>(
        &self,
        keys: impl Iterator<Item = &'a String>,
        v: Option<&Vault>,
    ) -> Result<HashSet<&'a String>> {
        let Some(v) = v else {
            return Ok(keys.collect());
        };
        let named: HashMap<String, &String> = keys.map(|k| (blob_name(&self.id, k), k)).collect();
        if named.is_empty() {
            return Ok(HashSet::new());
        }
        let missing = v.missing(named.keys().cloned().collect())?;
        Ok(missing.iter().map(|n| named[n]).collect())
    }

    /// What it means that the vault has no such private file.
    pub(super) fn not_in_vault(&self, e: VaultError) -> RepoError {
        match e {
            VaultError::NotFound(_) if self.maybe_not_let_in().unwrap_or(false) => {
                RepoError::OnlyInVault
            }
            e => e.into(),
        }
    }

    /// Whether a vault may lack private files with nothing lost: they are
    /// shared by key, or never came to this folder (cloned with no vault, so
    /// that `sc` has not looked yet how they are shared).
    pub(super) fn maybe_not_let_in(&self) -> Result<bool> {
        Ok(!self.bare && (self.lacks_private()? || self.branches()?.contains_key(SEALED)))
    }

    fn private_of(&self, commit: &str, v: Option<&Vault>) -> Result<Private> {
        let files = self.read_private(&self.read_commit(commit)?, commit, v);
        Ok(files?.files)
    }

    /// The private files of a commit. `None`: it has some, and only the vault
    /// can tell which, or this one was not let in.
    pub(super) fn private_seen(&self, commit: &str, v: Option<&Vault>) -> Result<Option<Private>> {
        match self.private_of(commit, v) {
            Err(RepoError::OnlyInVault | RepoError::NotShared(..)) => Ok(None),
            r => r.map(Some),
        }
    }

    /// The private files of the current commit `head` that are in the folder,
    /// as far as can be seen: none, where they never came.
    pub(super) fn private_here(&self, head: &str, v: Option<&Vault>) -> Result<Private> {
        Ok(match self.lacks_private()? {
            true => Private::new(),
            false => self.private_seen(head, v)?.unwrap_or_default(),
        })
    }

    // ---- which private files never came to this folder ----
    //
    // By the token that a commit names them with, so it still holds when the
    // branch goes back, or another commit has the same ones. An `sc` of before
    // made no such note: see `never_seen`.

    fn lacking_path(&self) -> PathBuf {
        self.dir.join("local").join("private-missing")
    }

    /// `None`: a note as `sc` made it before, of the current commit only, or
    /// one that is damaged.
    fn never_came(&self) -> Option<BTreeSet<String>> {
        let raw = match read_capped(&self.lacking_path(), MAX_META) {
            Ok(raw) if raw.is_empty() => return None,
            Ok(raw) => raw,
            Err(_) if !self.lacking_path().exists() => return Some(BTreeSet::new()),
            // Taken for all of them: then nothing is.
            Err(_) => return None,
        };
        // One that is not whole says nothing of what it lacks.
        let text = String::from_utf8(raw).ok()?;
        let lines = text.strip_suffix('\n')?.split('\n');
        lines
            .map(|t| sealed::is_token(t).then(|| t.to_string()))
            .collect()
    }

    fn head_token(&self) -> Result<Option<String>> {
        Ok(match self.head()? {
            Some(h) => self.read_commit(&h)?.private,
            None => None,
        })
    }

    /// Whether `commit` is the current one, and nothing says that its private
    /// files came ([`Repo::no_word_of`]). Then they never did, and its list is
    /// not kept here before they do.
    pub(super) fn never_seen(&self, commit: &str) -> Result<bool> {
        Ok(self.head()?.as_deref() == Some(commit) && self.no_word_of(commit)?)
    }

    /// Whether `commit` has private files, and there is neither a note that they
    /// never came nor a list of them. (Files that came left one, and one that is
    /// here since somebody looked is kept apart. So where the note is gone, they
    /// count as never come. A private file in the folder says nothing: it can be
    /// somebody's own.)
    fn no_word_of(&self, commit: &str) -> Result<bool> {
        if self.bare || self.local_private_path(commit).exists() {
            return Ok(false);
        }
        let noted = |t: String| self.never_came().is_none_or(|all| all.contains(&t));
        Ok(!self.read_commit(commit)?.private.is_none_or(noted))
    }

    /// True when the current commit has private files that are not in the
    /// folder: nobody here could read them when the folder came to it.
    pub fn lacks_private(&self) -> Result<bool> {
        let (Some(head), Some(token)) = (self.head()?, self.head_token()?) else {
            return Ok(false);
        };
        let noted = self.never_came().is_none_or(|all| all.contains(&token));
        Ok(noted || self.never_seen(&head)?)
    }

    /// Notes whether that will be so in `next`, before the branch moves there:
    /// the folder has its files as far as they can be seen, `seen`. Also that
    /// it is so in the commit that is left, if only the lack of a note says it.
    pub(super) fn note_next(&self, next: &str, seen: &Snapshot) -> Result<()> {
        if self.bare {
            return Ok(());
        }
        if self.lacks_private()?
            && let Some(token) = self.head_token()?
        {
            self.note_came(&token, false)?;
        }
        match self.read_commit(next)?.private {
            Some(token) => {
                let came = seen.values().any(|e| e.class == Class::Private);
                if came {
                    self.list_came(next)?;
                }
                self.note_came(&token, came)
            }
            None => Ok(()),
        }
    }

    /// The list of `commit`, if it is here, says from now on that its files
    /// came.
    pub(super) fn list_came(&self, commit: &str) -> Result<()> {
        match self.list_here(commit) {
            Some((m, false)) => self.save_local_private(commit, &m, true),
            _ => Ok(()),
        }
    }

    /// What to note where the branch goes from `head`, the current commit, to
    /// `next` and the folder stays as it is: the token of `next`, and whether
    /// its files came. If those of `head` never did, the folder has none of
    /// `next` either. If they did, what it lacks of `next` was deleted by
    /// somebody who could read it. Asked before anything reads `next`.
    pub(super) fn stays(&self, head: Option<&str>, next: &str) -> Result<Option<(String, bool)>> {
        let Some(token) = self.read_commit(next)?.private else {
            return Ok(None);
        };
        let had = match head {
            Some(head) => self.read_commit(head)?.private.is_some(),
            None => false,
        };
        let lacks = self.lacks_private()?;
        Ok(match had || lacks || self.no_word_of(next)? {
            true => Some((token, had && !lacks)),
            false => None,
        })
    }

    /// Notes that the private files of `commit`, the current one, are in the
    /// folder now, and keeps its list here: only that says it for good.
    pub(super) fn they_came(&self, commit: &str, v: Option<&Vault>) -> Result<()> {
        let c = self.read_commit(commit)?;
        if let Some(token) = &c.private {
            self.save_local_private(commit, &self.read_private(&c, commit, v)?, true)?;
            self.note_came(token, true)?;
        }
        Ok(())
    }

    /// Notes whether the private files with this token are in the folder.
    pub(super) fn note_came(&self, token: &str, came: bool) -> Result<()> {
        let was = self.never_came();
        let mut now = was.clone().unwrap_or_default();
        match came {
            true => now.remove(token),
            false => now.insert(token.to_string()),
        };
        if was.as_ref() == Some(&now) {
            return Ok(());
        }
        self.write_never_came(&now)
    }

    fn write_never_came(&self, tokens: &BTreeSet<String>) -> Result<()> {
        if !tokens.is_empty() {
            let lines: Vec<&str> = tokens.iter().map(String::as_str).collect();
            return self.put(self.lacking_path(), (lines.join("\n") + "\n").as_bytes());
        }
        if self.lacking_path().exists() {
            let (dir, name) = (self.inner()?.at("local")?, "private-missing");
            dir.remove_file(name)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Key;

    /// The files at `at`, and in the folders below it, that make a commit:
    /// once for each place in them.
    fn makers(at: &Path) -> Vec<String> {
        if at.is_dir() {
            let all = fs::read_dir(at).unwrap();
            return all.flat_map(|e| makers(&e.unwrap().path())).collect();
        }
        // (Git on Windows gives a checkout CRLF.)
        let text = fs::read_to_string(at).unwrap().replace("\r\n", "\n");
        let text = text.split("\n#[cfg(test)]\n").next().unwrap();
        let name = at.file_name().unwrap().to_str().unwrap();
        vec![name.to_owned(); text.matches(" framed(\"commit\"").count()]
    }

    /// Every commit is made by [`Repo::new_commit`], or nothing asks.
    #[test]
    fn a_commit_is_made_in_one_place() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let made = [src.join("repo"), src.join("repo.rs")];
        let made: Vec<_> = made.iter().flat_map(|p| makers(p)).collect();
        assert_eq!(made, ["unseen.rs"]);

        // A second one is seen, also in a folder of its own.
        let d = tempfile::tempdir().unwrap();
        let below = d.path().join("lander/deeper");
        fs::create_dir_all(&below).unwrap();
        let made = "let c = framed(\"commit\", &raw);\n";
        fs::write(d.path().join("one.rs"), made).unwrap();
        fs::write(below.join("two.rs"), made).unwrap();
        fs::write(below.join("no.rs"), format!("\n#[cfg(test)]\n{made}")).unwrap();
        let mut made = makers(d.path());
        made.sort();
        assert_eq!(made, ["one.rs", "two.rs"]);
    }

    /// Of two notes, cut off anywhere or written over, only what is whole says
    /// something. (Cut off between two of them it looks whole.)
    #[test]
    fn a_note_that_is_not_whole_says_nothing() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        let [a, b] = ["a", "b"].map(|t| t.repeat(32));
        let whole = format!("{a}\n{b}\n");
        r.write_never_came(&[a.clone(), b.clone()].into()).unwrap();
        let read = |text: &[u8]| {
            fs::write(r.lacking_path(), text).unwrap();
            r.never_came()
        };
        assert_eq!(fs::read(r.lacking_path()).unwrap(), whole.as_bytes());
        for n in 0..whole.len() {
            let has = (n == 33).then(|| BTreeSet::from([a.clone()]));
            assert_eq!(read(&whole.as_bytes()[..n]), has, "{n}");
        }
        assert_eq!(read(&vec![0; whole.len()]), None);
        assert_eq!(read(format!("{a}\n\0\0\n").as_bytes()), None);
        assert_eq!(read(whole.as_bytes()), Some(BTreeSet::from([a, b])));
        fs::remove_file(r.lacking_path()).unwrap();
        assert_eq!(r.never_came(), Some(BTreeSet::new()));
    }

    /// base, ours and theirs, each with these private files, and what a merge
    /// of the last two may record.
    struct Three {
        _d: tempfile::TempDir,
        r: Repo,
        v: Vault,
        base: String,
        ours: String,
        theirs: String,
        /// So that no two are the same commit.
        time: std::cell::Cell<u64>,
    }

    fn list(names: &str) -> Private {
        let key = |n| content_hash(format!("{n}").as_bytes());
        names.chars().map(|n| (n.to_string(), key(n))).collect()
    }

    impl Three {
        fn new(base: &str, ours: &str, theirs: &str) -> Three {
            let d = tempfile::tempdir().unwrap();
            let r = Repo::init(&d.path().join("r")).unwrap();
            let v = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
            let mut t = Three {
                _d: d,
                r,
                v,
                base: String::new(),
                ours: String::new(),
                theirs: String::new(),
                time: 0.into(),
            };
            t.base = t.put(&[], base, None);
            let same = |names: &str| (names == base).then(|| t.base.clone());
            let (o, th) = (same(ours), same(theirs));
            t.ours = t.put(&[&t.base], ours, o.as_deref());
            t.theirs = t.put(&[&t.base], theirs, th.as_deref());
            t
        }

        fn commit(&self, parents: &[&str], private: Option<String>) -> Commit {
            let mut batch: Vec<(String, Vec<u8>)> = vec![];
            self.time.set(self.time.get() + 1);
            Commit {
                format: FORMAT,
                parents: parents.iter().map(|p| p.to_string()).collect(),
                tree: self.r.write_tree(&BTreeMap::new(), &mut batch).unwrap(),
                private,
                replaces_private: false,
                message: "m".into(),
                by: By::default(),
                time: self.time.get(),
                exposed: vec![],
                git: None,
            }
        }

        /// A commit that somebody with the vault made. `like`: with the list
        /// of that one.
        fn put(&self, parents: &[&str], names: &str, like: Option<&str>) -> String {
            let mut m = PrivateManifest {
                files: list(names),
                ..Default::default()
            };
            let token = match like {
                Some(id) => self.r.read_commit(id).unwrap().private,
                None if names.is_empty() => None,
                None => {
                    let t = m.new_token().unwrap();
                    let raw = serde_json::to_vec(&m).unwrap();
                    let name = manifest_name(&self.r.id, &t);
                    self.v.put(&name, &raw[..]).unwrap();
                    Some(t)
                }
            };
            let raw = serde_json::to_vec(&self.commit(parents, token)).unwrap();
            let full = framed("commit", &raw);
            let id = crypto::hex(&crypto::public_id(&full));
            self.r.write_in_order(&[(id.clone(), full)]).unwrap();
            id
        }

        fn may(&self, names: &str, whose: Whose<'_>, v: Option<&Vault>) -> bool {
            let token = (!names.is_empty()).then(|| "new".to_string());
            let c = self.commit(&[&self.ours, &self.theirs], token);
            match self.r.new_commit(&c, Some(&list(names)), whose, v) {
                Ok(_) => true,
                Err(RepoError::WouldLose(_)) => false,
                Err(e) => panic!("{e}"),
            }
        }

        /// The merge keeps the list of `like`, without looking.
        fn may_carry(&self, like: &str) -> bool {
            let token = self.r.read_commit(like).unwrap().private;
            let c = self.commit(&[&self.ours, &self.theirs], token);
            self.r.new_commit(&c, None, Whose::Merge, None).is_ok()
        }
    }

    /// Private files changed on neither side, on one, and on both.
    #[test]
    fn a_merge_records_what_its_sides_left() {
        // base, ours, theirs, what has to be there, what more there can be
        for (base, ours, theirs, all) in [
            ("xy", "xy", "xy", "xy"),
            ("xy", "x", "xy", "x"),
            ("xy", "xy", "x", "x"),
            ("xy", "xyz", "xy", "xyz"),
            ("xy", "x", "y", ""),
            ("xy", "xz", "xyw", "xzw"),
            ("xy", "", "xy", ""),
            ("", "x", "y", "xy"),
        ] {
            let t = Three::new(base, ours, theirs);
            let v = Some(&t.v);
            let how = format!("{base}: {ours}, {theirs}");
            assert!(t.may(all, Whose::Merge, v), "{how}");
            assert!(t.may("xyzw", Whose::Merge, v), "{how}");
            for n in all.chars() {
                let less: String = all.chars().filter(|c| *c != n).collect();
                assert!(!t.may(&less, Whose::Merge, v), "{how}, less {n}");
                // By hand, with the key: that is asked for.
                assert!(t.may(&less, Whose::Folder, v), "{how}, less {n}");
                assert!(!t.may(&less, Whose::Folder, None), "{how}, less {n}");
            }
            let t = Three::new(base, ours, theirs);
            // Without the key, only that the one side that changed any has none.
            let none = ours.is_empty() && theirs == base;
            assert_eq!(t.may(all, Whose::Merge, None), none, "{how}");
        }
    }

    /// What the other side did with them is not known: that is no yes.
    #[test]
    fn what_cannot_be_seen_there_was_not_deleted_there() {
        for lost in ["", "base", "theirs"] {
            let t = Three::new("xyz", "xy", "x");
            // Which ones these have was read here before, with the vault.
            for (name, id) in [("ours", &t.ours), ("base", &t.base), ("theirs", &t.theirs)] {
                if name != lost {
                    let c = t.r.read_commit(id).unwrap();
                    t.r.read_private(&c, id, Some(&t.v)).unwrap();
                }
            }
            let may = t.may("x", Whose::Merge, None);
            assert_eq!(may, lost.is_empty(), "{lost}");
        }
    }

    /// Git says what the commits of one import had. Of one from before, only
    /// somebody with the vault can say that its private files are to go.
    #[test]
    fn an_import_does_not_take_away_what_it_cannot_read() {
        let t = Three::new("xy", "x", "y");
        let (mut made, v) = (HashMap::new(), Some(&t.v));
        let c = t.commit(&[&t.ours], None);
        let empty = Private::new();
        let may = |made: &HashMap<_, _>, v| {
            let whose = Whose::Git(made);
            t.r.new_commit(&c, Some(&empty), whose, v).is_ok()
        };
        assert!(!may(&made, None) && may(&made, v));
        let token = t.r.read_commit(&t.ours).unwrap().private;
        made.insert(t.ours.clone(), (token, PrivateManifest::default()));
        assert!(may(&made, None));
    }

    /// As they are: of the side that changed them, and never of the other.
    #[test]
    fn a_merge_keeps_the_list_of_the_side_that_changed_it() {
        let t = Three::new("xy", "x", "xy");
        assert!(t.may_carry(&t.ours) && !t.may_carry(&t.theirs));
        let t = Three::new("xy", "xy", "x");
        assert!(t.may_carry(&t.theirs) && !t.may_carry(&t.ours));
        let t = Three::new("xy", "x", "y");
        assert!(!t.may_carry(&t.ours) && !t.may_carry(&t.theirs));
        let t = Three::new("xy", "xy", "xy");
        assert!(t.may_carry(&t.ours));
        let none = t.commit(&[&t.ours, &t.theirs], None);
        assert!(t.r.new_commit(&none, None, Whose::Merge, None).is_err());
        assert!(t.r.new_commit(&none, None, Whose::Restore, None).is_ok());
    }
}
