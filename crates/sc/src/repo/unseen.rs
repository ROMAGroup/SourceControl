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
//! - [`Repo::commit_keeps`]: the folder becomes a commit.
//!
//! A file that a readable list no longer names was deleted by somebody, and
//! goes like any other.

use super::*;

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
        let unread = |id: &str| match self.private_of(id, v) {
            Err(e @ (RepoError::OnlyInVault | RepoError::NotShared(..))) => e,
            _ => RepoError::OnlyInVault,
        };
        let mut mended = false;
        if let Some(m) = merge {
            let token = |id: &str| Ok::<_, RepoError>(self.read_commit(id)?.private);
            let base = self.merge_base(parent, &m.theirs)?;
            let came = !m.unseen.1 && self.private_seen(&m.theirs, v)?.is_some();
            let theirs = token(&m.theirs)?;
            // (The same ones as before the two parted: theirs changed none.)
            let changed = match &base {
                Some(b) => theirs != token(b)?,
                None => true,
            };
            if theirs.is_some() && changed && !came {
                return Err(unread(&m.theirs));
            }
            // Theirs goes on from this commit, and says which there are.
            mended = came && base.as_deref() == Some(parent);
        }
        if self.lacks_private() && !mended {
            return Err(unread(parent));
        }
        Ok(())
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
        Ok(!self.bare && (self.lacks_private() || self.branches()?.contains_key(SEALED)))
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
        Ok(match self.lacks_private() {
            true => Private::new(),
            false => self.private_seen(head, v)?.unwrap_or_default(),
        })
    }

    // ---- which private files never came to this folder ----
    //
    // By the token that a commit names them with, so it still holds when the
    // branch goes back, or another commit has the same ones.

    fn lacking_path(&self) -> PathBuf {
        self.dir.join("local").join("private-missing")
    }

    /// `None`: a note as `sc` made it before, of the current commit only.
    fn never_came(&self) -> Option<BTreeSet<String>> {
        let raw = match read_capped(&self.lacking_path(), MAX_META) {
            Ok(raw) if raw.is_empty() => return None,
            Ok(raw) => raw,
            Err(_) if !self.lacking_path().exists() => return Some(BTreeSet::new()),
            // Taken for all of them: then nothing is.
            Err(_) => return None,
        };
        let lines = String::from_utf8_lossy(&raw);
        Some(lines.lines().map(String::from).collect())
    }

    fn head_token(&self) -> Result<Option<String>> {
        Ok(match self.head()? {
            Some(h) => self.read_commit(&h)?.private,
            None => None,
        })
    }

    /// True when the current commit has private files that are not in the
    /// folder: nobody here could read them when the folder came to it.
    pub(super) fn lacks_private(&self) -> bool {
        match self.never_came() {
            None => true,
            Some(t) if t.is_empty() => false,
            Some(t) => self
                .head_token()
                .map_or(true, |h| h.is_some_and(|h| t.contains(&h))),
        }
    }

    /// Notes whether that is so, now that the folder has the files of `next`,
    /// the current commit's as far as they can be seen.
    pub(super) fn note_lacking(&self, next: &Snapshot) -> Result<()> {
        let came = next.values().any(|e| e.class == Class::Private);
        match self.head_token()? {
            Some(token) => self.note_came(&token, came),
            // (A note of before is of another commit.)
            None if self.never_came().is_none() => self.write_never_came(&BTreeSet::new()),
            None => Ok(()),
        }
    }

    /// Notes the same where the branch goes from `head`, the current commit,
    /// to `next` and the folder stays as it is. If the private files of `head`
    /// never came, it has none of `next` either. If they did, what it lacks of
    /// `next` was deleted by somebody who could read it.
    pub(super) fn note_stays(&self, head: &str, next: &str) -> Result<()> {
        let had = self.read_commit(head)?.private.is_some();
        let lacks = self.lacks_private();
        match self.read_commit(next)?.private {
            Some(token) if had || lacks => self.note_came(&token, !lacks),
            _ => Ok(()),
        }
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
