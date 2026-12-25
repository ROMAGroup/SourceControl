//! What is private here, for contents that come in from outside.
//!
//! A commit asks before it stores in the open what is private here, by name
//! or by contents ([`Repo::more_open`]). A Git import stores files that no
//! commit here ever looked at, so it asks the same about every file in every
//! commit that it brings in, before it writes anything. Else a private file
//! could go out by way of a Git repository that was made for it.

use super::git::PlannedFile;
use super::*;

/// Contents shorter than this count only with this many letters or digits,
/// or under a name they have here. A history is full of files that hold `{}`
/// or a line break.
const SHORT: usize = 16;
const SHORT_WORD: usize = 4;

/// Private contents.
#[derive(Default)]
struct Closed {
    /// They were never to be stored at all.
    never: bool,
    /// Names they have or had here, folded.
    names: BTreeSet<String>,
}

/// What is private here now, and what comes in that would open it.
#[derive(Default)]
pub(super) struct Known {
    /// By the BLAKE3 hash that names them.
    contents: HashMap<String, Closed>,
    any_never: bool,
    /// The private files of the current commit, folded.
    names: HashSet<String>,
    /// Private files that lie here uncommitted, by size. Read only when
    /// something of that size comes in.
    beside: HashMap<u64, Vec<WorkFile>>,
    /// Every public blob at the tip of a branch here, once it is asked for.
    public: Option<HashSet<String>>,
    /// The rules of the current commit, where those that the import goes by are
    /// not the same: nobody agreed to them yet.
    rules: Option<Policy>,
    /// Whether a path that came in is private by `names` or `rules`.
    asked: HashMap<String, bool>,
    /// Short contents that came in and are closed here, by their Git id: they
    /// count by the name they come in under.
    short: HashMap<String, String>,
    /// Each with its commit, and whether it comes in as public.
    opens: Vec<(String, bool)>,
    said: HashSet<String>,
}

/// Whether these contents are more than what many files hold by chance.
fn tells(data: &[u8]) -> bool {
    let word = |b: &&u8| b.is_ascii_alphanumeric() || !b.is_ascii();
    data.len() >= SHORT || data.iter().filter(word).count() >= SHORT_WORD
}

impl Repo {
    /// What is private here, on every branch and not only the current one: an
    /// import makes branches of its own. `pol`: the rules it goes by.
    pub(super) fn known_private(&self, pol: &Policy, v: Option<&Vault>) -> Result<Known> {
        let mut known = Known::default();
        let head = self.head()?;
        // In a bare repository no rules lie about that somebody could have
        // changed: its imports go by none, or by those that GitHub has.
        let at_head = match &head {
            Some(h) if !self.bare => Some(self.snapshot_visible(h, v)?),
            _ => None,
        };
        // (Private ones cannot be read without the vault, but compared.)
        let text = pol.text().as_bytes();
        let same = |e: &Entry| match e.class {
            Class::Public => e.key == blob_id(text),
            _ => e.key == content_hash(text),
        };
        if let Some(s) = &at_head
            && !s.get(policy::POLICY_FILE).is_some_and(same)
        {
            let rules = self.rules_or_private(s, v)?;
            known.rules = (!rules.same_rules(pol)).then_some(rules);
        }
        // Branches mostly share their private files, and those are read once.
        let mut read = HashSet::new();
        for tip in head.iter().chain(self.branches()?.values()) {
            let c = self.read_commit(tip)?;
            let Some(token) = &c.private else { continue };
            if !read.insert(token.clone()) {
                continue;
            }
            let of_head = Some(tip) == head.as_ref();
            let private = match self.read_private(&c, tip, v) {
                Ok(m) => m.files,
                // As in a commit: without the vault, only what this computer
                // has seen is known.
                Err(RepoError::NeedVault(_)) if v.is_none() => continue,
                // Another branch's files that never reached this vault.
                Err(RepoError::Vault(VaultError::NotFound(_))) if !of_head => continue,
                // Nobody here ever saw what is in them.
                Err(RepoError::NotShared(..)) => continue,
                Err(e) => return Err(e),
            };
            for (p, k) in private {
                known.contents.entry(k).or_default();
                if of_head && !self.bare {
                    known.names.insert(fold_name(&p));
                }
            }
        }
        for (hash, never, names) in self.read_held()?.contents() {
            let c = known.contents.entry(hash).or_default();
            c.never |= never;
            c.names.extend(names);
            known.any_never |= never;
        }
        if !self.bare {
            known.beside = self.private_beside(at_head.as_ref(), known.rules.as_ref())?;
        }
        Ok(known)
    }

    /// The private files here that the current commit, `head`, does not have in
    /// the open: private by the rules here now, or by those of that commit when
    /// they are others.
    fn private_beside(
        &self,
        head: Option<&Snapshot>,
        rules: Option<&Policy>,
    ) -> Result<HashMap<u64, Vec<WorkFile>>> {
        let mut out: HashMap<u64, Vec<WorkFile>> = HashMap::new();
        // (Where there are no rules at all, nobody has said what is private.)
        let now = match self.root.join(policy::POLICY_FILE).is_file() {
            true => Some(Policy::load(&self.root)?),
            false if head.is_none() => return Ok(out),
            false => None,
        };
        let private = |p: &str| {
            let mut by = now.iter().chain(rules);
            by.any(|r| r.classify(p) == Class::Private)
        };
        for f in self.walk()? {
            let stored = head.and_then(|s| s.get(&f.rel));
            if stored.is_none_or(|e| e.class != Class::Public) && private(&f.rel) {
                out.entry(f.size).or_default().push(f);
            }
        }
        Ok(out)
    }

    /// Every blob that anyone who can read a branch here has.
    fn public_blobs(&self) -> Result<HashSet<String>> {
        let mut all = HashSet::new();
        for tip in self.branches()?.values() {
            let c = self.read_commit(tip)?;
            let s = self.public_snapshot(tip, &c)?;
            all.extend(s.values().map(|e| e.key.clone()));
        }
        Ok(all)
    }
}

impl Known {
    /// Whether a file that comes in as private has to be read too: some
    /// contents here were never to be stored.
    pub fn any_never(&self) -> bool {
        self.any_never
    }

    /// What comes in and would open something that is closed here, each with
    /// its commit, and whether it is public (or was only never to be stored).
    pub fn opens(self) -> Vec<(String, bool)> {
        self.opens
    }

    fn say(&mut self, class: Class, path: &str, commit: &str) {
        if self.said.insert(path.to_string()) {
            let path = crate::access::clean_line(path);
            self.opens.push((
                format!("{path} (Git commit {commit})"),
                class == Class::Public,
            ));
        }
    }

    /// `f` comes in: what its name says, and what is known of its contents
    /// already.
    pub fn comes(&mut self, f: &PlannedFile, commit: &str) {
        let (class, path) = (f.class, f.path.as_str());
        if class == Class::Public && !(self.names.is_empty() && self.rules.is_none()) {
            let private = match self.asked.get(path) {
                Some(p) => *p,
                None => {
                    // As in a commit, the rules file is what it was stored as.
                    let rules = self.rules.as_ref().filter(|_| path != policy::POLICY_FILE);
                    let p = rules.is_some_and(|r| r.classify(path) != Class::Public)
                        || self.names.contains(&fold_name(path));
                    self.asked.insert(path.to_string(), p);
                    p
                }
            };
            if private {
                return self.say(class, path, commit);
            }
        }
        if let Some(hash) = self.short.get(&f.blob) {
            let c = &self.contents[hash];
            if (class == Class::Public || c.never) && c.names.contains(&fold_name(path)) {
                self.say(class, path, commit);
            }
        }
    }

    /// The same, for a blob that was not seen before, with its contents and
    /// their hash.
    pub fn holds(
        &mut self,
        repo: &Repo,
        f: &PlannedFile,
        commit: &str,
        data: &[u8],
        hash: &str,
    ) -> Result<()> {
        let class = f.class;
        if data.is_empty() {
            return Ok(());
        }
        for w in self.beside.remove(&(data.len() as u64)).unwrap_or_default() {
            match hash_file(&w.abs, false) {
                Ok(h) => {
                    let c = self.contents.entry(h).or_default();
                    c.names.insert(fold_name(&w.rel));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let Some(c) = self.contents.get(hash) else {
            return Ok(());
        };
        if class != Class::Public && !c.never {
            return Ok(());
        }
        // Not when anyone can read the same here already.
        if class == Class::Public {
            if self.public.is_none() {
                self.public = Some(repo.public_blobs()?);
            }
            if self.public.iter().any(|p| p.contains(&blob_id(data))) {
                return Ok(());
            }
        }
        if tells(data) {
            self.say(class, &f.path, commit);
        } else {
            self.short.insert(f.blob.clone(), hash.to_string());
            self.comes(f, commit);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_many_files_hold_by_chance_says_nothing() {
        for common in [
            "", "\n", "{}\n", "[]", "1\n", "0.1\n", "\r\n\r\n", "// --\n",
        ] {
            assert!(!tells(common.as_bytes()), "{common:?}");
        }
        for word in ["4711\n", "hunter2", "geheim", "ключ", "----------------"] {
            assert!(tells(word.as_bytes()), "{word:?}");
        }
    }
}
