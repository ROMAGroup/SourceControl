//! A file never becomes more open without a question.
//!
//! A commit compares every file it is about to store with what the file was:
//! by its parents' rules, as its parents stored it, and by what is written
//! here. This is for what the parents cannot say. An undo, a switch, a pull
//! or an import brings other rules, or another commit to compare with, and
//! the files of one's own that lie beside the tracked ones stay where they
//! are. So before any of them moves, [`Repo::hold`] writes down what was
//! closed and will not be, in `.sc/local/held.json`. It never leaves this
//! computer.

use super::*;

/// Files that are not tracked are not read for this when they are larger:
/// their path is held, not their contents. A tree of them (build output,
/// databases) is read each time that rules open it.
const MAX_READ: u64 = 1 << 20;
/// Contents shorter than this are too common to mean anything under another
/// name than their own.
const MIN_CONTENTS: u64 = 16;

/// What was closed here.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Held {
    #[serde(flatten)]
    now: Closed,
    /// What a person said may be opened, by the commit that did: an undo of
    /// it takes that back.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    said: BTreeMap<String, Closed>,
    /// Rules that the current commit was made by and does not hold: a link
    /// lies in their place, or they are private and there was no vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rules: Option<Unstored>,
}

/// The commit, and the hash of the rules it was made by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Unstored {
    commit: String,
    rules: String,
}

impl Unstored {
    fn new(commit: &str, rules: &Policy) -> Unstored {
        Unstored {
            commit: commit.to_string(),
            rules: blake3::hash(rules.text().as_bytes()).to_string(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Closed {
    /// Files that are here, by path.
    #[serde(default)]
    files: BTreeMap<String, HeldFile>,
    /// Contents that are no longer where they were, by BLAKE3 hash.
    #[serde(default)]
    contents: BTreeMap<String, Gone>,
}

fn is_denied(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HeldFile {
    /// It was never to be stored; otherwise it was private.
    never: bool,
    /// The hash of its contents, unless it is large or cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hash: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Gone {
    #[serde(default, skip_serializing_if = "is_false")]
    never: bool,
    /// The names they had, folded. None for what was only shown.
    names: BTreeSet<String>,
}

fn is_false(b: &bool) -> bool {
    !b
}

fn class_of(never: bool) -> Class {
    match never {
        true => Class::Never,
        false => Class::Private,
    }
}

impl Held {
    /// The contents that are closed here: their hash, whether they were never
    /// to be stored, and the names they have or had, folded.
    pub fn contents(self) -> impl Iterator<Item = (String, bool, BTreeSet<String>)> {
        let files = self.now.files.into_iter().filter_map(|(p, h)| {
            let names = BTreeSet::from([fold_name(&p)]);
            h.hash.map(|hash| (hash, h.never, names))
        });
        let gone = self.now.contents.into_iter();
        files.chain(gone.map(|(hash, g)| (hash, g.never, g.names)))
    }
}

impl Closed {
    fn is_empty(&self) -> bool {
        self.files.is_empty() && self.contents.is_empty()
    }

    /// The contents `hash` are closed; they were in `path`, if it is known.
    fn note(&mut self, hash: String, never: bool, path: Option<&str>) {
        let g = self.contents.entry(hash).or_default();
        g.never |= never;
        g.names.extend(path.map(fold_name));
    }

    /// `path` is closed. What was `never` stays that.
    fn hold(&mut self, path: &str, never: bool, hash: Option<String>) {
        let never = never || self.files.get(path).is_some_and(|h| h.never);
        self.files
            .insert(path.to_string(), HeldFile { never, hash });
    }

    /// What is closed here or there. A name both have may stand for two
    /// different files.
    fn add(&mut self, there: Closed) {
        for (p, h) in there.files {
            let was = self.files.get(&p).and_then(|h| h.hash.clone());
            if let Some(hash) = was.filter(|w| h.hash.as_ref() != Some(w)) {
                self.note(hash, self.files[&p].never, Some(&p));
            }
            self.hold(&p, h.never, h.hash);
        }
        for (hash, g) in there.contents {
            let now = self.contents.entry(hash).or_default();
            now.never |= g.never;
            now.names.extend(g.names);
        }
    }
}

/// How many can read a file of this class, as an order.
fn openness(c: Class) -> u8 {
    match c {
        Class::Never => 0,
        Class::Private => 1,
        Class::Public => 2,
    }
}

/// What a commit would store more openly than it was.
#[derive(Default)]
pub(super) struct MoreOpen {
    pub public: Vec<String>,
    /// `never` stored, and now for the vault.
    pub vault: Vec<String>,
    /// The same, but without the vault, so left out of this commit; with
    /// the hash of its contents.
    left_out: Vec<(String, String)>,
    /// What its rules open that the ones before kept closed, for people:
    /// the next file there would be public, whether or not one is there now.
    pub rules: Vec<String>,
}

impl MoreOpen {
    pub fn is_empty(&self) -> bool {
        self.public.is_empty() && self.vault.is_empty() && self.rules.is_empty()
    }
}

/// The other commits a new one is compared with.
pub(super) struct Before<'a> {
    pub parent: Option<&'a str>,
    pub parent_snap: &'a Snapshot,
    pub merge: Option<&'a LocalMerge>,
}

/// Every private file in `s`: its path and the hash of its contents.
fn private_in(s: &Snapshot) -> impl Iterator<Item = (&str, &str)> {
    s.iter()
        .filter(|(_, e)| e.class == Class::Private)
        .map(|(p, e)| (p.as_str(), e.key.as_str()))
}

impl Repo {
    fn held_path(&self) -> PathBuf {
        self.dir.join("local").join("held.json")
    }

    pub(super) fn read_held(&self) -> Result<Held> {
        match fs::read(self.held_path()) {
            Ok(b) => serde_json::from_slice(&b).map_err(|_| {
                RepoError::Corrupt(format!(
                    "{} is damaged. It says which files here were private or never stored before the rules changed. This is a person's to settle: see that `sc status` shows none of those as public, then delete it",
                    self.held_path().display()
                ))
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Held::default()),
            Err(e) => Err(self.about_the_list(e)),
        }
    }

    /// Names the list as it is, to tell later whether it changed.
    pub(super) fn held_name(&self) -> Result<String> {
        match fs::read(self.held_path()) {
            Ok(b) => Ok(content_hash(&b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(self.about_the_list(e)),
        }
    }

    /// `e` with the name of the list: it is its owner's alone, so one that
    /// another account made (`sudo sc ...`) stops every commit.
    fn about_the_list(&self, e: io::Error) -> RepoError {
        let at = self.held_path();
        io::Error::new(e.kind(), format!("{}: {e}", at.display())).into()
    }

    fn write_held(&self, was: &Held, held: &Held) -> Result<()> {
        if was == held {
            return Ok(());
        }
        let raw = serde_json::to_vec(held).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        self.inner()?
            .put_as("local/held.json", &raw, true, true)
            .map_err(|e| self.about_the_list(e))
    }

    /// The rules in `s`. `None` when they cannot be read here (private, and
    /// no vault) or do not parse.
    fn rules_in(&self, s: &Snapshot, v: Option<&Vault>) -> Option<Policy> {
        let Some(e) = s.get(policy::POLICY_FILE) else {
            return Policy::parse("").ok();
        };
        let text = self.read_entry(e, v).ok()?;
        Policy::parse(&String::from_utf8_lossy(&text)).ok()
    }

    /// [`Repo::rules_in`] a commit to judge by: everything is private when
    /// they cannot be read.
    pub(super) fn rules_or_private(&self, s: &Snapshot, v: Option<&Vault>) -> Result<Policy> {
        Ok(match self.rules_in(s, v) {
            Some(p) => p,
            None => Policy::parse("")?,
        })
    }

    /// To be called before the rules here change to those in `next`, or the
    /// commit that the next one is compared with to `next` (`None`: there
    /// will be no commit). `also`: another commit whose rules or files are
    /// here now, as of a merge that ends. `leaves`: files that the caller
    /// itself replaces or takes away. `arrives`: the caller also writes the
    /// files of `next` here, and says [`Repo::landed`] when that is done and
    /// written down.
    pub(super) fn hold(
        &self,
        next: Option<&Snapshot>,
        also: Option<&Snapshot>,
        leaves: &dyn Fn(&str) -> bool,
        arrives: bool,
        v: Option<&Vault>,
    ) -> Result<()> {
        let was_held = self.read_held()?;
        let mut held = was_held.clone();
        let head = match self.head()? {
            Some(h) => Some(self.snapshot_visible(&h, v)?),
            None => None,
        };
        // Private contents that go: put back or copied later, they still are.
        let stay: HashSet<&str> = next.into_iter().flat_map(private_in).map(|f| f.1).collect();
        for (p, k) in head.iter().chain(also).flat_map(private_in) {
            // Unless anyone can read the same in `next`.
            let public = || {
                next.and_then(|s| s.get(p)).is_some_and(|e| {
                    e.class == Class::Public
                        && hash_file(&self.root.join(p), true).is_ok_and(|h| h == e.key)
                })
            };
            if !stay.contains(k) && !public() {
                held.now.note(k.to_string(), false, Some(p));
            }
        }
        // Private files that come, which may lie here under the rules of
        // before when this is cut off halfway.
        if arrives {
            for (p, k) in next.into_iter().flat_map(private_in) {
                let there = head.as_ref().and_then(|s| s.get(p));
                if there.is_none_or(|e| e.class != Class::Private) {
                    held.now.hold(p, false, Some(k.to_string()));
                }
            }
        }
        // Rules that say nothing readable open everything, for all we know.
        let open = Policy::parse("public **")?;
        let after = next.and_then(|s| self.rules_in(s, v)).unwrap_or(open);
        // Working rules that do not parse (conflict marks) let nothing be
        // stored; what the commits say still counts.
        let mut now: Vec<(Option<&Snapshot>, Policy)> = Vec::new();
        now.extend(Policy::load(&self.root).ok().map(|r| (None, r)));
        for s in head.iter().chain(also) {
            now.push((Some(s), self.rules_or_private(s, v)?));
        }
        if now.is_empty() {
            now.push((None, Policy::parse("")?));
        }
        // The same rules keep the same files closed. (Not where a commit
        // holds a file as private that its own rules open.)
        let opens = |s: &Snapshot| private_in(s).any(|(p, _)| after.classify(p) == Class::Public);
        if now.iter().all(|(_, r)| r.same_rules(&after)) && !head.iter().chain(also).any(opens) {
            return self.write_held(&was_held, &held);
        }
        for f in self.walk()? {
            let p = f.rel.as_str();
            // A commit says it of the files it has; its rules of others.
            let was = now
                .iter()
                .map(|(s, r)| match s.and_then(|s| s.get(p)) {
                    Some(e) => e.class,
                    None => r.classify(p),
                })
                .min_by_key(|c| openness(*c))
                .unwrap_or(Class::Private);
            if openness(after.classify(p)) <= openness(was) || leaves(p) {
                continue;
            }
            // Anyone can read it where it was, or will be: nothing to hold.
            let public = now
                .iter()
                .filter_map(|(s, _)| *s)
                .chain(next)
                .filter_map(|s| s.get(p))
                .filter(|e| e.class == Class::Public)
                .map(|e| e.key.as_str())
                .collect::<Vec<_>>();
            if !public.is_empty()
                && hash_file(&f.abs, true).is_ok_and(|h| public.contains(&h.as_str()))
            {
                continue;
            }
            // (One that cannot be read is held by its path.)
            let hash = match f.size <= MAX_READ {
                true => hash_file(&f.abs, false).ok(),
                false => None,
            };
            held.now.hold(p, was == Class::Never, hash);
        }
        self.write_held(&was_held, &held)
    }

    /// The files of `next` stand here now, not the held ones of that name.
    pub(super) fn landed(&self, next: &Snapshot) -> Result<()> {
        self.note_lacking(next)?;
        let was = self.read_held()?;
        let mut held = was.clone();
        for (p, h) in &was.now.files {
            let Some(e) = next.get(p) else { continue };
            held.now.files.remove(p);
            if let Some(hash) = h.hash.clone().filter(|hash| *hash != e.key) {
                held.now.note(hash, h.never, Some(p));
            }
        }
        self.write_held(&was, &held)
    }

    /// Private files, edited here, that a person is told to put away.
    pub(super) fn hold_private(&self, paths: &[&str]) -> Result<()> {
        let was = self.read_held()?;
        let mut held = was.clone();
        for p in paths {
            let hash = hash_file(&self.root.join(p), false).ok();
            held.now.hold(p, false, hash);
        }
        self.write_held(&was, &held)
    }

    /// The contents of `path` in `commit` are about to be written out for
    /// somebody: if they are private they are known here from now on, also
    /// when that commit was never the current one.
    pub fn shown(&self, commit: &str, path: &str, v: Option<&Vault>) -> Result<()> {
        match self.snapshot(commit, v)?.get(path) {
            Some(e) if e.class == Class::Private => self.note_private(&e.key, Some(path)),
            _ => Ok(()),
        }
    }

    /// [`Repo::shown`] for `data`, which comes straight from the vault and
    /// goes to `out`, or to the screen: often on its way to a file.
    pub fn shown_from_vault(&self, out: Option<&Path>, data: &[u8]) -> Result<()> {
        // As it is called in a commit, when it lands in this repository.
        let at = out.and_then(|o| {
            let dir = fs::canonicalize(Path::new(".").join(o.parent()?)).ok()?;
            let root = fs::canonicalize(&self.root).ok()?;
            let path = dir.strip_prefix(root).ok()?.join(o.file_name()?);
            Some(path.to_string_lossy().replace('\\', "/"))
        });
        if at.is_none() && (data.len() as u64) < MIN_CONTENTS {
            // A commit knows such short contents only with their name, so a
            // note is of no use, and its hash would confirm a guess.
            return Ok(());
        }
        let hash = crypto::hex(blake3::hash(data).as_bytes());
        self.note_private(&hash, at.as_deref())
    }

    /// Private contents get out: a commit asks before it stores them in the
    /// open. An error when that cannot be noted, so that nothing is written
    /// out unnoticed; but reading goes on in a repository that cannot be
    /// written, because nothing can be committed there either.
    fn note_private(&self, hash: &str, path: Option<&str>) -> Result<()> {
        if self.bare {
            return Ok(());
        }
        let known = |held: &Held| {
            let g = held.now.contents.get(hash);
            g.is_some_and(|g| path.is_none_or(|p| g.names.contains(&fold_name(p))))
        };
        if self.read_held().is_ok_and(|held| known(&held)) {
            return Ok(());
        }
        let note = || -> Result<()> {
            let _lock = self.lock()?;
            let was = self.read_held()?;
            let mut held = was.clone();
            held.now.note(hash.to_string(), false, path);
            self.write_held(&was, &held)
        };
        match note() {
            Err(RepoError::Io(e)) if is_denied(&e) && self.takes_no_commit() => Ok(()),
            r => r,
        }
    }

    /// Whether this account cannot write where a commit puts its branch.
    /// Asked of the system by trying: a mode alone does not tell.
    fn takes_no_commit(&self) -> bool {
        let probe = self.dir.join(format!("probe-{}", std::process::id()));
        let made = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe);
        if made.is_ok() {
            let _ = fs::remove_file(&probe);
        }
        made.is_err_and(|e| is_denied(&e))
    }

    /// Which of `files`, judged by the rules `pol`, this commit would store
    /// more openly than they were. Only files present now: naming deleted
    /// private files in a public commit would leak their names (RT-H7).
    pub(super) fn more_open(
        &self,
        before: &Before,
        pol: &Policy,
        files: &[ChangedFile],
        v: Option<&Vault>,
    ) -> Result<MoreOpen> {
        let Held {
            now: mut held,
            rules: asked,
            ..
        } = self.read_held()?;
        if let Some(for_) = &self.merges_for {
            held.add(Repo::open(for_)?.read_held()?.now);
        }
        // `None`: the same as here. A parent's rules file an older build
        // accepted but this one refuses (a rule form that matched nothing)
        // must not lock the repository: judge against "everything private",
        // which flags every public file as newly exposed rather than none.
        let rules = |s: &Snapshot| -> Result<Option<Policy>> {
            let text = match s.get(policy::POLICY_FILE) {
                Some(e) => self.read_entry(e, v)?,
                None => vec![],
            };
            let same = text == pol.text().as_bytes();
            Ok((!same).then_some(self.rules_or_private(s, v)?))
        };
        let old = match before.parent {
            Some(_) => rules(before.parent_snap)?,
            None => None,
        };
        // A keyless commit still knows the private files when this machine
        // once held them (the cached manifest), which is exactly when it
        // could copy one somewhere public (RT2-C09).
        let cached = match (v, before.parent) {
            (None, Some(p)) => self.snapshot(p, None).unwrap_or_default(),
            _ => Snapshot::new(),
        };
        // The branch being merged in is a parent as well: what is private
        // there stays so, whichever side's rules the merge keeps (RV96-17).
        let theirs = match before.merge {
            Some(m) => self.snapshot_visible(&m.theirs, v)?,
            None => Snapshot::new(),
        };
        let their_rules = match before.merge {
            Some(_) => Some(self.rules_or_private(&theirs, v)?),
            None => None,
        };
        let from_private: HashSet<&String> =
            before.merge.iter().flat_map(|m| &m.from_private).collect();
        let sides = [before.parent_snap, &cached, &theirs];
        let public: HashSet<&str> = sides
            .iter()
            .flat_map(|s| s.values())
            .filter(|e| e.class == Class::Public)
            .map(|e| e.key.as_str())
            .collect();
        let private: HashSet<&str> = sides
            .iter()
            .flat_map(|s| private_in(s))
            .map(|f| f.1)
            .collect();
        // A private file and its copy can both be new.
        let new_private: HashSet<&str> = files
            .iter()
            .filter(|f| f.class == Class::Private && f.len >= MIN_CONTENTS)
            .map(|f| f.plain.as_str())
            .collect();
        let mut held_hashes: HashMap<&str, bool> = HashMap::new();
        for h in held.files.values() {
            if let Some(hash) = &h.hash {
                *held_hashes.entry(hash).or_default() |= h.never;
            }
        }
        // One name on every OS: some ignore case, some write accents their
        // own way. (No commit holds two names that differ only so.)
        let held_files: HashMap<String, &HeldFile> =
            held.files.iter().map(|(p, h)| (fold_name(p), h)).collect();

        let mut out = MoreOpen::default();
        // Not again about rules that the last commit went by and could not
        // store, nor about private ones that are as they were: without the
        // vault only their hash is known.
        let known = before
            .parent
            .is_some_and(|p| asked == Some(Unstored::new(p, pol)))
            || files.iter().any(|f| {
                f.rel == policy::POLICY_FILE
                    && f.class == Class::Private
                    && cached.get(&f.rel).is_some_and(|e| e.key == f.plain)
            });
        // In a merge also when these are the rules of this side: the other
        // one may have closed something since.
        // And a branch that was undone down to nothing starts from the rules it
        // ended with.
        let mine = match (&old, before.merge, before.parent) {
            (None, Some(_), _) => Some(self.rules_or_private(before.parent_snap, v)?),
            (None, None, None) => match self.read_refs()?.ended() {
                Some(tip) => Some(self.rules_or_private(&self.snapshot_visible(tip, v)?, v)?),
                None => None,
            },
            _ => None,
        };
        if let Some(old) = old.as_ref().or(mine.as_ref()).filter(|_| !known) {
            let (mut merged, mut agreed) = (None, vec![]);
            if let (Some(p), Some(m)) = (before.parent, before.merge) {
                let base = match self.merge_base(p, &m.theirs)? {
                    Some(b) => Some(self.rules_or_private(&self.snapshot_visible(&b, v)?, v)?),
                    None => None,
                };
                merged = Some(policy::Merged {
                    theirs: self.rules_or_private(&theirs, v)?,
                    base,
                });
                if !pol.opens(old, merged.as_ref(), &[]).is_empty() {
                    agreed = self.agreed(self, Some(p), &m.theirs, v)?;
                }
            }
            out.rules = pol.opens(old, merged.as_ref(), &agreed);
        }
        for f in files {
            let p = &f.rel;
            // The other side has this file with these contents, as open.
            let there = |e: &Entry| match e.class {
                Class::Public => e.key == f.blob,
                _ => f.class == Class::Private && e.key == f.plain,
            };
            if theirs.get(p).is_some_and(there) {
                continue;
            }
            // The rules file itself is what it was stored as: before there
            // are rules, everything is private, and it has to be written.
            let by_rules = |r: &Policy| (p != policy::POLICY_FILE).then(|| r.classify(p));
            let ours = before.parent_snap.get(p).or_else(|| cached.get(p));
            let name = fold_name(p);
            let mut was = vec![
                match ours {
                    Some(e) => Some(e.class),
                    None => old.as_ref().and_then(by_rules),
                },
                held_files.get(&name).map(|h| class_of(h.never)),
            ];
            // One that is not ours is theirs, or was made while the merge
            // waits. (Of ours, their class counts when the merge took it
            // from them.)
            if ours.is_none() {
                was.push(match theirs.get(p) {
                    Some(e) => Some(e.class),
                    None => their_rules.as_ref().and_then(by_rules),
                });
            }
            if from_private.contains(p) {
                was.push(Some(Class::Private));
            }
            // Moving or copying what is closed to a more open path counts
            // too (RT-H11), unless it is as open somewhere already.
            let plain = f.plain.as_str();
            if f.len > 0 && !public.contains(f.blob.as_str()) {
                let long = f.len >= MIN_CONTENTS;
                was.push((private.contains(plain)).then_some(Class::Private));
                was.push((new_private.contains(plain)).then_some(Class::Private));
                was.push(
                    held_hashes
                        .get(plain)
                        .filter(|_| long)
                        .map(|never| class_of(*never)),
                );
                was.push(
                    held.contents
                        .get(plain)
                        .filter(|g| long || g.names.contains(&name))
                        .map(|g| class_of(g.never)),
                );
            }
            if was
                .into_iter()
                .flatten()
                .any(|w| openness(f.class) > openness(w))
            {
                match f.class {
                    Class::Public => out.public.push(p.clone()),
                    _ if v.is_none() => out.left_out.push((p.clone(), f.plain.clone())),
                    _ => out.vault.push(p.clone()),
                }
            }
        }
        Ok(out)
    }

    /// Brings the list up to date with a commit that is about to be the
    /// current one, `new`: what it leaves out is held, and what it drops.
    pub(super) fn hold_for_commit(
        &self,
        before: &Before,
        new: &Snapshot,
        more: &MoreOpen,
        v: Option<&Vault>,
    ) -> Result<()> {
        let was = self.read_held()?;
        let mut held = was.clone();
        // Left out for want of the vault, and the rules that kept them
        // `never` stored are gone with this commit.
        for (p, hash) in &more.left_out {
            held.now.hold(p, true, Some(hash.clone()));
        }
        let stay: HashSet<&str> = private_in(new).map(|f| f.1).collect();
        let theirs = match before.merge {
            Some(m) => self.snapshot_visible(&m.theirs, v)?,
            None => Snapshot::new(),
        };
        for (p, k) in private_in(before.parent_snap).chain(private_in(&theirs)) {
            if !stay.contains(k) {
                held.now.note(k.to_string(), false, Some(p));
            }
        }
        self.write_held(&was, &held)
    }

    /// After the commit `id`, which is `new`: what a person confirmed is
    /// held no longer, what it stores says itself what it is, and a file
    /// that is gone is only known by its contents.
    pub(super) fn release(
        &self,
        id: &str,
        pol: &Policy,
        new: &Snapshot,
        more: &MoreOpen,
        files: &[ChangedFile],
    ) -> Result<()> {
        let was = self.read_held()?;
        let mut held = was.clone();
        let stored = pol.text().is_empty() || new.contains_key(policy::POLICY_FILE);
        held.rules = (!stored).then(|| Unstored::new(id, pol));
        let confirmed: HashSet<&String> = more.public.iter().chain(&more.vault).collect();
        let names: HashSet<String> = confirmed.iter().map(|p| fold_name(p)).collect();
        let mut said = Closed::default();
        for f in files.iter().filter(|f| confirmed.contains(&f.rel)) {
            if let Some(g) = held.now.contents.remove(&f.plain) {
                said.contents.insert(f.plain.clone(), g);
            }
        }
        for (p, h) in &was.now.files {
            // (A name that is not text counts as gone: its contents are known.)
            let gone = || {
                h.hash.is_some()
                    && fs::symlink_metadata(self.root.join(p))
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            };
            if names.contains(&fold_name(p)) {
                said.files.insert(p.clone(), h.clone());
            } else if new.contains_key(p) {
                // It says itself what it is.
            } else if gone() {
                if let Some(hash) = h.hash.clone() {
                    held.now.note(hash, h.never, Some(p));
                }
            } else {
                continue;
            }
            held.now.files.remove(p);
        }
        if !said.is_empty() {
            held.said.insert(id.to_string(), said);
        }
        self.write_held(&was, &held)
    }

    /// The current commit goes from `from` to `to` by an undo: what a person
    /// confirmed with `from` is held again, and what they did with `to` is
    /// not (an undo of that undo).
    pub(super) fn unsay(&self, from: Option<&str>, to: Option<&str>) -> Result<()> {
        let was = self.read_held()?;
        let mut held = was.clone();
        if let Some(said) = to.and_then(|c| was.said.get(c)) {
            held.now.files.retain(|p, _| !said.files.contains_key(p));
            held.now
                .contents
                .retain(|k, _| !said.contents.contains_key(k));
        }
        if let Some(said) = from.and_then(|c| was.said.get(c)) {
            for (p, h) in &said.files {
                held.now.hold(p, h.never, h.hash.clone());
            }
            for (k, g) in &said.contents {
                held.now.note(k.clone(), g.never, None);
                let now = held.now.contents.entry(k.clone()).or_default();
                now.names.extend(g.names.iter().cloned());
            }
        }
        self.write_held(&was, &held)
    }
}
