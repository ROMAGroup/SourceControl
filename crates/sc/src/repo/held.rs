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
/// their path is held, not their contents.
const MAX_READ: u64 = 64 << 20;
/// Contents shorter than this are too common to mean anything on their own.
const MIN_CONTENTS: u64 = 16;

/// Files, by path, and contents, by hash, that were closed here.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Held {
    #[serde(default)]
    files: BTreeMap<String, HeldFile>,
    /// Of private files that are no longer where they were.
    #[serde(default)]
    contents: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HeldFile {
    /// It was never to be stored; otherwise it was private.
    never: bool,
    /// The BLAKE3 hash of its contents, unless it is large.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hash: Option<String>,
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
    /// The same, but without the vault, so left out of this commit.
    left_out: Vec<String>,
}

impl MoreOpen {
    pub fn is_empty(&self) -> bool {
        self.public.is_empty() && self.vault.is_empty()
    }
}

/// The other commits a new one is compared with.
pub(super) struct Before<'a> {
    pub parent: Option<&'a str>,
    pub parent_snap: &'a Snapshot,
    pub merge: Option<&'a LocalMerge>,
}

/// Every private file in `s`, by the hash of its contents.
fn private_keys(s: &Snapshot) -> impl Iterator<Item = &str> {
    s.values()
        .filter(|e| e.class == Class::Private)
        .map(|e| e.key.as_str())
}

impl Repo {
    fn held_path(&self) -> PathBuf {
        self.dir.join("local").join("held.json")
    }

    pub(super) fn read_held(&self) -> Result<Held> {
        match fs::read(self.held_path()) {
            Ok(b) => serde_json::from_slice(&b).map_err(|_| {
                RepoError::Corrupt(format!(
                    "{} is damaged. It says which files here were private or never stored before the rules changed. See that `sc status` shows none of those as public, then delete it",
                    self.held_path().display()
                ))
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Held::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn write_held(&self, was: &Held, held: &Held) -> Result<()> {
        if was == held {
            return Ok(());
        }
        let raw = serde_json::to_vec(held).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        Ok(vault::write_atomic(&self.held_path(), &raw)?)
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
    fn rules_or_private(&self, s: &Snapshot, v: Option<&Vault>) -> Result<Policy> {
        Ok(match self.rules_in(s, v) {
            Some(p) => p,
            None => Policy::parse("")?,
        })
    }

    /// To be called before the rules here change to those in `next`, or the
    /// commit that the next one is compared with to `next` (`None`: there
    /// will be no commit). `also`: another commit whose rules or files are
    /// here now, as of a merge that ends. `leaves`: files that the caller
    /// itself replaces or takes away.
    pub(super) fn hold(
        &self,
        next: Option<&Snapshot>,
        also: Option<&Snapshot>,
        leaves: &dyn Fn(&str) -> bool,
        v: Option<&Vault>,
    ) -> Result<()> {
        let was_held = self.read_held()?;
        let mut held = was_held.clone();
        let head = match self.head()? {
            Some(h) => Some(self.snapshot_visible(&h, v)?),
            None => None,
        };
        // Private contents that go: put back or copied later, they still are.
        let stay: HashSet<&str> = next.into_iter().flat_map(private_keys).collect();
        for k in head.iter().chain(also).flat_map(private_keys) {
            if !stay.contains(k) {
                held.contents.insert(k.to_string());
            }
        }
        // Rules that say nothing readable open everything, for all we know.
        let open = Policy::parse("public **")?;
        let after = next.and_then(|s| self.rules_in(s, v)).unwrap_or(open);
        // Working rules that do not parse (conflict marks) let nothing be
        // stored; what the commits say still counts.
        let mut now: Vec<Policy> = Policy::load(&self.root).into_iter().collect();
        for s in head.iter().chain(also) {
            now.push(self.rules_or_private(s, v)?);
        }
        if now.is_empty() {
            now.push(Policy::parse("")?);
        }
        // The same rules keep the same files closed. (Not where a commit
        // holds a file as private that its own rules open.)
        let opens = |s: &Snapshot| {
            s.iter()
                .any(|(p, e)| e.class == Class::Private && after.classify(p) == Class::Public)
        };
        if now.iter().all(|r| r.same_rules(&after)) && !head.iter().chain(also).any(opens) {
            return self.write_held(&was_held, &held);
        }
        let stored = |s: Option<&Snapshot>, p: &str| s.and_then(|s| s.get(p)).cloned();
        for f in self.walk()? {
            let p = f.rel.as_str();
            let here = [stored(head.as_ref(), p), stored(also, p)];
            let was = now
                .iter()
                .map(|r| r.classify(p))
                .chain(here.iter().flatten().map(|e| e.class))
                .min_by_key(|c| openness(*c))
                .unwrap_or(Class::Private);
            if openness(after.classify(p)) <= openness(was) || p == policy::POLICY_FILE || leaves(p)
            {
                continue;
            }
            // Anyone can read it where it was, or will be: nothing to hold.
            let public = here
                .iter()
                .flatten()
                .chain(next.and_then(|s| s.get(p)))
                .filter(|e| e.class == Class::Public)
                .map(|e| e.key.as_str())
                .collect::<Vec<_>>();
            if !public.is_empty() && public.contains(&hash_file(&f.abs, true)?.as_str()) {
                continue;
            }
            let private = here.iter().flatten().find(|e| e.class == Class::Private);
            let hash = match private {
                Some(e) => Some(e.key.clone()),
                None if f.size <= MAX_READ => Some(hash_file(&f.abs, false)?),
                None => None,
            };
            let never = was == Class::Never || held.files.get(p).is_some_and(|h| h.never);
            held.files.insert(f.rel, HeldFile { never, hash });
        }
        self.write_held(&was_held, &held)
    }

    /// The files of `next` stand here now, not the held ones of that name.
    pub(super) fn replaced_by(&self, next: &Snapshot) -> Result<()> {
        let was = self.read_held()?;
        let mut held = was.clone();
        held.files.retain(|p, _| !next.contains_key(p));
        self.write_held(&was, &held)
    }

    /// Which of `files` this commit would store more openly than they were.
    /// Only files present now: naming deleted private files in a public
    /// commit would leak their names (RT-H7).
    pub(super) fn more_open(
        &self,
        before: &Before,
        files: &[ChangedFile],
        v: Option<&Vault>,
    ) -> Result<MoreOpen> {
        let held = self.read_held()?;
        let here = fs::read(self.root.join(policy::POLICY_FILE)).unwrap_or_default();
        // `None`: the same as here. A parent's rules file an older build
        // accepted but this one refuses (a rule form that matched nothing)
        // must not lock the repository: judge against "everything private",
        // which flags every public file as newly exposed rather than none.
        let rules = |s: &Snapshot| -> Result<Option<Policy>> {
            let text = match s.get(policy::POLICY_FILE) {
                Some(e) => self.read_entry(e, v)?,
                None => vec![],
            };
            Ok((text != here).then_some(self.rules_or_private(s, v)?))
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
        let private: HashSet<&str> = sides.iter().flat_map(|s| private_keys(s)).collect();
        let held_contents: HashSet<&str> = held
            .contents
            .iter()
            .chain(held.files.values().filter_map(|h| h.hash.as_ref()))
            .map(String::as_str)
            .collect();
        // One name on every OS: some ignore case, some write accents their
        // own way. (No commit holds two names that differ only so.)
        let held_files: HashMap<String, &HeldFile> =
            held.files.iter().map(|(p, h)| (fold_name(p), h)).collect();

        let mut out = MoreOpen::default();
        for f in files {
            let p = &f.rel;
            if p == policy::POLICY_FILE {
                continue;
            }
            // The other side has this file with these contents, as open.
            let there = |e: &Entry| match e.class {
                Class::Public => e.key == f.blob,
                _ => f.class == Class::Private && e.key == f.plain,
            };
            if theirs.get(p).is_some_and(there) {
                continue;
            }
            let was = [
                old.as_ref().map(|r| r.classify(p)),
                before
                    .parent_snap
                    .get(p)
                    .or_else(|| cached.get(p))
                    .map(|e| e.class),
                // One that neither side has was made while the merge waits.
                // (What they have counts when the merge took it from them:
                // `from_private`.)
                their_rules
                    .as_ref()
                    .filter(|_| !theirs.contains_key(p) && !before.parent_snap.contains_key(p))
                    .map(|r| r.classify(p)),
                held_files.get(&fold_name(p)).map(|h| match h.never {
                    true => Class::Never,
                    false => Class::Private,
                }),
            ];
            let closed = was
                .into_iter()
                .flatten()
                .any(|w| openness(f.class) > openness(w));
            // Moving or copying what is private to a public path counts too
            // (RT-H11), unless anyone can read these contents already.
            let copied = f.class == Class::Public
                && f.len > 0
                && (private.contains(f.plain.as_str())
                    || f.len >= MIN_CONTENTS && held_contents.contains(f.plain.as_str()))
                && !public.contains(f.blob.as_str());
            let joined = f.class == Class::Public && from_private.contains(p);
            if closed || copied || joined {
                match f.class {
                    Class::Public => out.public.push(p.clone()),
                    _ if v.is_none() => out.left_out.push(p.clone()),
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
        for p in &more.left_out {
            let hash = None;
            held.files.insert(p.clone(), HeldFile { never: true, hash });
        }
        let stay: HashSet<&str> = private_keys(new).collect();
        let theirs = match before.merge {
            Some(m) => self.snapshot_visible(&m.theirs, v)?,
            None => Snapshot::new(),
        };
        let had = private_keys(before.parent_snap).chain(private_keys(&theirs));
        for k in had.filter(|k| !stay.contains(k)) {
            held.contents.insert(k.to_string());
        }
        self.write_held(&was, &held)
    }

    /// After a commit: what a person confirmed is held no longer, and a
    /// file that is gone is only known by its contents.
    pub(super) fn release(&self, more: &MoreOpen, files: &[ChangedFile]) -> Result<()> {
        let was = self.read_held()?;
        let mut held = was.clone();
        let said: HashSet<&String> = more.public.iter().chain(&more.vault).collect();
        let names: HashSet<String> = said.iter().map(|p| fold_name(p)).collect();
        held.files.retain(|p, _| !names.contains(&fold_name(p)));
        let gone: Vec<String> = held
            .files
            .keys()
            .filter(|p| {
                fs::symlink_metadata(self.root.join(p))
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            })
            .cloned()
            .collect();
        for p in gone {
            held.contents
                .extend(held.files.remove(&p).and_then(|h| h.hash));
        }
        for f in files.iter().filter(|f| said.contains(&f.rel)) {
            if f.class == Class::Public {
                held.contents.remove(&f.plain);
            }
        }
        self.write_held(&was, &held)
    }
}
