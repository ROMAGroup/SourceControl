//! Whether a tree can be checked out, asked once for each directory however
//! many commits have it. [`Repo::read_tree`] looks at every path: for each
//! commit of a long history that is most of the time of a clone.

use super::*;

/// Things read once in this process, up to so many names in them: without an
/// end, going through a long history would keep all of it in memory.
pub(super) struct Kept<T> {
    all: HashMap<String, std::sync::Arc<T>>,
    names: usize,
}

/// Names in what is kept: about 100 MB of them.
const NAMES: usize = if cfg!(test) { 2_000 } else { 500_000 };

impl<T> Default for Kept<T> {
    fn default() -> Kept<T> {
        Kept {
            all: HashMap::new(),
            names: 0,
        }
    }
}

impl<T> Kept<T> {
    pub fn get(&self, id: &str) -> Option<&std::sync::Arc<T>> {
        self.all.get(id)
    }

    /// Keeps `t`, which has so many names. When there are too many, all the
    /// others go: what is needed again is read again.
    pub fn insert(&mut self, id: String, t: std::sync::Arc<T>, names: usize) {
        if self.names + names > NAMES {
            self.all.clear();
            self.names = 0;
        }
        self.names += names + 1;
        self.all.insert(id, t);
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    #[cfg(test)]
    pub fn remove(&mut self, id: &str) {
        self.all.remove(id);
    }
}

/// What is below a directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Shape {
    /// Directories inside each other, at most.
    deep: usize,
    /// Bytes of the longest path, from here on.
    long: usize,
    /// How many files there are.
    files: u64,
    /// Every name in it is good, and no two are the same but for upper and
    /// lower case.
    good: bool,
}

impl Shape {
    fn fits(&self) -> bool {
        self.good && self.deep <= MAX_DEPTH && self.long <= LONGEST
    }
}

/// Files in one commit at most, private ones not counted. Forty directories,
/// each twice in the next, are a million million files in a few kilobytes, and
/// whoever lists them runs out of memory.
pub(super) const MOST_FILES: u64 = if cfg!(test) { 2_000 } else { 1_000_000 };

/// Longest path ([`check_stored_path`]).
const LONGEST: usize = 4096;

impl Repo {
    /// Checks that `tree` can be checked out: what [`Repo::read_tree`] finds
    /// wrong, with its words.
    pub(super) fn check_tree(&self, tree: &str) -> Result<()> {
        let s = self.shape(tree)?;
        if s.files > MOST_FILES {
            return Err(RepoError::Usage(format!(
                "tree {tree} has {} files, and a commit may have {MOST_FILES}",
                s.files
            )));
        }
        if s.fits() {
            return Ok(());
        }
        // Whole paths as names, as `sc` wrote them at first, or bad ones.
        self.list_checked(tree).map(|_| ())
    }

    /// Whether nothing is wrong with `tree`. `false` says nothing: ask
    /// [`Repo::list_checked`].
    pub(super) fn is_sound(&self, tree: &str) -> bool {
        self.shape(tree)
            .is_ok_and(|s| s.files <= MOST_FILES && s.fits())
    }

    fn known_shape(&self, id: &str) -> Option<Shape> {
        self.shapes.lock().expect("cache lock").get(id).copied()
    }

    fn know_shape(&self, id: String, s: Shape) {
        self.shapes.lock().expect("cache lock").insert(id, s);
    }

    fn shape(&self, tree: &str) -> Result<Shape> {
        // Looked at twice: first what is in it, then itself.
        let mut stack = vec![(tree.to_string(), false)];
        while let Some((id, inner_done)) = stack.pop() {
            if self.known_shape(&id).is_some() {
                continue;
            }
            let t = self.tree_node(&id)?;
            if !inner_done {
                stack.push((id, true));
                stack.extend(t.dirs.values().map(|d| (d.clone(), false)));
                continue;
            }
            let s = self.shape_of(&t)?;
            self.know_shape(id, s);
        }
        Ok(self.known_shape(tree).unwrap_or_default())
    }

    /// [`Repo::shape`] of a directory; those in it are known.
    fn shape_of(&self, t: &Tree) -> Result<Shape> {
        // [`check_stored_path`] for one name.
        let good = |n: &String| {
            !n.contains('/') && n.len() <= LONGEST && !has_unstorable(n) && !bad_component(n)
        };
        let mut s = Shape {
            deep: 0,
            long: t.files.keys().map(String::len).max().unwrap_or(0),
            files: t.files.len() as u64,
            good: !(t.files.is_empty() && t.dirs.is_empty())
                && t.files.keys().chain(t.dirs.keys()).all(good)
                && !t.dirs.keys().any(|d| t.files.contains_key(d)),
        };
        for (name, id) in &t.dirs {
            let inner = self.known_shape(id).unwrap_or_default();
            s.deep = s.deep.max(inner.deep + 1);
            s.long = s.long.max(name.len() + 1 + inner.long);
            s.files = s.files.saturating_add(inner.files);
            s.good &= inner.good;
        }
        s.good = s.good
            && s.deep <= MAX_DEPTH
            && s.files <= MOST_FILES
            && self.apart(std::slice::from_ref(t), 0)?;
        Ok(s)
    }

    /// Whether no two files of these directories, all at one place but for
    /// upper and lower case, have the same name there or below.
    fn apart(&self, of: &[Tree], depth: usize) -> Result<bool> {
        // In one directory no two names are the same, so neither are they in
        // lower case when all are in it, as most are.
        let low = |n: &String| n.is_ascii() && !n.as_bytes().iter().any(u8::is_ascii_uppercase);
        if let [t] = of
            && t.files.keys().chain(t.dirs.keys()).all(low)
        {
            return Ok(true);
        }
        let mut files = HashSet::new();
        let mut dirs: BTreeMap<String, Vec<&String>> = BTreeMap::new();
        for t in of {
            if !t.files.keys().all(|n| files.insert(n.to_lowercase())) {
                return Ok(false);
            }
            for (n, id) in &t.dirs {
                dirs.entry(n.to_lowercase()).or_default().push(id);
            }
        }
        // One by itself was looked at when its own shape was.
        for mut ids in dirs.into_values().filter(|ids| ids.len() > 1) {
            if depth >= MAX_DEPTH {
                return Ok(false);
            }
            ids.sort_unstable();
            // One directory under both names: it has a file, so there are two.
            if ids.windows(2).any(|w| w[0] == w[1]) {
                return Ok(false);
            }
            let key = ids.iter().map(|i| i.as_str()).collect::<Vec<_>>().join("+");
            let apart = match self.known_shape(&key) {
                Some(s) => s.good,
                None => {
                    let read = ids.iter().map(|i| self.read_tree_node(i));
                    let inner = read.collect::<Result<Vec<Tree>>>()?;
                    let apart = self.apart(&inner, depth + 1)?;
                    let known = Shape {
                        good: apart,
                        ..Shape::default()
                    };
                    self.know_shape(key, known);
                    apart
                }
            };
            if !apart {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(r: &Repo, t: &Tree) -> String {
        let raw = framed("tree", &serde_json::to_vec(t).unwrap());
        let id = crypto::hex(&crypto::public_id(&raw));
        r.put(Path::new("objects").join(&id[..2]).join(&id[2..]), &raw)
            .unwrap();
        id
    }

    fn tree(files: &[&str], dirs: &[(&str, &str)]) -> Tree {
        Tree {
            files: files
                .iter()
                .map(|f| (f.to_string(), "a".repeat(64)))
                .collect(),
            dirs: dirs
                .iter()
                .map(|(n, id)| (n.to_string(), id.to_string()))
                .collect(),
        }
    }

    /// The short way says no exactly where the long way does.
    #[test]
    fn a_tree_is_judged_as_when_all_of_it_is_read() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        fs::create_dir_all(d.path().join(".sc/objects")).unwrap();
        for n in 0..256 {
            fs::create_dir_all(d.path().join(format!(".sc/objects/{n:02x}"))).unwrap();
        }
        let names = [
            "a",
            "A",
            "b",
            "B",
            "\u{e9}",
            "\u{c9}",
            "\u{3a3}\u{3a3}",
            "\u{3c3}\u{3c2}",
            "x.y",
            "a/b",
            "..",
            "",
            "con",
            "c:",
            "b.",
            "A b",
        ];
        let mut seed = 7u64;
        let mut next = |n: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) as usize % n
        };
        let mut all: Vec<String> = Vec::new();
        let mut said = [0, 0];
        for round in 0..3000 {
            // Mostly good names: a tree of bad ones only says little.
            let mut name = || {
                names[if next(12) == 0 {
                    next(names.len())
                } else {
                    next(9)
                }]
            };
            let files: Vec<&str> = (0..round % 3).map(|_| name()).collect();
            let inner: Vec<&str> = (0..round % 4).map(|_| name()).collect();
            let dirs: Vec<(&str, &str)> = match all.is_empty() {
                true => Vec::new(),
                false => inner
                    .into_iter()
                    .map(|n| (n, all[next(all.len())].as_str()))
                    .collect(),
            };
            let id = put(&r, &tree(&files, &dirs));
            let long = r.list_checked(&id).map(|_| ()).map_err(|e| e.to_string());
            let short = r.check_tree(&id).map_err(|e| e.to_string());
            assert_eq!(short, long, "{files:?} {dirs:?}");
            said[usize::from(long.is_ok())] += 1;
            let small = r.read_tree(&id).map_or(next(20) == 0, |t| t.len() < 30);
            if small {
                all.push(id);
            }
            if all.len() > 40 {
                all.swap_remove(next(40));
            }
        }
        assert!(said.iter().all(|n| *n > 500), "{said:?}");
        // A few directories that are a million million files.
        let few = tree(&["f"], &[]);
        for leaf in [few, tree(&[".."], &[]), tree(&["f", "F"], &[])] {
            let mut id = put(&r, &leaf);
            for (a, b) in [("a", "b"), ("A", "a")] {
                for _ in 0..20 {
                    id = put(&r, &tree(&[], &[(a, &id), (b, &id)]));
                }
            }
            let e = r.check_tree(&id).unwrap_err().to_string();
            assert!(e.contains("files, and a commit may have 2000"), "{e}");
        }
        // Depth and length, at their limits.
        for (name, most) in [("d", MAX_DEPTH), (&*"n".repeat(240), 16)] {
            let mut id = put(&r, &tree(&["f"], &[]));
            let mut ok = 0;
            for _ in 0..most + 5 {
                id = put(&r, &tree(&[], &[(name, &id)]));
                let long = r.list_checked(&id).map(|_| ()).map_err(|e| e.to_string());
                assert_eq!(r.check_tree(&id).map_err(|e| e.to_string()), long);
                ok += usize::from(long.is_ok());
            }
            assert_eq!(ok, most, "{name}");
        }
    }

    /// What changed between two trees, and what is at a path however it is
    /// written, is what reading all of both says. An old tree has whole paths
    /// as names.
    #[test]
    fn the_changed_files_are_those_that_reading_all_of_it_shows() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        for n in 0..256 {
            fs::create_dir_all(d.path().join(format!(".sc/objects/{n:02x}"))).unwrap();
        }
        let mut seed = 11u64;
        let mut next = |n: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) as usize % n
        };
        let names = ["a", "Stra\u{df}e", "STRASSE2", "b.c", "\u{e9}", "x"];
        let mut trees: Vec<(String, BTreeMap<String, String>)> = Vec::new();
        for n in 0..120 {
            let mut files: BTreeMap<String, String> = BTreeMap::new();
            // Often a change of an earlier one.
            if let Some((_, was)) = trees.last().filter(|_| n % 5 > 0) {
                files = was.clone();
            }
            for _ in 0..1 + next(3) {
                let deep = next(3);
                let mut p: Vec<String> = (0..deep).map(|_| names[next(4)].into()).collect();
                p.push(format!("{}.f", names[next(6)]));
                let mut p = p.join("/");
                if next(4) == 0 {
                    p = p.to_uppercase();
                }
                match next(4) {
                    0 => drop(files.remove(&p)),
                    k => drop(files.insert(p, format!("{k}").repeat(64))),
                }
            }
            let id = match n % 7 {
                0 => put(
                    &r,
                    &Tree {
                        files: files.clone(),
                        dirs: BTreeMap::new(),
                    },
                ),
                _ => {
                    let mut batch = Vec::new();
                    let id = r.write_tree::<Vec<u8>>(&files, &mut batch).unwrap();
                    r.write_batch(&batch).unwrap();
                    id
                }
            };
            // Two that differ in case are in no tree that got this far.
            if r.check_tree(&id).is_ok() {
                trees.push((id, files));
            }
        }
        assert!(trees.len() > 40, "{}", trees.len());
        let mut found = 0;
        for (a, was) in &trees {
            for (b, now) in &trees {
                let mut got = r.tree_changes(a, b).unwrap();
                got.sort();
                let all: BTreeSet<&String> = was.keys().chain(now.keys()).collect();
                let want: Vec<&String> =
                    (all.into_iter().filter(|p| was.get(*p) != now.get(*p))).collect();
                assert_eq!(got.iter().collect::<Vec<_>>(), want);
            }
            let folded: BTreeSet<String> = was.keys().map(|p| fold_name(p)).collect();
            for f in &folded {
                let at = was.iter().filter(|(p, _)| fold_name(p) == *f);
                let want = at.map(|(p, blob)| format!("{p}\0{blob}")).max();
                assert_eq!(r.version_at(a, f).unwrap(), want, "{f}");
                found += 1;
            }
            assert_eq!(r.version_at(a, "a/none").unwrap(), None);
        }
        assert!(found > 100, "{found}");
    }

    /// A walk through a long history does not end with all of it in memory.
    #[test]
    fn what_is_kept_has_an_end() {
        let mut k: Kept<usize> = Kept::default();
        for n in 0..10 * NAMES {
            k.insert(n.to_string(), n.into(), n % 7);
            assert!(k.all.len() <= NAMES);
            assert!(k.get(&n.to_string()).is_some(), "the last one is there");
        }
        k.insert("large".into(), 0.into(), 5 * NAMES);
        assert_eq!(k.all.len(), 1);
    }

    /// What an earlier tree had is not read again for the next.
    #[test]
    fn one_change_looks_at_the_directories_above_it() {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        for n in 0..256 {
            fs::create_dir_all(d.path().join(format!(".sc/objects/{n:02x}"))).unwrap();
        }
        let leaf = |n: usize| put(&r, &tree(&[&format!("f{n}")], &[]));
        let leaves: Vec<(String, String)> = (0..200).map(|n| (format!("d{n}"), leaf(n))).collect();
        let dirs = |of: &[(String, String)]| -> Tree {
            let of: Vec<(&str, &str)> = of.iter().map(|(n, i)| (n.as_str(), i.as_str())).collect();
            // Two that differ in case, all of them clashing in name only.
            tree(&[], &of)
        };
        let two = |a: &str, b: &str| put(&r, &tree(&[], &[("Same", a), ("same", b)]));
        let (a, b) = (
            put(&r, &dirs(&leaves[..100])),
            put(&r, &dirs(&leaves[100..])),
        );
        r.check_tree(&two(&a, &b)).unwrap();
        let known = || r.shapes.lock().unwrap().len();
        let before = known();
        let mut changed = leaves[..100].to_vec();
        changed[7].1 = leaf(777);
        let new = two(&put(&r, &dirs(&changed)), &b);
        // The files of the others are gone, and nobody notices.
        for (_, id) in &leaves[..7] {
            fs::remove_file(r.object_path(id)).unwrap();
            r.nodes.lock().unwrap().remove(id);
        }
        r.check_tree(&new).unwrap();
        assert_eq!(known() - before, 4, "the new one, two above, and the pair");
    }
}
