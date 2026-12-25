//! Names whose upper and lower case changed. Linux keeps `Read.me` and
//! `read.me` apart; on Windows and macOS they are one file, which answers to
//! both names and is listed under one of them.

use super::{Entry, Snapshot, fold_name};
use crate::within::Folder;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// The names in the folders of a tree, each folder listed once.
pub(super) struct Names {
    root: PathBuf,
    seen: HashMap<PathBuf, HashSet<String>>,
}

impl Names {
    pub fn new(root: &Path) -> Names {
        Names {
            root: root.to_path_buf(),
            seen: HashMap::new(),
        }
    }

    fn in_folder(&mut self, dir: &Path) -> &mut HashSet<String> {
        let at = self.root.join(dir);
        self.seen.entry(dir.to_path_buf()).or_insert_with(|| {
            fs::read_dir(at)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
    }

    /// Whether `path` is listed, spelled exactly so.
    pub fn has(&mut self, path: &str) -> bool {
        let mut dir = PathBuf::new();
        path.split('/').all(|part| {
            let here = self.in_folder(&dir).contains(part);
            dir.push(part);
            here
        })
    }

    /// Whether `a` and `b`, which differ only in case or Unicode form, are one
    /// file that is there. (Then it is listed under one of them at most: in a
    /// folder that a commit spells in two ways, maybe under neither.)
    pub fn are_one_file(&mut self, a: &str, b: &str) -> bool {
        let there = |p: &str| fs::symlink_metadata(self.root.join(p)).is_ok();
        there(a) && there(b) && !(self.has(a) && self.has(b))
    }

    /// Whether the disk of this working folder takes two such names for one:
    /// then a new file can end up in a folder that is called otherwise.
    pub fn are_one_here(&mut self) -> bool {
        self.are_one_file(".sc", ".SC")
    }
}

/// The paths of a commit that spells a folder in two ways: `Docs/a` beside
/// `docs/b`, two folders on Linux and one on Windows and macOS. There the
/// disk has one of the names, which says nothing about the files in it: they
/// are called as in the commit.
pub(super) struct Folders<'a> {
    /// By their folded name.
    paths: HashMap<String, &'a str>,
    /// Folders with more than one spelling, by their folded name: two of them.
    pub mixed: BTreeMap<String, [&'a str; 2]>,
}

impl<'a> Folders<'a> {
    /// `None`: each folder has one spelling.
    pub fn new(paths: impl Iterator<Item = &'a str> + Clone) -> Option<Folders<'a>> {
        let mut spelled: HashMap<String, &str> = HashMap::new();
        let mut mixed = BTreeMap::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for p in paths.clone() {
            // From the innermost: those above one that is known are too.
            for (i, _) in p.rmatch_indices('/') {
                if !seen.insert(&p[..i]) {
                    break;
                }
                let name = |p: &'a str| p.rsplit('/').next().unwrap_or(p);
                let folded = fold_name(&p[..i]);
                let first = *spelled.entry(folded.clone()).or_insert(&p[..i]);
                if name(first) != name(&p[..i]) {
                    mixed.entry(folded).or_insert([first, &p[..i]]);
                }
            }
        }
        (!mixed.is_empty()).then(|| Folders {
            paths: paths.map(|p| (fold_name(p), p)).collect(),
            mixed,
        })
    }

    /// The files in those folders.
    pub fn files(&self) -> impl Iterator<Item = &'a str> {
        self.paths.values().copied().filter(|p| self.holds(p))
    }

    /// Whether `path` is in one of those folders.
    pub fn holds(&self, path: &str) -> bool {
        let mut dirs = path.match_indices('/').map(|(i, _)| fold_name(&path[..i]));
        dirs.any(|d| self.mixed.contains_key(&d))
    }

    /// What the commit calls the file that is listed as `path`, when only
    /// such folders on the way to it are spelled otherwise.
    pub fn name_of(&self, path: &str) -> Option<&'a str> {
        let known = *self.paths.get(&fold_name(path))?;
        let mut dir = String::new();
        let mut parts = path.split('/').zip(known.split('/')).peekable();
        while let Some((here, there)) = parts.next() {
            dir.push_str(&fold_name(here));
            let is_folder = parts.peek().is_some();
            if here != there && !(is_folder && self.mixed.contains_key(&dir)) {
                return None;
            }
            dir.push('/');
        }
        Some(known)
    }
}

/// The file that `s` has as `path`, or under a name that differs from it only
/// in case or Unicode form.
pub(super) fn under_any_case<'a>(s: &'a Snapshot, path: &str) -> Option<&'a Entry> {
    s.get(path).or_else(|| {
        let folded = fold_name(path);
        let other = s.iter().find(|(p, _)| fold_name(p) == folded);
        other.map(|(_, e)| e)
    })
}

/// [`under_any_case`] for many paths: the files of a tree are folded once.
pub(super) struct AnyCase<'a> {
    tree: &'a Snapshot,
    folded: HashMap<String, &'a Entry>,
}

impl<'a> AnyCase<'a> {
    pub fn new(tree: &'a Snapshot) -> AnyCase<'a> {
        let folded = tree.iter().map(|(p, e)| (fold_name(p), e)).collect();
        AnyCase { tree, folded }
    }

    pub fn get(&self, path: &str) -> Option<&'a Entry> {
        let other = || self.folded.get(&fold_name(path)).copied();
        self.tree.get(path).or_else(other)
    }
}

/// Gives each of `paths` that is there under another spelling the one it
/// has here, the folders on the way too. What cannot be renamed,
/// because another program has it open say, keeps its name: it still is the
/// right file, and `sc status` shows it.
pub(super) fn respell<'a>(root: &Path, top: &Folder, paths: impl Iterator<Item = &'a str>) {
    let mut names = Names::new(root);
    for path in paths {
        let mut dir = PathBuf::new();
        for part in path.split('/') {
            let here = names.in_folder(&dir);
            if !here.contains(part) {
                let folded = fold_name(part);
                let Some(old) = here.iter().find(|n| fold_name(n) == folded).cloned() else {
                    break;
                };
                if top.at(&dir).and_then(|d| d.rename(&old, &d, part)).is_err() {
                    break;
                }
                here.remove(&old);
                here.insert(part.to_string());
            }
            dir.push(part);
        }
    }
}
