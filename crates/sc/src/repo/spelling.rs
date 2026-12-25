//! Names whose upper and lower case changed. Linux keeps `Read.me` and
//! `read.me` apart; on Windows and macOS they are one file, which answers to
//! both names and is listed under one of them.

use super::{Entry, Snapshot, fold_name};
use crate::within::Folder;
use std::collections::{HashMap, HashSet};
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

    /// Whether `path` is there under another spelling than this one.
    pub fn spelled_otherwise(&mut self, path: &str) -> bool {
        fs::symlink_metadata(self.root.join(path)).is_ok() && !self.has(path)
    }

    /// Whether the disk of this working folder takes two such names for one:
    /// then a new file can end up in a folder that is called otherwise.
    pub fn are_one_here(&mut self) -> bool {
        self.spelled_otherwise(".SC")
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
