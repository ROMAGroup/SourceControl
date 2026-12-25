//! Names whose upper and lower case changed. Linux keeps `Read.me` and
//! `read.me` apart; on Windows and macOS they are one file, which answers to
//! both names and is listed under one of them.

use super::fold_name;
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
}

/// Gives each of `paths`, which are there under another spelling, the
/// spelling it has here, the folders on the way too. What cannot be renamed,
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
