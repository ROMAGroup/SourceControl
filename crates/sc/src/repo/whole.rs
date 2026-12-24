//! What a repository consists of, for a program that keeps copies of all of
//! it (the host's backup). A copy is one directory of files and one of
//! objects; the objects of many copies can share a directory, since an object
//! never changes and is never removed.

use super::*;

/// Files in `.sc` that say nothing about the repository's contents.
fn passing(path: &str) -> bool {
    path == "lock"
        || path == "local/incoming"
        || path.starts_with("local/stage-")
        || path
            .rsplit('/')
            .next()
            .is_some_and(|n| n.starts_with(".tmp-"))
}

impl Repo {
    /// Shows `f` every file in `.sc` but the objects, by its path there with
    /// `/`, while nothing can change them.
    pub fn at_one_moment<T>(
        &self,
        f: impl FnOnce(&[(String, PathBuf)]) -> io::Result<T>,
    ) -> Result<T> {
        let _lock = self.lock()?;
        let mut files = Vec::new();
        let mut dirs = vec![(String::new(), self.dir.clone())];
        while let Some((at, dir)) = dirs.pop() {
            for e in fs::read_dir(dir)? {
                let e = e?;
                let name = e.file_name();
                let name = name.to_str().ok_or_else(|| {
                    RepoError::Corrupt(format!("{at}{name:?} is no file of a repository"))
                })?;
                let path = format!("{at}{name}");
                let kind = e.file_type()?;
                if path == "objects" || passing(&path) {
                    continue;
                } else if kind.is_dir() {
                    dirs.push((format!("{path}/"), e.path()));
                } else if kind.is_file() {
                    files.push((path, e.path()));
                } else {
                    return Err(RepoError::Corrupt(format!(
                        "{path} is no plain file or directory"
                    )));
                }
            }
        }
        files.sort();
        Ok(f(&files)?)
    }

    /// The ids of all objects here, sorted. Those of a commit are there before
    /// anything names it, so what is read after [`Repo::at_one_moment`] has
    /// all that was named then.
    pub fn object_ids(&self) -> Result<Vec<String>> {
        ids_in(&self.dir.join("objects"))
    }

    /// The commits everything else is found from: those at a branch, and those
    /// that wait to land. Asked for before [`Repo::object_ids`], which then
    /// has what they need.
    pub fn roots(&self) -> Result<Vec<String>> {
        let mut all: Vec<String> = self.read_refs()?.branches.values().cloned().collect();
        all.extend(self.queue_waits()?.0);
        Ok(all)
    }

    /// Objects that `roots` need and `has` has not, or that cannot be read
    /// here. What is in `whole` is known to have all it needs.
    pub fn gaps(
        &self,
        roots: &[String],
        whole: &HashSet<String>,
        has: &HashSet<String>,
    ) -> Vec<String> {
        let mut gaps = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut commits: Vec<String> = roots.to_vec();
        while let Some(id) = commits.pop() {
            if whole.contains(&id) || !seen.insert(id.clone()) {
                continue;
            }
            let Some(Ok(c)) = has.contains(&id).then(|| self.read_commit(&id)) else {
                gaps.push(id);
                continue;
            };
            commits.extend(c.parents);
            let mut trees = vec![c.tree];
            while let Some(id) = trees.pop() {
                if whole.contains(&id) || !seen.insert(id.clone()) {
                    continue;
                }
                match has.contains(&id).then(|| self.read_tree_node(&id)) {
                    Some(Ok(t)) => {
                        for b in t.files.into_values() {
                            if !has.contains(&b) && seen.insert(b.clone()) {
                                gaps.push(b);
                            }
                        }
                        trees.extend(t.dirs.into_values());
                    }
                    _ => gaps.push(id),
                }
            }
        }
        gaps.sort_unstable();
        gaps
    }

    /// The file that holds object `id`. Its BLAKE3 is the id.
    pub fn object_file(&self, id: &str) -> Result<PathBuf> {
        self.open_object_path(id)
    }

    /// The same repository, which also has the objects in `objects`.
    pub fn with_objects_of(mut self, objects: &Path) -> Repo {
        self.also = Some(objects.to_path_buf());
        self
    }
}

/// The ids of the objects in a directory made like `.sc/objects`, sorted.
/// Anything else in it is passed over; [`Repo::fsck`] names it.
pub fn ids_in(objects: &Path) -> Result<Vec<String>> {
    let mut ids = Vec::new();
    for shard in fs::read_dir(objects)? {
        let shard = shard?;
        if !shard.file_type()?.is_dir() {
            continue;
        }
        let first = shard.file_name().to_string_lossy().into_owned();
        for o in fs::read_dir(shard.path())? {
            let id = format!("{first}{}", o?.file_name().to_string_lossy());
            if first.len() == 2 && is_id(&id) {
                ids.push(id);
            }
        }
    }
    ids.sort_unstable();
    Ok(ids)
}
