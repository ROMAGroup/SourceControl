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
