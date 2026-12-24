//! Where each hosted repository lies: `repositories/<number>`, so that no
//! name from outside ever becomes a path.

use crate::dir::{DataDir, new_private_file, sync_dir};
use crate::error::DbError;
use sc::repo::{Repo, RepoError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

const ALL: &str = "repositories";

/// Where the repositories lie.
pub fn all(d: &DataDir) -> Result<PathBuf, DbError> {
    d.sub(ALL)
}

/// The directory of repository `id`, whether it is there or not.
pub fn path(d: &DataDir, id: i64) -> Result<PathBuf, DbError> {
    Ok(all(d)?.join(id.to_string()))
}

/// One repository is made at a time, also from two programs.
fn only_one(all: &Path) -> io::Result<sc::lockfile::Held> {
    let p = all.join(".lock");
    match new_private_file(&p) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    sc::lockfile::lock(&p, Duration::from_secs(30))?
        .ok_or_else(|| io::Error::other("another repository is still being made"))
}

/// Opens repository `id`, making an empty one if there is none yet. It gets
/// its name only when it is whole, so neither a crash nor two first uses at
/// once leave half of one.
pub fn open(d: &DataDir, id: i64) -> Result<Repo, RepoError> {
    let setup = |e: DbError| RepoError::Setup(e.to_string());
    let at = path(d, id).map_err(setup)?;
    if at.exists() {
        return Ok(Repo::open(&at)?.served());
    }
    let all = all(d).map_err(setup)?;
    let _one = only_one(&all)?;
    if !at.exists() {
        let new = all.join(format!(".new-{id}"));
        if new.exists() {
            std::fs::remove_dir_all(&new)?;
        }
        d.sub(&format!("{ALL}/.new-{id}")).map_err(setup)?;
        Repo::init_bare(&new, None)?;
        std::fs::rename(&new, &at)?;
        sync_dir(&all)?;
    }
    Ok(Repo::open(&at)?.served())
}
