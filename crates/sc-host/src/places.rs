//! Where each hosted repository lies: `repositories/<number>`, so that no
//! name from outside ever becomes a path.

use crate::dir::{DataDir, sync_dir};
use crate::error::DbError;
use sc::repo::{Repo, RepoError};
use std::path::PathBuf;

/// The directory of repository `id`, whether it is there or not.
pub fn path(d: &DataDir, id: i64) -> Result<PathBuf, DbError> {
    Ok(d.sub("repositories")?.join(id.to_string()))
}

/// Opens repository `id`, making an empty one if there is none yet. It gets
/// its name only when it is whole, so a crash never leaves half of one.
pub fn open(d: &DataDir, id: i64) -> Result<Repo, RepoError> {
    let setup = |e: DbError| RepoError::Setup(e.to_string());
    let at = path(d, id).map_err(setup)?;
    if !at.exists() {
        let new = d
            .sub("repositories")
            .map_err(setup)?
            .join(format!(".new-{id}"));
        if new.exists() {
            std::fs::remove_dir_all(&new)?;
        }
        d.sub(&format!("repositories/.new-{id}")).map_err(setup)?;
        Repo::init_bare(&new, None)?;
        std::fs::rename(&new, &at)?;
        sync_dir(at.parent().unwrap_or(&at))?;
    }
    Repo::open(&at)
}
