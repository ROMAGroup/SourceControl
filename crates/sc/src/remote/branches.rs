//! Taking a branch of a host's repository away, and bringing it back. The host
//! judges it ([`Repo::remove_branch`]).

use super::{Remote, Result};
use crate::host::{Client, HostError};
use crate::repo::{Ended, Removed, Repo, RepoError};
use crate::sync::{Ask, BranchAt};

impl Remote {
    /// [`Repo::remove_branch`] on the host: `branch`, at the commit it is at
    /// there now, if `repo` has that or `at` names it.
    pub fn remove_branch(&self, repo: &Repo, branch: &str, at: Option<&str>) -> Result<Removed> {
        let refs = self.refs()?;
        if refs.id != repo.id() {
            return Err(RepoError::Usage(
                "the host has a different repository there; only clones of one repository sync"
                    .into(),
            )
            .into());
        }
        let Some(tip) = refs.branches.get(branch) else {
            let why = format!("the host has no branch named {branch:?}: nothing to remove");
            return Err(RepoError::Usage(why).into());
        };
        repo.knows_tip(branch, tip, at)?;
        let ask = Ask::RemoveBranch {
            repository: self.repository.clone(),
            branch: branch.into(),
            tip: tip.clone(),
        };
        Ok(self.ask_branch(branch, &ask)?.0)
    }

    /// [`Repo::restore_branch_at`] on the host. Without `at`, also where else
    /// it was removed before ([`Repo::other_ends`]).
    pub fn restore_branch(&self, branch: &str, at: Option<&str>) -> Result<(Removed, Vec<Ended>)> {
        self.ask_branch(
            branch,
            &Ask::RestoreBranch {
                repository: self.repository.clone(),
                branch: branch.into(),
                at: at.map(String::from),
            },
        )
    }

    fn ask_branch(&self, branch: &str, ask: &Ask) -> Result<(Removed, Vec<Ended>)> {
        let is: BranchAt = self.run(async |c: &mut Client| Ok(c.ask(ask).await?))?;
        if is.tip.len() != 64 || !is.tip.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HostError::Strange("a commit that is none").into());
        }
        let done = Removed {
            branch: branch.into(),
            tip: is.tip,
            only_there: is.only_there,
        };
        Ok((done, is.ends))
    }
}
