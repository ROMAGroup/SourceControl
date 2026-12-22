//! A repository here that follows one on GitHub, history and all
//! (docs/outside.md). GitHub's branches arrive as `github/<branch>` through
//! the Git bridge, with every check an import makes; your own branches move
//! only by a merge, which the branch rules judge like any other.

use super::fetch::{self, Scratch};
use super::{GithubError, Hub, RepoName, Result};
use crate::repo::{By, ImportOpts, ImportResult, Repo, RepoError};
use crate::vault::Vault;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Where GitHub's branches live here.
pub const PREFIX: &str = "github/";
/// Default limit on one fetch.
pub const DEFAULT_MAX: u64 = 4 << 30;
const FILE: &str = "github.json";

/// Which repository this one follows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Link {
    /// `owner/name`.
    pub repo: String,
    /// Branches it follows.
    pub branches: Vec<String>,
}

/// What a clone or pull did.
#[derive(Debug, Clone, Serialize)]
pub struct Pulled {
    /// `owner/name`.
    pub repo: String,
    /// Branches followed.
    pub branches: Vec<String>,
    /// What the import did.
    pub import: ImportResult,
    /// Your branch after the merge, `up-to-date`, `fast-forward` or
    /// `merged`; `None` when nothing was merged.
    pub merged: Option<String>,
    /// Your current branch.
    pub branch: String,
    /// Anyone can read the repository on GitHub.
    pub public: bool,
    /// Branches of the repository not followed.
    pub other_branches: usize,
}

fn local(repo: &Repo) -> PathBuf {
    repo.root().join(".sc").join("local")
}

/// The link of `repo`, if it follows a GitHub repository.
pub fn read(repo: &Repo) -> Result<Option<Link>> {
    match fs::read(local(repo).join(FILE)) {
        Ok(raw) => serde_json::from_slice(&raw).map(Some).map_err(|_| {
            GithubError::Usage(format!(
                ".sc/local/{FILE} is damaged; run `sc github connect` again"
            ))
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn save(repo: &Repo, l: &Link) -> Result<()> {
    let raw = serde_json::to_vec_pretty(l).map_err(io::Error::other)?;
    fs::write(local(repo).join(FILE), raw)?;
    Ok(())
}

fn name_of(l: &Link) -> Result<RepoName> {
    let (o, n) = l.repo.split_once('/').unwrap_or((&l.repo, ""));
    RepoName::new(o, n)
}

fn choose(refs: &fetch::Refs, repo: &RepoName, asked: &[String], all: bool) -> Result<Vec<String>> {
    if all {
        return Ok(refs.branches.keys().cloned().collect());
    }
    if asked.is_empty() {
        let head = refs
            .head
            .clone()
            .filter(|h| refs.branches.contains_key(h))
            .ok_or_else(|| {
                GithubError::Usage(format!(
                    "{repo} is empty or has no default branch; name one with --branch"
                ))
            })?;
        return Ok(vec![head]);
    }
    if let Some(b) = asked.iter().find(|b| !refs.branches.contains_key(*b)) {
        return Err(GithubError::Usage(format!(
            "{repo} has no branch named {b:?}"
        )));
    }
    Ok(asked.to_vec())
}

/// Follows `name` from the existing repository `repo`.
pub fn connect(
    hub: &Hub,
    repo: &Repo,
    name: &RepoName,
    branches: &[String],
    all: bool,
) -> Result<(Link, bool)> {
    let scratch = Scratch::new()?;
    let refs = hub.refs(scratch.path(), name)?;
    let l = Link {
        repo: name.to_string(),
        branches: choose(&refs, name, branches, all)?,
    };
    save(repo, &l)?;
    Ok((l, refs.public))
}

/// Git's copy of the repository, kept so a pull brings only what is new.
/// Not kept for a private one: its files would lie here in the open, next
/// to a vault that encrypts them.
enum Copy {
    Kept(PathBuf),
    Passing(Scratch),
}

impl Copy {
    fn path(&self) -> &Path {
        match self {
            Copy::Kept(p) => p,
            Copy::Passing(s) => s.path(),
        }
    }
}

/// What a pull may do.
#[derive(Debug, Clone, Default)]
pub struct PullOpts {
    /// Only bring GitHub's branches in; merge nothing.
    pub no_merge: bool,
    /// Leave private files out when there is no vault.
    pub skip_private: bool,
    /// Most bytes to bring in.
    pub max_bytes: u64,
}

fn bring(
    hub: &Hub,
    repo: &Repo,
    l: &Link,
    by: &By,
    v: Option<&Vault>,
    opts: &PullOpts,
    before_import: impl FnOnce(&Path, &fetch::Refs) -> Result<()>,
) -> Result<Pulled> {
    let name = name_of(l)?;
    let scratch = Scratch::new()?;
    let refs = hub.refs(scratch.path(), &name)?;
    let copy = if refs.public {
        let p = local(repo).join("github.git");
        fetch::init_bare(&p)?;
        Copy::Kept(p)
    } else {
        Copy::Passing(scratch)
    };
    if let Some(b) = l.branches.iter().find(|b| !refs.branches.contains_key(*b)) {
        return Err(GithubError::Usage(format!(
            "{name} no longer has a branch named {b:?}; choose branches with `sc github connect`"
        )));
    }
    hub.fetch_history(
        copy.path(),
        &name,
        &l.branches,
        PREFIX,
        !refs.public,
        opts.max_bytes,
    )?;
    before_import(copy.path(), &refs)?;
    let import = repo
        .import_git(
            copy.path(),
            &ImportOpts {
                branches: l.branches.iter().map(|b| format!("{PREFIX}{b}")).collect(),
                skip_private: opts.skip_private,
            },
            by,
            v,
        )
        .map_err(|e| hint(e, &name))?;
    Ok(Pulled {
        repo: l.repo.clone(),
        branches: l.branches.clone(),
        import,
        merged: None,
        branch: repo.current_branch()?,
        public: refs.public,
        other_branches: refs.branches.len() - l.branches.len(),
    })
}

/// An import refusal, with the way on that fits someone else's history.
fn hint(e: RepoError, name: &RepoName) -> GithubError {
    let way = match &e {
        RepoError::Blocked(files) => Some(format!(
            "{name}'s history holds what looks like a secret in {}",
            files.first().cloned().unwrap_or_default()
        )),
        RepoError::Usage(m) if m.contains("not safe on every OS") || m.contains("Rename") => {
            Some(crate::access::clean_line(m))
        }
        _ => None,
    };
    match way {
        Some(w) => GithubError::Refused(format!(
            "{w}. Its history cannot be brought in as it is. `sc github get {name}` brings in its files without the history"
        )),
        None => e.into(),
    }
}

/// Brings in what is new and merges `github/<current branch>` into the
/// current branch.
pub fn pull(hub: &Hub, repo: &Repo, by: &By, v: Option<&Vault>, opts: &PullOpts) -> Result<Pulled> {
    let l = read(repo)?.ok_or_else(|| {
        GithubError::Usage(
            "this repository follows none on GitHub; `sc github connect OWNER/NAME` sets one"
                .into(),
        )
    })?;
    let mut p = bring(hub, repo, &l, by, v, opts, |_, _| Ok(()))?;
    if !opts.no_merge && l.branches.contains(&p.branch) {
        let m = repo.merge(&format!("{PREFIX}{}", p.branch), by, v)?;
        p.merged = Some(m.outcome.to_string());
    }
    Ok(p)
}

/// Makes a new repository in `dir` that follows `name`, with its history.
#[allow(clippy::too_many_arguments)]
pub fn clone(
    hub: &Hub,
    dir: &Path,
    name: &RepoName,
    branches: &[String],
    all: bool,
    by: &By,
    v: Option<&Vault>,
    opts: &PullOpts,
) -> Result<Pulled> {
    let made = !dir.exists();
    if !made && fs::read_dir(dir)?.next().is_some() {
        return Err(GithubError::Usage(format!(
            "{} is not empty; choose a new folder",
            dir.display()
        )));
    }
    let r = (|| {
        let scratch = Scratch::new()?;
        let refs = hub.refs(scratch.path(), name)?;
        let chosen = choose(&refs, name, branches, all)?;
        drop(scratch);
        let first = refs
            .head
            .clone()
            .filter(|h| chosen.contains(h))
            .unwrap_or_else(|| chosen[0].clone());
        fs::create_dir_all(dir)?;
        let repo = Repo::init(dir)?;
        let l = Link {
            repo: name.to_string(),
            branches: chosen,
        };
        save(&repo, &l)?;
        let mut p = bring(hub, &repo, &l, by, v, opts, |copy, refs| {
            fetch::set_head(copy, &format!("{PREFIX}{first}"))?;
            // Which files are public here: as the repository itself says.
            // Where it says nothing, files anyone can read on GitHub are
            // public here too, and those of a private one are private.
            let at = refs.branches[&first].clone();
            let own = fetch::tree(copy, &at)?
                .into_iter()
                .find(|f| f.path == crate::policy::POLICY_FILE && f.mode != 0o120000);
            let text = match own {
                Some(f) => {
                    let mut t = Vec::new();
                    fetch::contents(copy, &[f.id], |_, d| {
                        t = d;
                        Ok(())
                    })?;
                    Some(t)
                }
                None if refs.public => Some(
                    format!(
                        "# From https://github.com/{name}, which anyone can read.\n# Put a `private` line below for files that must not be public.\npublic **\n"
                    )
                    .into_bytes(),
                ),
                None => None,
            };
            if let Some(t) = text {
                fs::write(dir.join(crate::policy::POLICY_FILE), t)?;
            }
            Ok(())
        })?;
        repo.create_branch(&first, None, by)?;
        repo.switch(&first, v, false, by)?;
        p.branch = first;
        Ok(p)
    })();
    if r.is_err() {
        // Only what this made: the folder was new or empty.
        if made {
            let _ = fs::remove_dir_all(dir);
        } else {
            let _ = fs::remove_dir_all(dir.join(".sc"));
            let _ = fs::remove_file(dir.join(crate::policy::POLICY_FILE));
        }
    }
    r
}
