//! A repository here that follows one on GitHub, history and all
//! (docs/outside.md). GitHub's branches arrive as `github/<branch>` through
//! the Git bridge, with every check an import makes; your own branches move
//! only by a merge, which the branch rules judge like any other.

use super::fetch::{self, Scratch};
use super::{GithubError, Hub, RepoName, Result};
use crate::repo::{By, ImportOpts, ImportResult, Repo, RepoError};
use crate::vault::Vault;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Where GitHub's branches live here.
pub const PREFIX: &str = "github/";
/// Default limit on one fetch.
pub const DEFAULT_MAX: u64 = 4 << 30;
const FILE: &str = "github.json";
const COPY: &str = "github.git";

/// Which repository this one follows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Link {
    /// `owner/name`.
    pub repo: String,
    /// Branches it follows.
    pub branches: Vec<String>,
    /// Anyone could read it when it was last asked, so its files came in as
    /// this repository's own rules say.
    #[serde(default)]
    pub public: bool,
    /// It is private there, and a person said that its files are still
    /// public here where the rules say so.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub as_marked: bool,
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
    /// Branches it followed that are gone on GitHub; what came in stays.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gone_branches: Vec<String>,
    /// Branches whose names cannot be used here.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unusable_branches: Vec<String>,
    /// Files that hold only a pointer to a large one (Git LFS).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub large_files: Vec<String>,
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

fn usable(branch: &str) -> bool {
    crate::repo::check_branch_name(&format!("{PREFIX}{branch}")).is_ok()
}

fn choose(refs: &fetch::Refs, repo: &RepoName, asked: &[String], all: bool) -> Result<Vec<String>> {
    if all {
        return Ok(refs
            .branches
            .keys()
            .filter(|b| usable(b))
            .cloned()
            .collect());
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
    as_marked: bool,
) -> Result<(Link, bool)> {
    hub.person_only_for("which repository this one follows is a person's choice")?;
    let scratch = Scratch::new()?;
    let refs = hub.refs(scratch.path(), name)?;
    let l = Link {
        repo: name.to_string(),
        branches: choose(&refs, name, branches, all)?,
        public: refs.public,
        as_marked: as_marked && !refs.public,
    };
    // Nothing here yet, no rules either: as a clone would have it. A shared
    // repository that everyone clones from can follow GitHub this way.
    let rules = repo.root().join(crate::policy::POLICY_FILE);
    if refs.public && repo.head()?.is_none() && !rules.exists() {
        fs::write(&rules, open_rules(name))?;
    }
    save(repo, &l)?;
    Ok((l, refs.public))
}

/// Git's copy of the repository, kept so a pull brings only what is new.
/// Not kept for a private one: its files would lie here in the open, next
/// to a vault that encrypts them.
enum Copy {
    Kept(fetch::Kept),
    Passing(Scratch),
}

impl Copy {
    fn path(&self) -> &Path {
        match self {
            Copy::Kept(k) => k.path(),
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
    // As when it was first asked: files that came in private stay so.
    let private = !l.public && !l.as_marked;
    let copy = if refs.public && !private {
        Copy::Kept(fetch::Kept::open(&local(repo).join(COPY))?)
    } else {
        Copy::Passing(scratch)
    };
    if l.public && !refs.public && !l.as_marked {
        return Err(GithubError::Refused(format!(
            "{name} was public on GitHub when it came in here and is private now. What is here stays; what is new there would lie here in the open. Clone it again, with a vault, to go on"
        )));
    }
    let (branches, gone): (Vec<String>, Vec<String>) = l
        .branches
        .iter()
        .cloned()
        .partition(|b| refs.branches.contains_key(b));
    if branches.is_empty() {
        return Err(GithubError::Usage(format!(
            "{name} no longer has a branch named {:?}; choose branches with `sc github connect`",
            gone.first().map_or("", String::as_str)
        )));
    }
    hub.fetch_history(
        copy.path(),
        &name,
        &branches,
        PREFIX,
        !refs.public,
        opts.max_bytes,
    )?;
    if let Copy::Kept(k) = &copy {
        k.seal();
    }
    before_import(copy.path(), &refs)?;
    fetch::go_on()?;
    if private {
        for b in &branches {
            if let Some((f, whose)) = marked_public(copy.path(), &refs.branches[b], repo.root())? {
                return Err(GithubError::Refused(format!(
                    "{name} is private on GitHub, but {whose} {} would make its files public here, {f} among them. --as-marked goes by those rules, on `sc github clone` or `connect`; or change them first",
                    crate::policy::POLICY_FILE
                )));
            }
        }
    }
    let import = repo
        .import_mirror(
            copy.path(),
            &ImportOpts {
                branches: branches.iter().map(|b| format!("{PREFIX}{b}")).collect(),
                skip_private: opts.skip_private,
            },
            private,
            by,
            v,
        )
        .map_err(|e| hint(e, &name))?;
    let mut large_files = BTreeSet::new();
    for b in &branches {
        large_files.extend(fetch::pointers(copy.path(), &refs.branches[b])?);
    }
    Ok(Pulled {
        repo: l.repo.clone(),
        import,
        merged: None,
        branch: repo.current_branch()?,
        public: refs.public,
        other_branches: refs.branches.len() - branches.len(),
        unusable_branches: refs
            .branches
            .keys()
            .filter(|b| !usable(b))
            .cloned()
            .collect(),
        branches,
        gone_branches: gone,
        large_files: large_files.into_iter().collect(),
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
    let mut p = bring(hub, repo, &l, by, v, opts, |copy, refs| {
        // An agent does not bring in what steers the next one: not on any
        // branch, for a merge takes it from there (RV96-8).
        if hub.outside().by.agent.is_none() {
            return Ok(());
        }
        for b in &l.branches {
            let Some(at) = refs.branches.get(b) else {
                continue;
            };
            let had = |path: &str, data: &[u8]| {
                fs::read(repo.root().join(path)).is_ok_and(|d| d == data)
                    || repo
                        .read_file_at(&format!("{PREFIX}{b}"), path, v)
                        .is_some_and(|d| d == data)
            };
            if let Some(f) = steering(copy, at, &had)? {
                return Err(GithubError::Refused(format!(
                    "its branch {} changes {f}, which tells agents what to do; a person pulls it",
                    crate::access::clean_line(b)
                )));
            }
        }
        Ok(())
    })?;
    if !opts.no_merge && l.branches.contains(&p.branch) {
        fetch::go_on()?;
        let m = repo.merge(&format!("{PREFIX}{}", p.branch), by, v)?;
        p.merged = Some(m.outcome.to_string());
    }
    Ok(p)
}

/// The first file of `commit` that would be public here, and whose rules say
/// so: its own, which hold on its branch, or those of `root`, which can win
/// when it is merged.
fn marked_public(copy: &Path, commit: &str, root: &Path) -> Result<Option<(String, &'static str)>> {
    let files = fetch::tree(copy, commit)?;
    let own = files
        .iter()
        .find(|f| f.path == crate::policy::POLICY_FILE && f.mode & 0o170000 == 0o100000);
    let mut texts = Vec::new();
    if let Some(f) = own {
        fetch::contents(copy, std::slice::from_ref(&f.id), 1 << 20, |_, d| {
            texts.push((d, "its own"));
            Ok(())
        })?;
    }
    match fs::read(root.join(crate::policy::POLICY_FILE)) {
        Ok(t) => texts.push((t, "the rules here in")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    for (text, whose) in texts {
        let rules = crate::policy::Policy::parse(&String::from_utf8_lossy(&text)).map_err(|e| {
            GithubError::Usage(format!(
                "{whose} {} does not parse: {e}",
                crate::policy::POLICY_FILE
            ))
        })?;
        if let Some(f) = files
            .iter()
            .find(|f| rules.classify(&f.path) == crate::policy::Class::Public)
        {
            return Ok(Some((crate::access::clean_line(&f.path), whose)));
        }
    }
    Ok(None)
}

/// The first file of `commit` that steers agents or editors and is not the
/// one that `had` says a person already brought in.
fn steering(
    copy: &Path,
    commit: &str,
    had: &dyn Fn(&str, &[u8]) -> bool,
) -> Result<Option<String>> {
    let files: Vec<_> = fetch::tree(copy, commit)?
        .into_iter()
        .filter(|f| crate::origin::is_control(&f.path) && f.mode & 0o170000 == 0o100000)
        .collect();
    let ids: Vec<String> = files.iter().map(|f| f.id.clone()).collect();
    let mut found = None;
    fetch::contents(copy, &ids, 64 << 20, |i, data| {
        if found.is_none() && !had(&files[i].path, &data) {
            found = Some(crate::access::clean_line(&files[i].path));
        }
        Ok(())
    })?;
    Ok(found)
}

/// Rules for the files of a public repository that has none of its own.
fn open_rules(name: &RepoName) -> String {
    format!(
        "# From https://github.com/{name}, which anyone can read.\n# Put a `private` line below for files that must not be public.\npublic **\n"
    )
}

/// Makes a new repository in `dir` that follows `name`, with its history.
#[allow(clippy::too_many_arguments)]
pub fn clone(
    hub: &Hub,
    dir: &Path,
    name: &RepoName,
    branches: &[String],
    all: bool,
    as_marked: bool,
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
    let _going = made.then(|| fetch::gone_if_stopped(dir));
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
            public: refs.public,
            as_marked: as_marked && !refs.public,
        };
        save(&repo, &l)?;
        let mut p = bring(hub, &repo, &l, by, v, opts, |copy, refs| {
            fetch::set_head(copy, &format!("{PREFIX}{first}"))?;
            let at = refs.branches[&first].clone();
            for b in l
                .branches
                .iter()
                .filter(|_| hub.outside().by.agent.is_some())
            {
                if let Some(c) = refs.branches.get(b)
                    && let Some(f) = steering(copy, c, &|_, _| false)?
                {
                    return Err(GithubError::Refused(format!(
                        "it holds {f}, which tells agents what to do. A person clones it, or `sc github get {name}` brings in the rest"
                    )));
                }
            }
            // Which files are public here: as the repository itself says,
            // and where it says nothing, all: anyone can read them on
            // GitHub. Those of a private one are private, whatever it says.
            if !refs.public && !as_marked {
                return Ok(());
            }
            let own = fetch::tree(copy, &at)?
                .into_iter()
                .find(|f| f.path == crate::policy::POLICY_FILE && f.mode != 0o120000);
            let text = match own {
                Some(f) => {
                    let mut t = Vec::new();
                    fetch::contents(copy, &[f.id], 1 << 20, |_, d| {
                        t = d;
                        Ok(())
                    })?;
                    t
                }
                None if !refs.public => return Ok(()),
                None => open_rules(name).into_bytes(),
            };
            fs::write(dir.join(crate::policy::POLICY_FILE), text)?;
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
            let _ = fetch::remove_dir(dir);
        } else {
            for e in fs::read_dir(dir).into_iter().flatten().flatten() {
                let p = e.path();
                let _ = if e.file_type().is_ok_and(|t| t.is_dir()) {
                    fetch::remove_dir(&p)
                } else {
                    fs::remove_file(p)
                };
            }
        }
    }
    r
}
