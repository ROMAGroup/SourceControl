//! A repository here that follows one on GitHub, history and all
//! (docs/outside.md). GitHub's branches arrive as `github/<branch>` through
//! the Git bridge, with every check an import makes; your own branches move
//! only by a merge, which the branch rules judge like any other.

use super::fetch::{self, Scratch};
use super::{GithubError, Hub, RepoName, Result};
use crate::repo::{By, ImportOpts, ImportResult, Listed, Mirror, Repo, RepoError, SecretsAsked};
use crate::vault::Vault;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Where GitHub's branches live here.
pub const PREFIX: &str = "github/";
/// Default limit on one fetch.
pub const DEFAULT_MAX: u64 = 4 << 30;
const FILE: &str = "github.json";

/// Which repository this one follows.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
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
    /// The commit here at which each followed branch last came in.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tips: BTreeMap<String, String>,
    /// Branches whose history GitHub rewrote, until yours has dealt with it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rewrites: BTreeMap<String, Rewrite>,
}

/// GitHub took a branch from one commit to another that does not hold it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rewrite {
    /// Where it was.
    pub old: String,
    /// Where it went. Not known yet while an import runs: written before it,
    /// so that one cut off in the middle is still understood by the next.
    #[serde(default)]
    pub new: Option<String>,
}

impl Link {
    /// Your branch for GitHub's branch `b`: the same name, or `main` where
    /// that name cannot be used for one of yours.
    fn own(&self, b: &str) -> String {
        let hex = b.len() >= 6 && b.bytes().all(|c| c.is_ascii_hexdigit());
        if hex || b.starts_with(PREFIX) || b.starts_with("backup/") {
            "main".into()
        } else {
            b.into()
        }
    }

    /// GitHub's branch that goes with your branch `own`.
    fn goes_with(&self, own: &str) -> Option<&String> {
        let named = self.branches.iter().find(|b| *b == own);
        named.or_else(|| self.branches.iter().find(|b| self.own(b) == own))
    }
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
    /// Your branch after the merge, `up-to-date`, `fast-forward`, `merged`
    /// or, in a shared repository, `landed`; or that it moved along when
    /// GitHub rewrote its history. `None` when nothing was merged.
    pub merged: Option<String>,
    /// Why your branch stays as it was and what a person does about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_merged: Option<String>,
    /// Nothing was to be merged, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The first pull into an empty repository: it made `branch`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub first: bool,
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

/// Whether the repository at `root` follows one on GitHub.
pub(crate) fn follows(root: &Path) -> bool {
    root.join(".sc").join("local").join(FILE).exists()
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
    Ok(repo.put(Path::new("local").join(FILE), &raw)?)
}

/// Saves what a pull noted, unless a person chose something else to follow
/// while it ran.
fn note(repo: &Repo, l: &Link) -> Result<()> {
    let _lock = repo.lock()?;
    let same = |o: &Link| {
        (&o.repo, &o.branches, o.public, o.as_marked)
            == (&l.repo, &l.branches, l.public, l.as_marked)
    };
    if !read(repo)?.as_ref().is_some_and(same) {
        return Err(GithubError::Usage(
            "what this repository follows was changed while this pull ran; pull again".into(),
        ));
    }
    save(repo, l)
}

/// Whether your branch for GitHub's branch `b` still holds what GitHub
/// dropped, and nobody has decided about it. `now`: where `b` is.
fn undecided(repo: &Repo, l: &Link, b: &str, now: &str) -> bool {
    let Some(r) = l.rewrites.get(b) else {
        return false;
    };
    let (own, new) = (l.own(b), r.new.as_deref().unwrap_or(now));
    // A merge of the new history decides it, but not where there is nothing
    // to merge, for the new one is a part of the old.
    let part = repo.is_ancestor(new, &r.old).unwrap_or(false);
    repo.has_dropped(&own, &r.old, new) && (part || !repo.holds(&own, new).unwrap_or(false))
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
        if !usable(&head) {
            return Err(GithubError::Refused(format!(
                "{repo}'s default branch has a name that cannot be used here ({}). Choose another with --branch, or `sc github get {repo}` brings in the files without the history",
                crate::access::clean_line(&head)
            )));
        }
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
    // What came from another repository is no history of this one's.
    let before = read(repo)
        .ok()
        .flatten()
        .filter(|l| l.repo == name.to_string());
    let l = Link {
        repo: name.to_string(),
        branches: choose(&refs, name, branches, all)?,
        public: refs.public,
        as_marked: as_marked && !refs.public,
        ..before.unwrap_or_default()
    };
    let _lock = repo.lock()?;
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
    /// GitHub rewrote its history: join it with yours, dropped commits
    /// included.
    pub join: bool,
    /// GitHub rewrote its history: go on from GitHub's and keep yours on a
    /// backup branch.
    pub take_github: bool,
    /// For a clone: what a person lets in though it looks like a secret
    /// ([`Repo::allow_secrets`]), one by one and from a list. A pull has a
    /// repository that knows.
    pub allow_secrets: Vec<String>,
    /// See `allow_secrets`.
    pub allow_listed: Vec<Listed>,
    /// Where a clone leaves what it was refused for, and what was let in.
    pub asked: SecretsAsked,
}

fn bring(
    hub: &Hub,
    repo: &Repo,
    l: &mut Link,
    by: &By,
    v: Option<&Vault>,
    opts: &PullOpts,
    before_import: impl FnOnce(&Path, &fetch::Refs) -> Result<()>,
) -> Result<Pulled> {
    let name = name_of(l)?;
    let scratch = Scratch::new()?;
    let mut refs = hub.refs(scratch.path(), &name)?;
    // As when it was first asked: files that came in private stay so.
    let private = !l.public && !l.as_marked;
    let kept = if refs.public && !private {
        fetch::Kept::open(repo.root(), &name)?
    } else {
        None
    };
    let copy = kept.map_or(Copy::Passing(scratch), Copy::Kept);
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
    // What is looked at below must be what comes in: a branch can move
    // between the question where it is and the fetch.
    refs.branches
        .extend(fetch::tips(copy.path(), PREFIX, &branches)?);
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
    // An undo right after the first pull takes the first branch away again.
    let first = first_branch(&refs, &branches).clone();
    begin(repo, l, &first, by)?;
    // The first history here starts on GitHub's default branch, under the
    // rules it brings.
    let empty = repo.branches()?.is_empty();
    if empty {
        fetch::set_head(copy.path(), &format!("{PREFIX}{first}"))?;
    }
    let rules = if private || !(empty || repo.is_bare()) {
        None
    } else {
        match rules_of(copy.path(), &refs.branches[&first])? {
            None if refs.public => Some(open_rules(&name).into_bytes()),
            own => own,
        }
    };
    let here = repo.branches()?;
    for b in &branches {
        let here = here.get(&format!("{PREFIX}{b}"));
        // The last import was cut off, perhaps after the branch moved.
        if let (Some(Rewrite { new: None, .. }), Some(at)) = (l.rewrites.get(b), here) {
            l.tips.insert(b.clone(), at.clone());
        }
        // One that nobody has decided about yet stays until then.
        let old = if here.is_some_and(|at| undecided(repo, l, b, at)) {
            l.rewrites.get(b).map(|r| r.old.clone())
        } else {
            l.tips.get(b).cloned()
        };
        match old {
            Some(old) => l.rewrites.insert(b.clone(), Rewrite { old, new: None }),
            None => l.rewrites.remove(b),
        };
    }
    note(repo, l)?;
    let import = repo
        .import_mirror(
            copy.path(),
            &ImportOpts {
                branches: branches.iter().map(|b| format!("{PREFIX}{b}")).collect(),
                skip_private: opts.skip_private,
            },
            Mirror {
                private,
                rules,
                tips: l
                    .tips
                    .iter()
                    .map(|(b, id)| (format!("{PREFIX}{b}"), id.clone()))
                    .collect(),
            },
            by,
            v,
        )
        .map_err(|e| hint(e, &name))?;
    let mut large_files = BTreeSet::new();
    for b in &branches {
        large_files.extend(fetch::pointers(copy.path(), &refs.branches[b])?);
    }
    let now = repo.branches()?;
    for b in &branches {
        let Some(tip) = now.get(&format!("{PREFIX}{b}")) else {
            continue;
        };
        l.tips.insert(b.clone(), tip.clone());
        if let Some(r) = l.rewrites.get_mut(b) {
            r.new = Some(tip.clone());
            if repo.holds(&format!("{PREFIX}{b}"), &r.old)? {
                l.rewrites.remove(b);
            }
        }
    }
    note(repo, l)?;
    let first = begin(repo, l, &first, by)?;
    Ok(Pulled {
        repo: l.repo.clone(),
        import,
        merged: None,
        not_merged: None,
        note: None,
        first,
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

/// Of the branches that come in, the one to start on.
fn first_branch<'a>(refs: &'a fetch::Refs, branches: &'a [String]) -> &'a String {
    refs.head
        .as_ref()
        .filter(|h| branches.contains(h))
        .unwrap_or(&branches[0])
}

/// The visibility rules that `commit` holds.
fn rules_of(copy: &Path, commit: &str) -> Result<Option<Vec<u8>>> {
    let own = fetch::tree(copy, commit)?
        .into_iter()
        .find(|f| f.path == crate::policy::POLICY_FILE && f.mode & 0o170000 == 0o100000);
    let mut text = None;
    if let Some(f) = own {
        fetch::contents(copy, &[f.id], 1 << 20, |_, d| {
            text = Some(d);
            Ok(())
        })?;
    }
    Ok(text)
}

/// Gives a repository that holds nothing but GitHub's branches one of its
/// own to work on, at the same place: `github/...` moves with GitHub alone.
/// Not tied to the import that made them, which may have been stopped here.
fn begin(repo: &Repo, l: &Link, first: &str, by: &By) -> Result<bool> {
    Ok(repo.begin(first, &|b| l.own(b), by)?)
}

/// An import refusal, with the way on that fits someone else's history.
fn hint(e: RepoError, name: &RepoName) -> GithubError {
    let way = match &e {
        RepoError::Blocked(files) => Some(format!(
            "{name}'s history holds what looks like a secret in {} public file(s), the first {}",
            files.len(),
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
    let mut l = read(repo)?.ok_or_else(|| {
        GithubError::Usage(
            "this repository follows none on GitHub; `sc github connect OWNER/NAME` sets one"
                .into(),
        )
    })?;
    if opts.join || opts.take_github {
        hub.person_only_for("what becomes of commits that GitHub dropped is a person's choice")?;
    }
    let followed = l.branches.clone();
    let mut p = bring(hub, repo, &mut l, by, v, opts, |copy, refs| {
        // An agent does not bring in what steers the next one: not on any
        // branch, for a merge takes it from there (RV96-8).
        if hub.outside().by.agent.is_none() {
            return Ok(());
        }
        for b in &followed {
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
    if opts.no_merge || p.first {
        return Ok(p);
    }
    let Some(theirs) = l.goes_with(&p.branch) else {
        p.note = Some(if p.branch.starts_with(PREFIX) {
            format!(
                "you are on {}, which only follows GitHub; `sc switch -c NAME` makes a branch to work on",
                p.branch
            )
        } else {
            format!(
                "nothing merged into {}, as no branch of that name is followed; `sc merge {PREFIX}{}` brings GitHub's in",
                p.branch, l.branches[0]
            )
        });
        return Ok(p);
    };
    fetch::go_on()?;
    let from = format!("{PREFIX}{theirs}");
    let tip = repo.branches()?.get(&from).cloned().unwrap_or_default();
    let rewritten = l.rewrites.contains_key(theirs);
    if undecided(repo, &l, theirs, &tip) && !opts.join {
        let old = l.rewrites[theirs].old.clone();
        if repo.follow_rewrite(&p.branch, &old, &tip, opts.take_github, by, v)? {
            p.merged = Some(
                if opts.take_github {
                    "moved to GitHub's; what it was is on a backup/ branch"
                } else {
                    "moved along, as it held nothing of yours"
                }
                .to_string(),
            );
        } else {
            p.not_merged = Some(format!(
                "GitHub rewrote its history and dropped commits that {} still has. `sc github pull --join` keeps them and joins the two; `sc github pull --take-github` goes on from GitHub's and keeps yours on a backup branch",
                p.branch
            ));
        }
        return Ok(p);
    }
    if repo.is_bare() {
        // No working tree to merge in, and maybe nobody there: only what
        // needs no judgment, as for any other landing.
        match repo.land_here(&from, &tip, &p.branch, true, by, v) {
            Ok((done, _)) => p.merged = Some(done.to_string()),
            Err(RepoError::NeedsLocalMerge(why) | RepoError::Governance(why)) => {
                p.not_merged = Some(format!(
                    "{why}. In a clone: `sc pull`, `sc pull {from}{}`, `sc merge {from}`, `sc push`",
                    if rewritten { " --take-remote" } else { "" }
                ));
            }
            Err(RepoError::Secrets(why)) => p.not_merged = Some(why),
            Err(e) => return Err(e.into()),
        }
    } else {
        match repo.merge(&from, by, v) {
            Ok(m) => p.merged = Some(m.outcome.to_string()),
            // What came in is on `github/...` and stays there.
            Err(e @ RepoError::RulesArrive { .. }) => p.not_merged = Some(e.to_string()),
            Err(e) => return Err(e.into()),
        }
    }
    if opts.join && p.not_merged.is_none() && undecided(repo, &l, theirs, &tip) {
        // Nothing of GitHub's was left to join: the choice itself is all.
        if repo.holds(&p.branch, &tip)? {
            l.rewrites.remove(&theirs.clone());
            note(repo, &l)?;
        }
    }
    Ok(p)
}

/// The first file of `commit` that would be public here, and whose rules say
/// so: its own, which hold on its branch, or those of `root`, which can win
/// when it is merged.
fn marked_public(copy: &Path, commit: &str, root: &Path) -> Result<Option<(String, &'static str)>> {
    let files = fetch::tree(copy, commit)?;
    let mut texts = Vec::new();
    if let Some(t) = rules_of(copy, commit)? {
        texts.push((t, "its own"));
    }
    match crate::within::read_rules(root, crate::policy::POLICY_FILE, |t| {
        crate::policy::Policy::parse(t).is_ok()
    }) {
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
        fs::create_dir_all(dir)?;
        let mut repo = Repo::init(dir)?;
        repo.allow_secrets(opts.allow_secrets.clone());
        repo.allow_listed(opts.allow_listed.clone());
        repo.share_secrets(&opts.asked);
        let mut l = Link {
            repo: name.to_string(),
            branches: chosen.clone(),
            public: refs.public,
            as_marked: as_marked && !refs.public,
            ..Link::default()
        };
        save(&repo, &l)?;
        bring(hub, &repo, &mut l, by, v, opts, |copy, refs| {
            for b in chosen.iter().filter(|_| hub.outside().by.agent.is_some()) {
                if let Some(c) = refs.branches.get(b)
                    && let Some(f) = steering(copy, c, &|_, _| false)?
                {
                    return Err(GithubError::Refused(format!(
                        "it holds {f}, which tells agents what to do. A person clones it, or `sc github get {name}` brings in the rest"
                    )));
                }
            }
            Ok(())
        })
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
