//! Files that came from somewhere else: bringing them in, remembering where
//! they came from and under which terms, and keeping them up to date
//! (docs/outside.md, threats T165 to T169).
//!
//! Every import writes a record next to the files: `sc-origin.json` in the
//! folder it filled, or `<file>.sc-origin.json` beside a single file. It
//! holds the source, the exact commit, the licence text and a hash of each
//! file as it arrived, so `sc origins` can list, check, credit and update
//! them later. The record is an ordinary file, committed with the others.

use crate::access::{Outside, clean_line};
use crate::github::fetch::{self, Scratch, TreeFile};
use crate::github::{GithubError, Hub, RepoName, Spec};
pub use crate::licence::recognise;
use crate::net::Req;
use crate::repo::{check_checkout_paths, check_stored_path, fold_name};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, GithubError>;

/// Name of the record in a folder, and the end of its name beside a file.
pub const RECORD: &str = "sc-origin.json";
const SCHEMA: &str = "roma.sc-origin/1";
/// Default limit on one import.
pub const DEFAULT_MAX: u64 = 1 << 30;
/// Most licence text kept.
const MAX_LICENSE: usize = 128 << 10;
/// Most text kept of the licences for parts.
const MAX_PART_TEXTS: usize = 1 << 20;
const MAX_RECORD: u64 = 64 << 20;
/// Most folders inside each other. A few thousand would fit in a path, and
/// each check of one would take its time.
const MAX_DEEP: usize = 100;
/// Largest Git LFS pointer file.
const LFS_POINTER: usize = 1024;

/// Files that tell an agent or an editor what to do, or run by themselves.
/// Left out unless asked for: brought in, they would steer the agents that
/// work here or run code on this computer (T166).
const CONTROL: &[&str] = &[
    "AGENTS.md",
    "AGENTS.override.md",
    "AGENT.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "GEMINI.md",
    "QWEN.md",
    "CONVENTIONS.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".roorules",
    ".rules",
    ".goosehints",
    ".mcp.json",
    ".aider.conf.yml",
    "opencode.json",
    "opencode.jsonc",
    ".envrc",
    ".pre-commit-config.yaml",
];
const CONTROL_DIRS: &[&str] = &[
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".windsurf",
    ".clinerules",
    ".roo",
    ".opencode",
    ".agents",
    ".kiro",
    ".junie",
    ".amazonq",
    ".continue",
    ".vscode",
    ".idea",
    ".zed",
    ".husky",
    ".devcontainer",
];

/// The same in GitHub's own folder.
const GITHUB_CONTROL: &[&str] = &[
    ".github/copilot",
    ".github/instructions/",
    ".github/prompts/",
    ".github/chatmodes/",
    ".github/agents/",
];

/// Something left out, and why.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Skipped {
    /// Path in the source.
    pub path: String,
    /// Why.
    pub why: String,
}

/// The licence that came with the files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct License {
    /// SPDX id, or `unknown` when the text is not one we recognise.
    pub spdx: String,
    /// Where the text was found in the source; empty when a person named it.
    #[serde(default)]
    pub file: String,
    /// The text.
    #[serde(default)]
    pub text: String,
}

/// Where files came from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Origin {
    schema: String,
    /// `github` or `web`.
    pub source: String,
    /// `owner/name`, or empty for the web.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo: String,
    /// Path in the repository; empty for all of it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// Branch, tag or commit that was asked for.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reference: String,
    /// Exact commit.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit: String,
    /// Page a person can open.
    pub url: String,
    /// When, UTC.
    pub fetched: String,
    /// The licence, or `None` when none was found.
    pub license: Option<License>,
    /// Licence files further inside, for a part of the files: the file and
    /// the SPDX id it reads as.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub parts: BTreeMap<String, String>,
    /// The text of each of those, for the credits: the file itself may not
    /// be among the ones brought in.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub part_texts: BTreeMap<String, String>,
    /// Only these patterns were brought in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// These were not.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Files that steer agents and editors were brought in too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub control_files: bool,
    /// Each file, relative to the record's folder, and the BLAKE3 hash of
    /// its contents as they arrived.
    pub files: BTreeMap<String, String>,
    /// What was left out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<Skipped>,
}

/// How to bring files in.
#[derive(Debug, Clone, Default)]
pub struct GetOpts {
    /// Branch, tag or commit (default: the default branch).
    pub reference: Option<String>,
    /// Only files matching one of these patterns, from the path asked for.
    pub include: Vec<String>,
    /// Not files matching one of these.
    pub exclude: Vec<String>,
    /// Also files that steer agents and editors.
    pub control_files: bool,
    /// Replace files that are already there and differ.
    pub force: bool,
    /// Say what would happen and write nothing.
    pub dry_run: bool,
    /// Most bytes to bring in.
    pub max_bytes: u64,
}

/// What an import or update did.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Got {
    /// Where the files came from.
    pub url: String,
    /// The commit.
    pub commit: String,
    /// The record written, from the root of the working folder.
    pub record: String,
    /// Files written.
    pub written: Vec<String>,
    /// Files already there and the same.
    pub unchanged: usize,
    /// Files removed because they are gone at the source (update only).
    pub removed: Vec<String>,
    /// Files with both your edits and the source's, joined cleanly.
    pub merged: Vec<String>,
    /// Files that need you: conflict markers inside, or two versions of
    /// something that is not text.
    pub conflicts: Vec<String>,
    /// Left out, and why.
    pub skipped: Vec<Skipped>,
    /// Licence id, or `None`.
    pub license: Option<String>,
    /// Why a person should look at the licence before this ships.
    pub concern: Option<String>,
    /// Why this one was not brought up to date (several updated together).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Things worth a look.
    pub warnings: Vec<String>,
    /// Bytes brought in.
    pub bytes: u64,
    /// Nothing was written.
    pub dry_run: bool,
    /// The source has nothing newer (update only).
    pub up_to_date: bool,
}

fn refused(m: impl Into<String>) -> GithubError {
    GithubError::Refused(m.into())
}

/// True for a file that tells agents or editors what to do. Names are
/// compared as a disk that ignores case and Unicode form would.
pub(crate) fn is_control(path: &str) -> bool {
    // Folded once: a path can have thousands of parts.
    static FOLDED: std::sync::LazyLock<[BTreeSet<String>; 2]> = std::sync::LazyLock::new(|| {
        [CONTROL, CONTROL_DIRS].map(|l| l.iter().map(|c| fold_name(c)).collect())
    });
    let path = fold_name(path);
    let last = path.rsplit('/').next().unwrap_or("");
    FOLDED[0].contains(last)
        || path.split('/').any(|p| FOLDED[1].contains(p))
        || GITHUB_CONTROL
            .iter()
            .any(|c| path.starts_with(c) || path.contains(&format!("/{c}")))
}

/// Why a file may never be brought in at `path`, whoever asks.
fn never_here(path: &str) -> Option<&'static str> {
    let record = |p: &str| {
        let p = fold_name(p);
        p == RECORD || p.ends_with(&format!(".{RECORD}"))
    };
    // A folder of that name too: it would stand where the file belongs.
    if path.split('/').any(|p| fold_name(p).starts_with(".sc-")) {
        Some("it would set rules for this repository")
    } else if path.split('/').any(record) {
        Some("a record of someone else's import")
    } else if path.split('/').any(|p| p.len() > 255) {
        Some("its name is longer than a disk can hold")
    } else if crate::policy::Policy::parse("public **\n")
        .expect("a valid rule")
        .classify(path)
        == crate::policy::Class::Never
    {
        Some("a kind of file SourceControl never stores (keys, .env)")
    } else {
        None
    }
}

/// Refuses a place where the files would do something else than lie there.
fn check_place(place: &Place, files: &[&String], control_files: bool) -> Result<()> {
    for f in files {
        let p = place.file(f);
        if let Some(why) = never_here(&p) {
            return Err(refused(format!("{p:?} is not a place for it: {why}")));
        }
        if !control_files && is_control(&p) {
            return Err(refused(format!(
                "{p:?} is where agents or editors look for what to do. Choose another folder; a person can bring it in with --with-agent-files"
            )));
        }
        if crate::policy::SKIP_AT_ROOT.contains(&p.split('/').next().unwrap_or("")) {
            return Err(refused(format!(
                "SourceControl leaves out what is in {:?}, so it would never be stored. Choose another folder",
                p.split('/').next().unwrap_or("")
            )));
        }
    }
    Ok(())
}

fn globs(list: &[String]) -> Result<Option<GlobSet>> {
    if list.is_empty() {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for g in list {
        let bad = |e: globset::Error| GithubError::Usage(format!("pattern {g:?}: {e}"));
        // As in .sc-visibility: no `/` means any depth, one in front means
        // the top, and a folder stands for everything in it.
        let top = g.starts_with('/');
        let g = g.trim_start_matches('/').trim_end_matches('/');
        let base = if top || g.contains('/') {
            g.to_string()
        } else {
            format!("**/{g}")
        };
        for p in [base.clone(), format!("{base}/**")] {
            b.add(
                GlobBuilder::new(&p)
                    .literal_separator(true)
                    .build()
                    .map_err(bad)?,
            );
        }
    }
    b.build()
        .map(Some)
        .map_err(|e| GithubError::Usage(e.to_string()))
}

fn hash(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

// ---- licences ----

/// Why a person should look at this licence before the files ship in a
/// closed product, or `None` when it only asks for credit.
pub fn concern(license: Option<&License>) -> Option<String> {
    let Some(l) = license else {
        return Some(
            "no licence found: without one, nobody but the author may use it. Ask them, or leave it out".into(),
        );
    };
    // Several licences: a choice between them, or each for a part. Which,
    // only a person can tell, so the strictest counts.
    let ids: Vec<&str> = l
        .spdx
        .split(" OR ")
        .flat_map(|s| s.split(" AND "))
        .collect();
    if ids.len() > 1 {
        return ids.iter().find_map(|id| {
            concern(Some(&License {
                spdx: (*id).into(),
                file: String::new(),
                text: String::new(),
            }))
            .map(|c| {
                format!(
                    "it comes under more than one licence ({}); read which is for what: {c}",
                    l.spdx
                )
            })
        });
    }
    let id = l.spdx.as_str();
    let up = id.to_ascii_uppercase();
    if up.contains("GPL") {
        Some(format!(
            "{id} asks you to share your own source code when you ship it"
        ))
    } else if up.starts_with("MPL") {
        Some(format!(
            "{id} asks you to share your changes to these files"
        ))
    } else if up.contains("-NC") {
        Some(format!("{id} does not allow use in something you sell"))
    } else if up.contains("-ND") {
        Some(format!("{id} does not allow changing it"))
    } else if up.contains("-SA") {
        Some(format!(
            "{id} asks you to share what you make from it under the same terms"
        ))
    } else if id == "all-rights-reserved" {
        Some("its author reserves all rights: you need their permission".into())
    } else if id == "unknown" {
        Some("the licence text is not one we recognise: read it".into())
    } else {
        None
    }
}

/// [`concern`] for an import as a whole, the parts of it that say they are
/// under other terms included.
fn concern_of(license: Option<&License>, parts: &BTreeMap<String, String>) -> Option<String> {
    concern(license).or_else(|| {
        parts.iter().find_map(|(f, id)| {
            concern(Some(&License {
                spdx: id.clone(),
                file: String::new(),
                text: String::new(),
            }))
            .map(|c| format!("{f}, for a part of it: {c}"))
        })
    })
}

/// Kinds of file that hold a program, data or a picture, never a licence,
/// whatever word is in their name.
const NOT_A_TEXT: &[&str] = &[
    "bat", "c", "cc", "cfg", "cmake", "cpp", "cs", "css", "csv", "cxx", "dart", "ex", "exs", "gif",
    "go", "h", "hpp", "ico", "ini", "java", "jpeg", "jpg", "js", "json", "jsx", "kt", "lock",
    "lua", "m", "mjs", "php", "pl", "png", "ps1", "py", "rb", "rs", "scala", "scss", "sh", "sql",
    "svg", "swift", "toml", "ts", "tsx", "vue", "webp", "xml", "yaml", "yml", "zig",
];

/// What a file's name says about terms in it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Named {
    /// The terms of what lies beside it: `LICENSE`, `LICENSE-MIT`,
    /// `COPYING.LESSER`, `UNLICENSE`, or anything in a `LICENSES` folder.
    Own,
    /// Terms of something: `GPL-LICENSE.txt`, `THIRD-PARTY-LICENSES.txt`,
    /// `EULA.txt`, `COPYRIGHT`.
    Other,
    No,
}

fn is_terms_folder(name: &str) -> bool {
    ["licenses", "licences", "license", "licence"].contains(&name.to_ascii_lowercase().as_str())
}

fn license_name(path: &str) -> Named {
    let path = path.to_ascii_lowercase();
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    if stem.is_empty() || NOT_A_TEXT.contains(&ext) {
        return Named::No;
    }
    let term = |w: &str| {
        matches!(
            w,
            "license"
                | "licence"
                | "licenses"
                | "licences"
                | "copying"
                | "unlicense"
                | "ofl"
                | "eula"
                | "copyright"
        )
    };
    let mut words = name.split(|c: char| !c.is_ascii_alphanumeric());
    let first = words.next().unwrap_or("");
    if is_terms_folder(dir.rsplit('/').next().unwrap_or(""))
        || (term(first) && !["eula", "copyright"].contains(&first))
    {
        Named::Own
    } else if term(first) || words.any(term) {
        Named::Other
    } else {
        Named::No
    }
}

/// Every licence file of a tree by the folder it speaks for. One in
/// `LICENSES/` speaks for the folder that holds that one.
struct Terms<'a>(HashMap<&'a str, Vec<(Named, &'a TreeFile)>>);

impl<'a> Terms<'a> {
    fn of(all: &'a [TreeFile]) -> Terms<'a> {
        let mut by: HashMap<&str, Vec<_>> = HashMap::new();
        for f in all {
            let named = license_name(&f.path);
            if named == Named::No || !matches!(f.mode, 0o100644 | 0o100755 | 0o120000) {
                continue;
            }
            let dir = parent(&f.path);
            by.entry(dir).or_default().push((named, f));
            if is_terms_folder(dir.rsplit('/').next().unwrap_or("")) {
                by.entry(parent(dir)).or_default().push((named, f));
            }
        }
        Terms(by)
    }

    /// Those for `dir`: in it and going up from it, as far as the first
    /// folder that has terms of its own.
    fn above(&self, mut dir: &str) -> Vec<&'a TreeFile> {
        let mut out = Vec::new();
        loop {
            let here = self.0.get(dir).map(Vec::as_slice).unwrap_or_default();
            out.extend(here.iter().map(|(_, f)| *f));
            if dir.is_empty() || here.iter().any(|(n, _)| *n == Named::Own) {
                return out;
            }
            dir = parent(dir);
        }
    }

    /// Those in the folders of `files` below `top`: for a part of them. Each
    /// folder is looked at once, however many files are in it.
    fn below(&self, top: &str, files: &[(&'a TreeFile, String)]) -> Vec<&'a TreeFile> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut out: BTreeMap<&str, &'a TreeFile> = BTreeMap::new();
        for (f, _) in files {
            let mut dir = parent(&f.path);
            while dir.len() > top.len() && seen.insert(dir) {
                for (_, l) in self.0.get(dir).into_iter().flatten() {
                    out.insert(&l.path, l);
                }
                dir = parent(dir);
            }
        }
        out.into_values().collect()
    }
}

/// The text of a licence file, as far as it is kept, and the licence it is.
/// Of one that goes on, nobody here read the rest.
fn license_text(data: &[u8]) -> (String, &'static str) {
    let t = crate::web::clean_text(&String::from_utf8_lossy(
        &data[..data.len().min(MAX_LICENSE)],
    ));
    let id = if data.len() > MAX_LICENSE {
        "unknown"
    } else {
        recognise(&t)
    };
    (t, id)
}

/// Where a link at `at` in a tree leads, if to a file of that tree.
fn follow<'a>(all: &HashMap<&str, &'a TreeFile>, at: &str, to: &[u8]) -> Option<&'a TreeFile> {
    let to = std::str::from_utf8(to).ok()?;
    let mut parts: Vec<&str> = parent(at).split('/').filter(|p| !p.is_empty()).collect();
    if to.starts_with('/') {
        return None;
    }
    for p in to.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    all.get(parts.join("/").as_str())
        .copied()
        .filter(|f| matches!(f.mode, 0o100644 | 0o100755))
}

fn read_license(dir: &Path, files: &[TreeFile], max: u64) -> Result<Option<License>> {
    let ids: Vec<String> = files.iter().map(|f| f.id.clone()).collect();
    let (mut names, mut spdx, mut text) = (vec![], vec![], String::new());
    fetch::contents(dir, &ids, max.min(16 << 20), |i, data| {
        let (t, id) = license_text(&data);
        if !spdx.contains(&id) {
            spdx.push(id);
        }
        names.push(files[i].path.clone());
        if !text.is_empty() {
            text.push_str("\n\n");
        }
        text.push_str(&t);
        Ok(())
    })?;
    if names.is_empty() {
        return Ok(None);
    }
    if text.len() > MAX_LICENSE {
        text.truncate(text.floor_char_boundary(MAX_LICENSE));
        text.push_str("\n\n[cut here: the rest is in the files named above]");
    }
    // `LICENSE-MIT` beside `LICENSE-APACHE` is a choice. With any other
    // text beside them, it may be that each is for a part.
    let open = spdx.iter().all(|s| {
        [
            "MIT",
            "Apache-2.0",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "ISC",
            "Zlib",
            "BSL-1.0",
            "Unlicense",
            "0BSD",
            "CC0-1.0",
            "MIT-0",
        ]
        .contains(s)
    });
    Ok(Some(License {
        spdx: spdx.join(if open { " OR " } else { " AND " }),
        file: names.join(", "),
        text,
    }))
}

// ---- bringing files in ----

/// The files of one version of a source, chosen and read.
struct Version {
    commit: String,
    reference: String,
    /// Relative to the record's folder.
    files: BTreeMap<String, Vec<u8>>,
    license: Option<License>,
    parts: BTreeMap<String, String>,
    part_texts: BTreeMap<String, String>,
    skipped: Vec<Skipped>,
    warnings: Vec<String>,
    single: bool,
    path: String,
}

struct Want<'a> {
    repo: &'a RepoName,
    path: &'a str,
    commit: &'a str,
    reference: &'a str,
    signed_in: bool,
    opts: &'a GetOpts,
}

fn read_version(hub: &Hub, scratch: &Scratch, w: &Want) -> Result<Version> {
    let dir = scratch.path();
    let max = w.opts.max_bytes;
    hub.fetch_tree(dir, w.repo, w.commit, w.signed_in, max)?;
    let all = fetch::tree(dir, w.commit)?;
    let single = all.iter().any(|f| f.path == w.path);
    let prefix = if w.path.is_empty() {
        String::new()
    } else {
        format!("{}/", w.path)
    };
    let (inc, exc) = (globs(&w.opts.include)?, globs(&w.opts.exclude)?);
    let mut v = Version {
        commit: w.commit.into(),
        reference: w.reference.into(),
        files: BTreeMap::new(),
        license: None,
        parts: BTreeMap::new(),
        part_texts: BTreeMap::new(),
        skipped: vec![],
        warnings: vec![],
        single,
        path: w.path.into(),
    };
    let mut take: Vec<(&TreeFile, String)> = Vec::new();
    for f in &all {
        let rel = if single {
            if f.path != w.path {
                continue;
            }
            f.path.rsplit('/').next().unwrap_or("").to_string()
        } else {
            match f.path.strip_prefix(&prefix) {
                Some(r) => r.to_string(),
                None => continue,
            }
        };
        if !single
            && (inc.as_ref().is_some_and(|g| !g.is_match(&rel))
                || exc.as_ref().is_some_and(|g| g.is_match(&rel)))
        {
            continue;
        }
        let deep = rel.bytes().filter(|b| *b == b'/').count() > MAX_DEEP;
        let why = match f.mode {
            _ if deep => Some(format!("it is more than {MAX_DEEP} folders down")),
            0o120000 => Some("a symbolic link; SourceControl stores files only".to_string()),
            0o160000 => Some("a submodule: another repository, bring it in on its own".into()),
            0o100644 | 0o100755 | 0o100664 => None,
            m => Some(format!("unknown kind {m:o}")),
        }
        .or_else(|| {
            check_stored_path(&rel)
                .is_err()
                .then(|| "its name is not safe on every computer".into())
        })
        .or_else(|| {
            check_checkout_paths("x", [&rel], true)
                .is_err()
                .then(|| "its name does not work on Windows".into())
        })
        // By its whole path at the source: a folder that steers agents still
        // does when only its inside was asked for.
        .or_else(|| {
            never_here(&f.path)
                .or_else(|| never_here(&rel))
                .map(String::from)
        })
        .or_else(|| {
            (!w.opts.control_files && is_control(&f.path)).then(|| {
                "it tells agents or editors what to do; --with-agent-files brings it in".into()
            })
        });
        match why {
            Some(why) => v.skipped.push(Skipped { path: rel, why }),
            None => take.push((f, rel)),
        }
    }
    if take.is_empty() {
        return Err(GithubError::Usage(if v.skipped.is_empty() {
            format!(
                "nothing in {} at {} matches {:?}",
                w.repo,
                w.reference,
                if w.path.is_empty() { "/" } else { w.path }
            )
        } else {
            format!(
                "every file there was left out; the first: {} ({})",
                clean_line(&v.skipped[0].path),
                v.skipped[0].why
            )
        }));
    }
    check_checkout_paths("the import", take.iter().map(|(_, r)| r), true)
        .map_err(|e| refused(e.to_string()))?;
    // Looked for over every file that is taken, not only among them: which
    // files were chosen says nothing about whose terms they are under.
    let terms = Terms::of(&all);
    let top = if single { parent(w.path) } else { w.path };
    let licences = terms.above(top);
    let of_parts: Vec<&TreeFile> = terms
        .below(top, &take)
        .into_iter()
        .filter(|f| !licences.iter().any(|l| l.path == f.path))
        .collect();
    let ids: Vec<String> = take
        .iter()
        .map(|(f, _)| f.id.clone())
        .chain(licences.iter().chain(&of_parts).map(|f| f.id.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    hub.fetch_files(dir, w.repo, &ids, w.signed_in, max)?;
    // A licence that is a link: the text it leads to counts. One that leads
    // out of the tree, nobody can read here.
    let links: Vec<&TreeFile> = licences
        .iter()
        .chain(&of_parts)
        .copied()
        .filter(|f| f.mode == 0o120000)
        .collect();
    let mut led: HashMap<&str, TreeFile> = HashMap::new();
    if !links.is_empty() {
        let by_path: HashMap<&str, &TreeFile> = all.iter().map(|f| (f.path.as_str(), f)).collect();
        let ids: Vec<String> = links.iter().map(|f| f.id.clone()).collect();
        fetch::contents(dir, &ids, max, |i, to| {
            if let Some(f) = follow(&by_path, &links[i].path, &to) {
                led.insert(
                    &links[i].path,
                    TreeFile {
                        path: links[i].path.clone(),
                        ..f.clone()
                    },
                );
            }
            Ok(())
        })?;
        let ids: BTreeSet<String> = led.values().map(|f| f.id.clone()).collect();
        let ids: Vec<String> = ids.into_iter().collect();
        hub.fetch_files(dir, w.repo, &ids, w.signed_in, max)?;
    }
    for f in links.iter().filter(|f| !led.contains_key(f.path.as_str())) {
        v.parts.insert(from_top(&f.path, &prefix), "unknown".into());
    }
    let read = |l: Vec<&TreeFile>| -> Vec<TreeFile> {
        l.into_iter()
            .filter_map(|f| match f.mode {
                0o120000 => led.get(f.path.as_str()).cloned(),
                _ => Some(f.clone()),
            })
            .collect()
    };
    let (licences, of_parts) = (read(licences), read(of_parts));
    v.license = read_license(dir, &licences, max)?;
    let part_ids: Vec<String> = of_parts.iter().map(|f| f.id.clone()).collect();
    let mut room = MAX_PART_TEXTS;
    fetch::contents(dir, &part_ids, max, |i, data| {
        let rel = from_top(&of_parts[i].path, &prefix);
        let (t, id) = license_text(&data);
        v.parts.insert(rel.clone(), id.into());
        if let Some(left) = room.checked_sub(t.len()) {
            room = left;
            v.part_texts.insert(rel, t);
        }
        Ok(())
    })?;
    let mut bytes = 0u64;
    let mut pointers: Vec<(String, Pointer)> = Vec::new();
    let take_ids: Vec<String> = take.iter().map(|(f, _)| f.id.clone()).collect();
    let mirrored = |rel: &str, data: &[u8], w: &mut Vec<String>| {
        if has_bidi(data) {
            w.push(format!(
                "{} holds characters that change the direction text is shown in, which can make code read differently from what it does",
                clean_line(rel)
            ));
        }
    };
    fetch::contents(dir, &take_ids, max, |i, data| {
        bytes += data.len() as u64;
        let rel = &take[i].1;
        if let Some(p) = Pointer::parse(&data) {
            pointers.push((rel.clone(), p));
        } else {
            mirrored(rel, &data, &mut v.warnings);
        }
        v.files.insert(rel.clone(), data);
        Ok(())
    })?;
    if !pointers.is_empty() {
        let total = pointers
            .iter()
            .fold(0u64, |n, (_, p)| n.saturating_add(p.size));
        if bytes.saturating_add(total) > max {
            return Err(refused(format!(
                "its large files (Git LFS) come to {} MB, over the limit of {} MB; raise it with --max-mb",
                total >> 20,
                max >> 20
            )));
        }
        hub.fetch_lfs(w.repo, w.signed_in, &pointers, |rel, data| {
            mirrored(rel, &data, &mut v.warnings);
            v.files.insert(rel.to_string(), data);
        })?;
    }
    Ok(v)
}

/// `path` from the folder that was asked for, `prefix`; one above it whole.
fn from_top(path: &str, prefix: &str) -> String {
    match path.strip_prefix(prefix) {
        Some(p) => p.to_string(),
        None => format!("/{path}"),
    }
}

fn parent(p: &str) -> &str {
    p.rsplit_once('/').map_or("", |(d, _)| d)
}

/// Characters that reorder text on screen ("Trojan Source").
fn has_bidi(data: &[u8]) -> bool {
    // U+202A to U+202E and U+2066 to U+2069, in UTF-8.
    data.windows(3).any(|w| {
        w[0] == 0xE2
            && ((w[1] == 0x80 && (0xAA..=0xAE).contains(&w[2]))
                || (w[1] == 0x81 && (0xA6..=0xA9).contains(&w[2])))
    })
}

/// Stands in for a large file kept by Git LFS.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pointer {
    sha256: String,
    size: u64,
}

impl Pointer {
    fn parse(data: &[u8]) -> Option<Pointer> {
        if data.len() > LFS_POINTER || !data.starts_with(b"version https://git-lfs") {
            return None;
        }
        let t = std::str::from_utf8(data).ok()?;
        let field = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' '));
        let sha256 = field("oid")?.strip_prefix("sha256:")?.to_string();
        let ok = sha256.len() == 64
            && sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        ok.then_some(Pointer {
            sha256,
            size: field("size")?.parse().ok()?,
        })
    }
}

impl Hub {
    /// Brings large files from Git LFS and checks each against its pointer.
    fn fetch_lfs(
        &self,
        repo: &RepoName,
        signed_in: bool,
        want: &[(String, Pointer)],
        mut give: impl FnMut(&str, Vec<u8>),
    ) -> Result<()> {
        let answer = |m: String| GithubError::Answer(m);
        // GitHub answers for at most 100 at a time.
        for part in want.chunks(100) {
            let objects: Vec<_> = part
                .iter()
                .map(|(_, p)| serde_json::json!({ "oid": p.sha256, "size": p.size }))
                .collect();
            let body = serde_json::json!({
                "operation": "download", "transfers": ["basic"], "objects": objects,
            });
            let v = self.lfs_batch(repo, signed_in, &body)?;
            let mut by_id: HashMap<&str, &serde_json::Value> = HashMap::new();
            for o in v["objects"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
                if let Some(id) = o["oid"].as_str() {
                    by_id.insert(id, o);
                }
            }
            for (rel, p) in part {
                let o = by_id.get(p.sha256.as_str()).copied();
                let d = o.map(|o| &o["actions"]["download"]);
                let Some(href) = d.and_then(|d| d["href"].as_str()) else {
                    let why = o
                        .and_then(|o| o["error"]["message"].as_str())
                        .unwrap_or("not sent");
                    return Err(answer(format!(
                        "GitHub does not have the large file {rel}: {}",
                        clean_line(why)
                    )));
                };
                let headers: Vec<(&str, String)> = d
                    .and_then(|d| d["header"].as_object())
                    .map(|h| {
                        h.iter()
                            .filter_map(|(k, v)| Some((k.as_str(), v.as_str()?.to_string())))
                            .collect()
                    })
                    .unwrap_or_default();
                let r = self.outside().fetch(
                    "github_lfs",
                    href,
                    &Req {
                        headers,
                        limit: p.size.max(1),
                        given: true,
                        ..Req::default()
                    },
                    &mut |u| {
                        // GitHub's own hosts, and its own store at Amazon:
                        // any other name there can be anyone's.
                        let ok = u.host == "github.com"
                            || u.host == "github-cloud.s3.amazonaws.com"
                            || u.host.ends_with(".githubusercontent.com");
                        if ok {
                            let a = self.outside().access.as_ref();
                            a.map_or(Ok(()), |a| a.not_denied(&u.host))
                        } else {
                            Err(format!("GitHub sent a large file to {}", u.host))
                        }
                    },
                )?;
                if r.status != 200 {
                    return Err(answer(format!(
                        "the large file {rel} could not be read (status {})",
                        r.status
                    )));
                }
                let got = crate::crypto::hex(&Sha256::digest(&r.body));
                if got != p.sha256 || r.body.len() as u64 != p.size {
                    return Err(refused(format!(
                        "the large file {rel} is not the one its pointer names"
                    )));
                }
                give(rel, r.body);
            }
        }
        Ok(())
    }
}

/// Where the files go.
struct Place {
    /// Folder of the record, from the root, `/`-separated; empty: the root.
    dir: String,
    record: String,
}

impl Place {
    fn file(&self, rel: &str) -> String {
        if self.dir.is_empty() {
            rel.to_string()
        } else {
            format!("{}/{rel}", self.dir)
        }
    }
}

/// `path` under `root`, refusing one that a link would lead elsewhere.
fn inside(root: &Path, path: &str) -> Result<PathBuf> {
    check_stored_path(path)
        .map_err(|_| GithubError::Usage(format!("{path:?} is not a place in this folder")))?;
    let mut p = root.to_path_buf();
    for part in path.split('/') {
        p.push(part);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(refused(format!("{} is a link", p.display())));
        }
    }
    Ok(p)
}

fn write(root: &Path, path: &str, data: &[u8]) -> Result<()> {
    let p = inside(root, path)?;
    let dir = p.parent().expect("inside the root");
    fs::create_dir_all(dir)?;
    inside(root, path)?; // again, now that every folder exists
    let tmp = dir.join(format!(
        ".sc-tmp-{}-{}",
        std::process::id(),
        &hash(path.as_bytes())[..8]
    ));
    let r = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| f.write_all(data))
        // The person's own choice, such as a script they made runnable.
        .and_then(|()| match fs::metadata(&p) {
            Ok(m) => fs::set_permissions(&tmp, m.permissions()),
            Err(_) => Ok(()),
        })
        .and_then(|()| fs::rename(&tmp, &p));
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(r?)
}

fn read_here(root: &Path, path: &str) -> Result<Option<Vec<u8>>> {
    let p = inside(root, path)?;
    match fs::read(&p) {
        Ok(d) => Ok(Some(d)),
        // A file where a folder should be: nothing is there either.
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) if p.is_dir() => Err(refused(format!("{path} is a folder here: {e}"))),
        Err(e) => Err(e.into()),
    }
}

/// `dest` as typed, from `cwd` inside `root`, as a path from the root.
/// Never outside it.
pub fn from_root(root: &Path, cwd: &Path, dest: &str) -> Result<String> {
    let dest = dest.replace('\\', "/");
    let bad = || GithubError::Usage(format!("{dest:?} is not inside this repository"));
    let root = fs::canonicalize(root)?;
    let cwd = fs::canonicalize(cwd)?;
    let start = cwd.strip_prefix(&root).map_err(|_| bad())?;
    let mut parts: Vec<String> = start
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if dest.starts_with('/') || dest.contains(':') {
        return Err(bad());
    }
    for p in dest.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop().ok_or_else(bad)?;
            }
            p => parts.push(p.to_string()),
        }
    }
    Ok(parts.join("/"))
}

/// Removes `gone` and writes `writes`, or leaves everything as it was.
fn apply(root: &Path, gone: &[String], writes: &[(String, Vec<u8>)]) -> Result<()> {
    fetch::go_on()?;
    let mut before: Vec<(&str, Option<Vec<u8>>)> = Vec::new();
    let mut made: Vec<PathBuf> = Vec::new();
    let mut go = || -> Result<()> {
        for p in gone {
            before.push((p, read_here(root, p)?));
            let at = inside(root, p)?;
            fs::remove_file(&at)?;
            // Folders it leaves empty go too: a file may take the name.
            let mut d = at.parent();
            while let Some(x) = d.filter(|x| *x != root) {
                if fs::remove_dir(x).is_err() {
                    break;
                }
                d = x.parent();
            }
        }
        for (p, data) in writes {
            before.push((p, read_here(root, p)?));
            let mut d = inside(root, p)?.parent().map(Path::to_path_buf);
            while let Some(x) = d.filter(|x| !x.exists()) {
                d = x.parent().map(Path::to_path_buf);
                made.push(x);
            }
            write(root, p, data)?;
        }
        Ok(())
    };
    let r = go();
    if let Err(e) = r {
        let mut lost = Vec::new();
        // Back, newest first. What was written goes before what was there
        // returns, so a folder and a file can take turns under one name.
        for (p, old) in before.iter().rev() {
            if old.is_none()
                && let Ok(at) = inside(root, p)
            {
                let _ = fs::remove_file(at);
            }
        }
        made.sort_by_key(|d| std::cmp::Reverse(d.as_os_str().len()));
        for d in &made {
            let _ = fs::remove_dir(d);
        }
        for (p, old) in before.iter().rev() {
            if let Some(old) = old
                && write(root, p, old).is_err()
            {
                lost.push(*p);
            }
        }
        if lost.is_empty() {
            return Err(e);
        }
        return Err(GithubError::Answer(format!(
            "{e}; and these could not be put back: {}",
            lost.join(", ")
        )));
    }
    Ok(())
}

fn page(repo: &str, commit: &str, path: &str, single: bool) -> String {
    let kind = if single { "blob" } else { "tree" };
    if path.is_empty() {
        format!("https://github.com/{repo}/tree/{commit}")
    } else {
        format!("https://github.com/{repo}/{kind}/{commit}/{path}")
    }
}

fn record_bytes(o: &Origin) -> Result<Vec<u8>> {
    let mut raw = serde_json::to_vec_pretty(o).map_err(io::Error::other)?;
    raw.push(b'\n');
    // One that could never be read again.
    if raw.len() as u64 > MAX_RECORD {
        return Err(refused(format!(
            "it is {} files, too many for one record; bring it in part by part",
            o.files.len()
        )));
    }
    Ok(raw)
}

/// Brings all or a part of a GitHub repository into the folder `root` as
/// plain files. `dest` is where, from the root; `None`: a folder or file
/// named like the source.
pub fn get(hub: &Hub, root: &Path, spec: &Spec, dest: Option<&str>, opts: &GetOpts) -> Result<Got> {
    if opts.control_files && hub.outside().by.agent.is_some() {
        return Err(refused(
            "files that tell agents what to do are brought in by a person, not by an agent",
        ));
    }
    let scratch = Scratch::new()?;
    let refs = hub.refs(scratch.path(), &spec.repo)?;
    let (reference, path) = match (&spec.ref_and_path, &opts.reference) {
        (Some(both), None) => refs.split(both).ok_or_else(|| {
            GithubError::Usage(format!(
                "{} has no branch, tag or commit that {:?} starts with",
                spec.repo,
                clean_line(both)
            ))
        })?,
        (Some(_), Some(_)) => {
            return Err(GithubError::Usage(
                "the address already names a branch; leave out --ref".into(),
            ));
        }
        (None, Some(r)) => (r.clone(), spec.path.clone()),
        (None, None) => (
            refs.head.clone().ok_or_else(|| {
                GithubError::Usage(format!("{} is empty or has no default branch", spec.repo))
            })?,
            spec.path.clone(),
        ),
    };
    let commit = refs.resolve(&reference).ok_or_else(|| {
        GithubError::Usage(format!(
            "{} has no branch, tag or commit named {:?} (a commit needs all 40 characters)",
            spec.repo,
            clean_line(&reference)
        ))
    })?;
    let v = read_version(
        hub,
        &scratch,
        &Want {
            repo: &spec.repo,
            path: path.trim_matches('/'),
            commit: &commit,
            reference: &reference,
            signed_in: !refs.public,
            opts,
        },
    )?;
    let place = place(root, &v, &spec.repo, dest)?;
    let origin = Origin {
        schema: SCHEMA.into(),
        source: "github".into(),
        repo: spec.repo.to_string(),
        path: v.path.clone(),
        reference: v.reference.clone(),
        commit: v.commit.clone(),
        url: page(&spec.repo.to_string(), &v.commit, &v.path, v.single),
        fetched: crate::repo::utc_time(now()),
        license: v.license.clone(),
        parts: v.parts.clone(),
        part_texts: v.part_texts.clone(),
        include: opts.include.clone(),
        exclude: opts.exclude.clone(),
        control_files: opts.control_files,
        files: v.files.iter().map(|(k, d)| (k.clone(), hash(d))).collect(),
        skipped: v.skipped.clone(),
    };
    let mut warnings = v.warnings.clone();
    warnings.extend(not_a_tip(&refs, &commit, &spec.repo));
    if !refs.public {
        warnings.push(format!(
            "{} is a private repository: check who may see its files here before you publish them",
            spec.repo
        ));
    }
    place_files(root, &place, &v.files, &origin, opts, warnings)
}

/// A warning when `commit` is not the newest of any branch or tag. GitHub
/// serves every fork's commits under the first repository's name, so an
/// address with a commit in it can be a stranger's work.
fn not_a_tip(refs: &fetch::Refs, commit: &str, repo: &RepoName) -> Option<String> {
    (!refs.is_tip(commit)).then(|| {
        format!(
            "commit {} is not the newest of any branch or tag of {repo}. It may be an older one, or come from someone else's copy: GitHub shows those under {repo}'s name too. Unless you know it, take a branch or tag",
            &commit[..12]
        )
    })
}

fn place(root: &Path, v: &Version, repo: &RepoName, dest: Option<&str>) -> Result<Place> {
    let name = if v.path.is_empty() {
        repo.name.clone()
    } else {
        v.path.rsplit('/').next().unwrap_or("").to_string()
    };
    if v.single {
        // `DEST/` or an existing folder: into it under the file's own name.
        let full = match dest {
            None => name.clone(),
            Some("") => name.clone(),
            Some(d) if d.ends_with('/') || root.join(d).is_dir() => {
                format!("{}/{name}", d.trim_end_matches('/'))
            }
            Some(d) => d.to_string(),
        };
        if full.rsplit('/').next() != Some(name.as_str()) {
            return Err(GithubError::Usage(format!(
                "a single file keeps its name, so its record can name it: give the folder it goes in ({name} will be put there)"
            )));
        }
        return Ok(Place {
            dir: parent(&full).to_string(),
            record: format!("{full}.{RECORD}"),
        });
    }
    let dir = dest.unwrap_or(&name).trim_end_matches('/').to_string();
    Ok(Place {
        record: if dir.is_empty() {
            RECORD.into()
        } else {
            format!("{dir}/{RECORD}")
        },
        dir,
    })
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Writes a new import: nothing at all if a file in the way differs.
fn place_files(
    root: &Path,
    place: &Place,
    files: &BTreeMap<String, Vec<u8>>,
    origin: &Origin,
    opts: &GetOpts,
    warnings: Vec<String>,
) -> Result<Got> {
    let mut got = Got {
        url: origin.url.clone(),
        commit: origin.commit.clone(),
        record: place.record.clone(),
        skipped: origin.skipped.clone(),
        license: origin.license.as_ref().map(|l| l.spdx.clone()),
        concern: concern_of(origin.license.as_ref(), &origin.parts),
        warnings,
        bytes: files.values().map(|d| d.len() as u64).sum(),
        dry_run: opts.dry_run,
        ..Got::default()
    };
    check_place(place, &files.keys().collect::<Vec<_>>(), opts.control_files)?;
    let old = read_here(root, &place.record)?;
    if let Some(old) = &old
        && !opts.force
    {
        let from = serde_json::from_slice::<Origin>(old)
            .map(|o| clean_line(&o.url))
            .unwrap_or_default();
        return Err(refused(format!(
            "{} already holds files from {from}. `sc origins update` brings them up to date; --force starts over",
            if place.dir.is_empty() {
                "this folder"
            } else {
                &place.dir
            }
        )));
    }
    let before = old.and_then(|_| load_record(root, &place.record).ok());
    // Names that only changed between upper and lower case: on Windows and
    // macOS the old one and the new one are the same file, so the old goes
    // first and the new is written, even when the contents are the same.
    let renamed: BTreeMap<&String, Before> = before
        .as_ref()
        .map(|o| respelled(root, place, &o.files, files))
        .unwrap_or_default();
    let mut in_the_way = Vec::new();
    for (rel, data) in files {
        let p = place.file(rel);
        if renamed.get(rel).is_some_and(|b| b.stands) {
            got.written.push(p);
            continue;
        }
        match read_here(root, &p)? {
            Some(old) if old == *data => got.unchanged += 1,
            Some(_) if !opts.force => in_the_way.push(p),
            _ => got.written.push(p),
        }
    }
    if !in_the_way.is_empty() {
        return Err(refused(format!(
            "{} file(s) already here would be replaced: {}. Choose another folder, or --force",
            in_the_way.len(),
            in_the_way
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    // Starting over: what the import before left and nobody edited goes.
    let mut gone = Vec::new();
    if let Some(o) = &before {
        gone.extend(old_spellings(place, &renamed));
        let moved: BTreeSet<&String> = renamed.values().map(|b| b.name).collect();
        for (rel, h) in o.files.iter().filter(|(rel, _)| !files.contains_key(*rel)) {
            if moved.contains(rel) {
                continue;
            }
            let p = place.file(rel);
            match read_here(root, &p)? {
                Some(d) if hash(&d) == *h => gone.push(p),
                Some(_) => got.warnings.push(format!(
                    "{p} came with the import before and was edited here, so it stays; nothing says where it is from now"
                )),
                None => {}
            }
        }
    }
    got.removed = gone
        .iter()
        .filter(|p| !renamed.values().any(|b| place.file(b.name) == **p))
        .cloned()
        .collect();
    if !opts.dry_run {
        // The record first: files stopped half way are then known as an
        // import with some missing, never as files from nowhere.
        let mut writes = vec![(place.record.clone(), record_bytes(origin)?)];
        let new: BTreeSet<&String> = got.written.iter().collect();
        for (rel, data) in files {
            let p = place.file(rel);
            if new.contains(&p) {
                writes.push((p, data.clone()));
            }
        }
        apply(root, &gone, &writes)?;
    }
    Ok(got)
}

/// `u` as a record keeps it. The record is stored with the files, so a query
/// that may hold a sign-in is left out.
fn kept_address(u: &crate::net::Url) -> String {
    let q = u.path.split_once('?').map_or("", |(_, q)| q);
    let secret = q.len() > 100
        || q.split('&').any(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let k = k.to_ascii_lowercase();
            // Under any name, a long value may be one.
            (if v.is_empty() { k.len() } else { v.len() }) > 16
                || [
                    "key", "tok", "sig", "secret", "auth", "pass", "session", "sid", "cred", "jwt",
                    "code",
                ]
                .iter()
                .any(|w| k.contains(w))
        });
    if secret {
        u.to_string().split('?').next().unwrap_or("").to_string()
    } else {
        u.to_string()
    }
}

/// Saves a file from the web into `root` with a record of where it came
/// from. `license`: the terms its page names, as an SPDX id.
pub fn save_web(
    out: &Outside,
    root: &Path,
    url: &str,
    dest: Option<&str>,
    license: Option<&str>,
    opts: &GetOpts,
) -> Result<Got> {
    if let Some(l) = license
        && !(l.len() <= 64
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+')))
    {
        return Err(GithubError::Usage(format!(
            "{l:?} is not a licence id like CC0-1.0 or MIT"
        )));
    }
    let r = out.web(
        "web_save",
        url,
        &Req {
            limit: opts.max_bytes,
            ..Req::default()
        },
    )?;
    if r.status != 200 {
        return Err(GithubError::Answer(format!(
            "{} answered with status {}; nothing was saved",
            r.url.site(),
            r.status
        )));
    }
    let last = |u: &str| -> String {
        let p = u.split('?').next().unwrap_or("");
        p.rsplit('/').next().unwrap_or("").to_string()
    };
    // The name asked for wins over wherever a redirect ended.
    let asked = crate::net::Url::parse(url)?;
    let name = [last(&asked.path), last(&r.url.path)]
        .into_iter()
        .find(|n| !n.is_empty());
    let full = match dest {
        Some(d) if !d.is_empty() && !d.ends_with('/') && !root.join(d).is_dir() => d.to_string(),
        d => {
            let n = name.ok_or_else(|| {
                GithubError::Usage("the address names no file; say what to call it".into())
            })?;
            match d.map(|d| d.trim_end_matches('/')).filter(|d| !d.is_empty()) {
                Some(d) => format!("{d}/{n}"),
                None => n,
            }
        }
    };
    let file = full.rsplit('/').next().unwrap_or("").to_string();
    if check_stored_path(&full).is_err() || check_checkout_paths("x", [&full], true).is_err() {
        return Err(refused(format!(
            "{full:?} is not a safe file name; choose one"
        )));
    }
    if let Some(why) = never_here(&full) {
        return Err(refused(format!(
            "{file} is not brought in from the web: {why}"
        )));
    }
    if is_control(&full) {
        return Err(refused(format!(
            "{file} is not brought in from the web: it tells agents or editors what to do"
        )));
    }
    let origin = Origin {
        schema: SCHEMA.into(),
        source: "web".into(),
        repo: String::new(),
        path: String::new(),
        reference: String::new(),
        commit: String::new(),
        // The address asked for: a redirect often ends at a signed one that
        // stops working within the hour.
        url: kept_address(&asked),
        fetched: crate::repo::utc_time(now()),
        license: license.map(|l| License {
            spdx: l.into(),
            file: String::new(),
            text: String::new(),
        }),
        parts: BTreeMap::new(),
        part_texts: BTreeMap::new(),
        include: vec![],
        exclude: vec![],
        control_files: false,
        files: [(file.clone(), hash(&r.body))].into(),
        skipped: vec![],
    };
    let place = Place {
        dir: parent(&full).to_string(),
        record: format!("{full}.{RECORD}"),
    };
    place_files(
        root,
        &place,
        &[(file, r.body)].into(),
        &origin,
        opts,
        vec![],
    )
}

// ---- looking after them ----

/// One import found in the working folder.
#[derive(Debug, Clone, Serialize)]
pub struct Found {
    /// The record, from the root.
    pub record: String,
    /// What it says.
    pub origin: Origin,
    /// Files edited here since.
    pub edited: Vec<String>,
    /// Files no longer here.
    pub missing: Vec<String>,
    /// Why a person should look at its licence.
    pub concern: Option<String>,
    /// Why the record could not be read; then `origin` says nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn load_record(root: &Path, record: &str) -> Result<Origin> {
    let p = inside(root, record)?;
    let bad = |why: &str| GithubError::Usage(format!("{record}: {why}"));
    if fs::metadata(&p)?.len() > MAX_RECORD {
        return Err(bad("too large to be a record"));
    }
    let o: Origin = serde_json::from_slice(&fs::read(&p)?)
        .map_err(|e| bad(&format!("not a record of an import ({e})")))?;
    if o.schema != SCHEMA {
        return Err(bad("written by a newer version of sc"));
    }
    // The record is a file anyone can edit: its paths are checked like any
    // other path before one is opened.
    if let Some(f) = o.files.keys().find(|f| check_stored_path(f).is_err()) {
        return Err(bad(&format!(
            "it names the unsafe path {:?}",
            clean_line(f)
        )));
    }
    let place = Place {
        dir: parent(record).to_string(),
        record: record.to_string(),
    };
    for f in o.files.keys() {
        let p = place.file(f);
        if let Some(why) = never_here(&p) {
            return Err(bad(&format!("it names {:?}: {why}", clean_line(f))));
        }
        if !o.control_files && is_control(&p) {
            return Err(bad(&format!(
                "it names {:?}, which tells agents what to do",
                clean_line(f)
            )));
        }
    }
    Ok(o)
}

/// Every record under `root`.
pub fn records(root: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut stack = vec![String::new()];
    while let Some(dir) = stack.pop() {
        let at = if dir.is_empty() {
            root.to_path_buf()
        } else {
            root.join(&dir)
        };
        for e in fs::read_dir(&at)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let rel = if dir.is_empty() {
                name.clone()
            } else {
                format!("{dir}/{name}")
            };
            let ft = e.file_type()?;
            if ft.is_dir() {
                let skip = crate::policy::SKIP_ANYWHERE.contains(&name.as_str())
                    || (dir.is_empty() && crate::policy::SKIP_AT_ROOT.contains(&name.as_str()));
                if !skip {
                    stack.push(rel);
                }
            } else if ft.is_file() && (name == RECORD || name.ends_with(&format!(".{RECORD}"))) {
                out.push(rel);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Every import, with what changed since. One that cannot be read is in the
/// list and says so: it must not hide the others.
pub fn list(root: &Path) -> Result<Vec<Found>> {
    Ok(records(root)?
        .into_iter()
        .map(|record| {
            let origin = match load_record(root, &record) {
                Ok(o) => o,
                Err(e) => {
                    return Found {
                        record,
                        origin: Origin::unreadable(),
                        edited: vec![],
                        missing: vec![],
                        concern: None,
                        error: Some(e.to_string()),
                    };
                }
            };
            let place = Place {
                dir: parent(&record).to_string(),
                record: record.clone(),
            };
            let (mut edited, mut missing) = (vec![], vec![]);
            for (rel, h) in &origin.files {
                let p = place.file(rel);
                match read_here(root, &p) {
                    Ok(None) => missing.push(p),
                    Ok(Some(d)) if hash(&d) == *h => {}
                    // Also when a link or a folder took its place.
                    _ => edited.push(p),
                }
            }
            Found {
                concern: concern_of(origin.license.as_ref(), &origin.parts),
                record,
                origin,
                edited,
                missing,
                error: None,
            }
        })
        .collect())
}

impl Origin {
    fn unreadable() -> Origin {
        Origin {
            schema: SCHEMA.into(),
            source: String::new(),
            repo: String::new(),
            path: String::new(),
            reference: String::new(),
            commit: String::new(),
            url: String::new(),
            fetched: String::new(),
            license: None,
            parts: BTreeMap::new(),
            part_texts: BTreeMap::new(),
            include: vec![],
            exclude: vec![],
            control_files: false,
            files: BTreeMap::new(),
            skipped: vec![],
        }
    }
}

/// Brings the import `record` up to the newest version of what it follows
/// (or to `opts.reference`), keeping edits made here: a three-way merge
/// between the version it came from, yours, and the new one.
pub fn update(hub: &Hub, root: &Path, record: &str, opts: &GetOpts) -> Result<Got> {
    let o = load_record(root, record)?;
    if o.source != "github" {
        return Err(GithubError::Usage(format!(
            "{record} came from {}; only files from GitHub can be updated",
            clean_line(&o.url)
        )));
    }
    let (owner, name) = o.repo.split_once('/').unwrap_or((&o.repo, ""));
    let repo = RepoName::new(owner, name)?;
    if o.control_files && hub.outside().by.agent.is_some() {
        return Err(refused(format!(
            "{record} includes files that tell agents what to do; a person updates it"
        )));
    }
    // What was chosen then is chosen again.
    let opts = GetOpts {
        include: o.include.clone(),
        exclude: o.exclude.clone(),
        control_files: o.control_files,
        reference: opts
            .reference
            .clone()
            .or_else(|| Some(o.reference.clone()).filter(|r| !r.is_empty())),
        ..opts.clone()
    };
    let scratch = Scratch::new()?;
    let refs = hub.refs(scratch.path(), &repo)?;
    let reference = opts.reference.clone().unwrap_or_default();
    let commit = refs.resolve(&reference).ok_or_else(|| {
        GithubError::Usage(format!(
            "{repo} has no branch or tag named {:?} any more; choose one with --ref",
            clean_line(&reference)
        ))
    })?;
    let place = Place {
        dir: parent(record).to_string(),
        record: record.to_string(),
    };
    if commit == o.commit {
        return Ok(Got {
            url: o.url,
            commit,
            record: record.into(),
            concern: concern_of(o.license.as_ref(), &o.parts),
            license: o.license.map(|l| l.spdx),
            up_to_date: true,
            dry_run: opts.dry_run,
            ..Got::default()
        });
    }
    let want = |commit: &str| -> Result<Version> {
        read_version(
            hub,
            &scratch,
            &Want {
                repo: &repo,
                path: &o.path,
                commit,
                reference: &reference,
                signed_in: !refs.public,
                opts: &opts,
            },
        )
    };
    let new = want(&commit)?;
    // A single file's record stands beside it, so a folder of the same name
    // would be poured out there, over the project's own files (RV96-1).
    let was_single = record.rsplit('/').next() != Some(RECORD);
    if new.single != was_single {
        let (was, is) = if was_single {
            ("a file", "a folder")
        } else {
            ("a folder", "a file")
        };
        return Err(refused(format!(
            "{} was {was} and is {is} at the source now, so it is not brought up to date. If you want it, bring it in anew with `sc github get`, into a folder of its own",
            clean_line(&o.path)
        )));
    }
    // The version it came from: the common ground of the merge. Only
    // believed where it matches the hashes in the record.
    let old = match want(&o.commit) {
        Ok(v) => v.files,
        Err(GithubError::Access(e)) => return Err(e.into()),
        Err(_) => BTreeMap::new(),
    };
    // Not gone at the source, only stopped: without it, edits would clash.
    fetch::go_on()?;
    let mut got = Got {
        url: page(&o.repo, &commit, &o.path, new.single),
        commit: commit.clone(),
        record: record.into(),
        skipped: new.skipped.clone(),
        warnings: new.warnings.clone(),
        license: new.license.as_ref().map(|l| l.spdx.clone()),
        concern: concern_of(new.license.as_ref(), &new.parts),
        bytes: new.files.values().map(|d| d.len() as u64).sum(),
        dry_run: opts.dry_run,
        ..Got::default()
    };
    if new.license.as_ref().map(|l| &l.spdx) != o.license.as_ref().map(|l| &l.spdx) {
        let say = |l: Option<&License>| l.map_or("none".to_string(), |l| l.spdx.clone());
        got.warnings.push(format!(
            "its licence changed from {} to {}",
            say(o.license.as_ref()),
            say(new.license.as_ref())
        ));
    } else if let (Some(a), Some(b)) = (&o.license, &new.license)
        && !a.text.split_whitespace().eq(b.text.split_whitespace())
    {
        got.warnings.push(format!(
            "its licence changed: the text of {} is not the same as before; read it",
            b.file
        ));
    }
    got.warnings.extend(not_a_tip(&refs, &commit, &repo));
    for (f, id) in &new.parts {
        let same = |a: Option<&String>, b: Option<&String>| match (a, b) {
            (Some(a), Some(b)) => a.split_whitespace().eq(b.split_whitespace()),
            _ => true,
        };
        if o.parts.get(f) != Some(id) || !same(o.part_texts.get(f), new.part_texts.get(f)) {
            got.warnings.push(format!(
                "its licence changed for a part: {} now reads as {id}",
                clean_line(f)
            ));
        }
    }
    // See `place_files`: one file under an old and a new spelling.
    let renamed = respelled(root, &place, &o.files, &new.files);
    let moved: BTreeSet<&String> = renamed.values().map(|b| b.name).collect();
    let mut gone = Vec::new();
    for (rel, h) in &o.files {
        if new.files.contains_key(rel) || moved.contains(rel) {
            continue;
        }
        let p = place.file(rel);
        match read_here(root, &p)? {
            Some(ours) if hash(&ours) == *h => {
                got.removed.push(p.clone());
                gone.push(p);
            }
            Some(_) => got.warnings.push(format!(
                "{p} is gone at the source; you edited it, so it stays"
            )),
            None => {}
        }
    }
    check_place(
        &place,
        &new.files.keys().collect::<Vec<_>>(),
        opts.control_files,
    )?;
    gone.extend(old_spellings(&place, &renamed));
    let gone_set: BTreeSet<&String> = gone.iter().collect();
    let mut writes: Vec<(String, Vec<u8>)> = Vec::new();
    for (rel, theirs) in &new.files {
        let p = place.file(rel);
        // A file that became a folder, or a folder that became a file: in
        // order, if what stood there goes with this update.
        if let Some(x) = in_its_way(root, &p, &gone_set)? {
            return Err(refused(format!(
                "{p} is new at the source, but {x} is in its way here; move that first"
            )));
        }
        if inside(root, &p)?.is_dir() {
            got.written.push(p.clone());
            writes.push((p, theirs.clone()));
            continue;
        }
        // What it was called there until now, and what it is called here.
        let before = renamed.get(rel);
        let had = before.map_or(rel, |b| b.name);
        let here = before.filter(|b| b.stands).map_or(rel, |b| b.name);
        let ours = read_here(root, &place.file(here))?;
        let known = o.files.get(had);
        // Under a new spelling even an unchanged file is written.
        let kept = |writes: &mut Vec<(String, Vec<u8>)>, ours: &[u8]| {
            if here != rel {
                writes.push((place.file(rel), ours.to_vec()));
            }
        };
        match ours {
            // New at the source, or deleted here on purpose.
            None if known.is_none() => {
                got.written.push(p.clone());
                writes.push((p, theirs.clone()));
            }
            None if known == Some(&hash(theirs)) => {}
            None => {
                got.warnings.push(format!(
                    "{p} changed at the source; you deleted it, so it stays away"
                ));
            }
            Some(ours) if ours == *theirs => {
                got.unchanged += 1;
                kept(&mut writes, &ours);
            }
            Some(ours) if known == Some(&hash(&ours)) => {
                got.written.push(p.clone());
                writes.push((p, theirs.clone()));
            }
            // Edited here, unchanged there.
            Some(ours) if known == Some(&hash(theirs)) => {
                got.unchanged += 1;
                kept(&mut writes, &ours);
            }
            Some(ours) => {
                let base = old.get(had).filter(|b| known == Some(&hash(b)));
                let texts = (
                    base.map_or(Some(""), |b| std::str::from_utf8(b).ok()),
                    std::str::from_utf8(&ours).ok(),
                    std::str::from_utf8(theirs).ok(),
                );
                if let (Some(b), Some(m), Some(t)) = texts
                    && !ours.contains(&0)
                    && !theirs.contains(&0)
                    && known.is_some()
                {
                    let (text, conflicts) =
                        crate::merge::merge3(b, m, t, &format!("{} {}", o.repo, &commit[..12]));
                    if conflicts > 0 {
                        got.conflicts.push(p.clone());
                    } else {
                        got.merged.push(p.clone());
                    }
                    writes.push((p, text.into_bytes()));
                } else {
                    // Not text, or a file of yours that never came from
                    // there: yours stays, theirs is put beside it. Never
                    // over a file of yours that has that name.
                    let mut beside = format!("{p}.theirs");
                    for n in 2.. {
                        match read_here(root, &beside)? {
                            Some(d) if d != *theirs => beside = format!("{p}.theirs-{n}"),
                            _ => break,
                        }
                    }
                    got.warnings
                        .push(format!("the new version of {p} is in {beside}"));
                    got.conflicts.push(p.clone());
                    kept(&mut writes, &ours);
                    writes.push((beside, theirs.clone()));
                }
            }
        }
    }
    if opts.dry_run {
        return Ok(got);
    }
    let next = Origin {
        reference,
        commit,
        url: got.url.clone(),
        fetched: crate::repo::utc_time(now()),
        license: new.license,
        parts: new.parts,
        part_texts: new.part_texts,
        files: new
            .files
            .iter()
            .map(|(k, d)| (k.clone(), hash(d)))
            .collect(),
        skipped: new.skipped,
        ..o
    };
    // The record last: stopped half way, the files that were already written
    // are found to match when this is run again.
    writes.push((record.to_string(), record_bytes(&next)?));
    apply(root, &gone, &writes)?;
    Ok(got)
}

/// Files of `new` that are files of `old` with another upper or lower case
/// letter in their name, by the new name. Where both names stand on their
/// own, on a disk that tells them apart, they are two files.
fn respelled<'a>(
    root: &Path,
    place: &Place,
    old: &'a BTreeMap<String, String>,
    new: &'a BTreeMap<String, Vec<u8>>,
) -> BTreeMap<&'a String, Before<'a>> {
    let gone: HashMap<String, &String> = old
        .keys()
        .filter(|r| !new.contains_key(*r))
        .map(|r| (fold_name(r), r))
        .collect();
    new.keys()
        .filter(|r| !gone.is_empty() && !old.contains_key(*r))
        .filter_map(|r| {
            let name = *gone.get(&fold_name(r))?;
            let old = stands(root, &place.file(name));
            let both = old && stands(root, &place.file(r));
            (!both).then_some((r, Before { name, stands: old }))
        })
        .collect()
}

/// A file's name before its case changed at the source.
struct Before<'a> {
    name: &'a String,
    /// It is still called that here. If not, it was renamed here too, or is
    /// gone; then nothing is removed, for on Windows and macOS the old name
    /// would still open the file under its new one.
    stands: bool,
}

/// The old spellings to take away before the new ones are written.
fn old_spellings(place: &Place, renamed: &BTreeMap<&String, Before>) -> Vec<String> {
    renamed
        .values()
        .filter(|b| b.stands)
        .map(|b| place.file(b.name))
        .collect()
}

/// Whether `path` is here, spelled exactly so.
fn stands(root: &Path, path: &str) -> bool {
    let mut at = root.to_path_buf();
    path.split('/').all(|part| {
        let here = fs::read_dir(&at)
            .is_ok_and(|d| d.flatten().any(|e| e.file_name().to_str() == Some(part)));
        at.push(part);
        here
    })
}

/// A file here that keeps `p` from being written, unless it is in `gone`.
fn in_its_way(root: &Path, p: &str, gone: &BTreeSet<&String>) -> Result<Option<String>> {
    for (i, _) in p.match_indices('/') {
        let up = p[..i].to_string();
        if inside(root, &up)?.is_file() && !gone.contains(&up) {
            return Ok(Some(up));
        }
    }
    let at = inside(root, p)?;
    if !at.is_dir() {
        return Ok(None);
    }
    let mut stack = vec![p.to_string()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(root.join(&d))? {
            let e = e?;
            let x = format!("{d}/{}", e.file_name().to_string_lossy());
            if e.file_type()?.is_dir() {
                stack.push(x);
            } else if !gone.contains(&x) {
                return Ok(Some(x));
            }
        }
    }
    Ok(None)
}

/// The credits a product owes: each import, where it came from and its
/// licence text, as Markdown.
pub fn credits(found: &[Found]) -> String {
    let mut s = String::from("# Third-party credits\n\nMade by `sc origins credits`.\n");
    for f in found {
        let o = &f.origin;
        if let Some(e) = &f.error {
            s.push_str(&format!(
                "\n## {}\n\nThis record cannot be read, so its credits are missing here: {}\n",
                clean_line(&f.record),
                clean_line(e)
            ));
            continue;
        }
        let name = if o.source == "github" {
            let p = if o.path.is_empty() {
                String::new()
            } else {
                format!(" ({})", o.path)
            };
            format!("{}{p}", o.repo)
        } else {
            o.files.keys().next().cloned().unwrap_or_default()
        };
        s.push_str(&format!(
            "\n## {}\n\n- Source: <{}>\n- Files here: `{}`\n",
            clean_line(&name),
            clean_line(&o.url),
            clean_line(if f.record == RECORD {
                "."
            } else {
                parent(&f.record)
            })
        ));
        match &o.license {
            Some(l) => {
                s.push_str(&format!("- Licence: {}\n", clean_line(&l.spdx)));
                if !l.text.is_empty() {
                    // Indented, so nothing in the text acts as Markdown.
                    s.push('\n');
                    for line in l.text.lines() {
                        s.push_str(&format!("    {line}\n"));
                    }
                }
            }
            None => s.push_str("- Licence: none found\n"),
        }
        for (part, id) in &o.parts {
            s.push_str(&format!(
                "\n### A part of it: {}\n\n- Licence: {}\n",
                clean_line(part),
                clean_line(id)
            ));
            match o.part_texts.get(part) {
                Some(t) => {
                    s.push('\n');
                    for line in t.lines() {
                        s.push_str(&format!("    {line}\n"));
                    }
                }
                None => s.push_str(&format!("- Its text: <{}>\n", clean_line(&o.url))),
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn licences_are_recognised_by_what_they_say() {
        let mit = "MIT License\n\nCopyright (c) 2026 A\n\nPermission is hereby granted, free of charge, to any person\nobtaining a copy... The above copyright notice and this permission notice shall be included.\nTHE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY";
        for (t, id) in [
            (mit, "MIT"),
            (
                "Apache License\nVersion 2.0, January 2004\nTERMS AND CONDITIONS FOR USE, REPRODUCTION",
                "Apache-2.0",
            ),
            (
                "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007",
                "GPL-3.0",
            ),
            (
                "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991",
                "GPL-2.0",
            ),
            (
                "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999",
                "LGPL-2.1",
            ),
            ("GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3", "AGPL-3.0"),
            (
                "Redistribution and use in source and binary forms ... Neither the name of",
                "BSD-3-Clause",
            ),
            (
                "Redistribution and use in source and binary forms, with or without",
                "BSD-2-Clause",
            ),
            (
                "Creative Commons Attribution-NonCommercial 4.0 International",
                "CC-BY-NC-4.0",
            ),
            (
                "Creative Commons Attribution 4.0 International",
                "CC-BY-4.0",
            ),
            ("Creative Commons Legal Code CC0 1.0 Universal", "CC0-1.0"),
            (
                "Copyright 2026 ROMA. All rights reserved.",
                "all-rights-reserved",
            ),
            ("Do what you like", "unknown"),
        ] {
            assert_eq!(recognise(t), id, "{t}");
        }
        let l = |s: &str| License {
            spdx: s.into(),
            file: String::new(),
            text: String::new(),
        };
        for ok in [
            "MIT",
            "Apache-2.0",
            "MIT OR Apache-2.0",
            "CC0-1.0",
            "CC-BY-4.0",
            "OFL-1.1",
        ] {
            assert_eq!(concern(Some(&l(ok))), None, "{ok}");
        }
        for no in [
            "GPL-3.0",
            "LGPL-2.1",
            "MPL-2.0",
            "CC-BY-NC-4.0",
            "CC-BY-SA-4.0",
            "CC-BY-ND-4.0",
            "unknown",
            "all-rights-reserved",
        ] {
            assert!(concern(Some(&l(no))).is_some(), "{no}");
        }
        assert!(concern(None).is_some());
    }

    #[test]
    fn t166_files_that_steer_agents_are_known() {
        for p in [
            "CLAUDE.md",
            "docs/agents.md",
            ".claude/settings.json",
            "a/.mcp.json",
            ".vscode/tasks.json",
            ".cursor/rules/x.mdc",
            ".github/copilot-instructions.md",
            ".husky/pre-commit",
            "sub/GEMINI.md",
            ".cursorrules",
        ] {
            assert!(is_control(p), "{p}");
        }
        for p in [
            "src/agents.rs",
            "docs/claude/x.md",
            ".github/workflows/ci.yml",
            "vscode/x",
        ] {
            assert!(!is_control(p), "{p}");
        }
    }

    #[test]
    fn t168_what_cannot_be_finished_is_undone() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        fs::create_dir_all(root.join("old/deep")).unwrap();
        fs::write(root.join("old/deep/gone"), "g").unwrap();
        fs::write(root.join("mine"), "m").unwrap();
        let w = |p: &str| (p.to_string(), b"new".to_vec());
        // The last one cannot be: `mine` is a file.
        let writes = [w("mine"), w("old"), w("a/b/c"), w("mine/x")];
        let r = apply(root, &["old/deep/gone".into()], &writes);
        assert!(r.is_err());
        assert_eq!(fs::read(root.join("mine")).unwrap(), b"m");
        assert_eq!(fs::read(root.join("old/deep/gone")).unwrap(), b"g");
        assert!(!root.join("a").exists());
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
        // Without it, all of it is done.
        apply(root, &["old/deep/gone".into()], &writes[..3]).unwrap();
        assert_eq!(fs::read(root.join("old")).unwrap(), b"new");
    }

    #[test]
    fn a_kept_address_holds_no_sign_in() {
        let k = |u: &str| kept_address(&crate::net::Url::parse(u).unwrap());
        assert_eq!(
            k("https://a.example/t.png?v=2"),
            "https://a.example/t.png?v=2"
        );
        for q in ["token=x", "v=1&X-Amz-Signature=x", "apikey=1"] {
            assert_eq!(
                k(&format!("https://a.example/t.png?{q}")),
                "https://a.example/t.png"
            );
        }
    }

    #[test]
    fn lfs_pointers_are_read_strictly() {
        let id = "a".repeat(64);
        let p = format!("version https://git-lfs.github.com/spec/v1\noid sha256:{id}\nsize 12\n");
        assert_eq!(
            Pointer::parse(p.as_bytes()),
            Some(Pointer {
                sha256: id.clone(),
                size: 12
            })
        );
        for bad in [
            p.replace("sha256:", "md5:"),
            p.replace(&id, &"A".repeat(64)),
            p.replace("12", "x"),
            p.replace("version", "Version"),
            format!("{p}{}", "x".repeat(2000)),
        ] {
            assert_eq!(Pointer::parse(bad.as_bytes()), None);
        }
    }

    #[test]
    fn t165_a_place_is_always_inside() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        fs::create_dir_all(root.join("a/b")).unwrap();
        let f = |cwd: &str, dest: &str| from_root(root, &root.join(cwd), dest);
        assert_eq!(f("", "x/y").unwrap(), "x/y");
        assert_eq!(f("a/b", "../c").unwrap(), "a/c");
        assert_eq!(f("a", "./").unwrap(), "a");
        for bad in ["../x", "a/../../x", "/etc", "C:/x", "C:\\x"] {
            assert!(f("", bad).is_err(), "{bad}");
        }
        assert!(from_root(&root.join("a"), root, "x").is_err());
    }

    #[test]
    fn t168_licence_files_are_known_by_name() {
        for n in [
            "LICENSE",
            "EULA.txt",
            "COPYRIGHT",
            "THIRD-PARTY-LICENSES.txt",
            "license/gpl-3.0.txt",
            "LICENSE.md",
            "LICENSE-MIT",
            "LICENSE_ART.txt",
            "LICENSE.MIT",
            "a/GPL-LICENSE.txt",
            "COPYING.LESSER",
            "UNLICENSE",
            "fonts/OFL.txt",
            "LICENSES/GPL-3.0.txt",
            "a/licenses/Font-1.0",
        ] {
            assert!(license_name(n) != Named::No, "{n}");
        }
        for n in [
            "license.rs",
            "src/license_check.py",
            "licensing.md",
            "licenses/list.json",
            "license-tool/README.md",
            ".license",
            "a.txt",
        ] {
            assert!(license_name(n) == Named::No, "{n}");
        }
    }
}
