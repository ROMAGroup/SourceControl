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
use crate::net::Req;
use crate::repo::{check_checkout_paths, check_stored_path};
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
const MAX_RECORD: u64 = 64 << 20;
/// Largest Git LFS pointer file.
const LFS_POINTER: usize = 1024;

/// Files that tell an agent or an editor what to do, or run by themselves.
/// Left out unless asked for: brought in, they would steer the agents that
/// work here or run code on this computer (T166).
const CONTROL: &[&str] = &[
    "AGENTS.md",
    "AGENTS.override.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "GEMINI.md",
    "QWEN.md",
    "CONVENTIONS.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".roorules",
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
    ".vscode",
    ".idea",
    ".zed",
    ".husky",
    ".devcontainer",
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

fn is_control(path: &str) -> bool {
    path.split('/').enumerate().any(|(i, p)| {
        let last = path.split('/').count() == i + 1;
        if last {
            CONTROL.iter().any(|c| c.eq_ignore_ascii_case(p))
                || CONTROL_DIRS.iter().any(|c| c.eq_ignore_ascii_case(p))
        } else {
            CONTROL_DIRS.iter().any(|c| c.eq_ignore_ascii_case(p))
                || (p.eq_ignore_ascii_case(".github")
                    && path.to_ascii_lowercase().contains(".github/copilot"))
        }
    })
}

fn globs(list: &[String]) -> Result<Option<GlobSet>> {
    if list.is_empty() {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for g in list {
        let bad = |e: globset::Error| GithubError::Usage(format!("pattern {g:?}: {e}"));
        let g = g.trim_start_matches('/').trim_end_matches('/');
        // As in .sc-visibility: no `/` means any depth, and a folder
        // stands for everything in it.
        let base = if g.contains('/') {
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

/// The licence a text is, as an SPDX id. Looks for the sentences that make
/// each one what it is; a text with none of them is `unknown`.
pub fn recognise(text: &str) -> &'static str {
    let t = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let has = |s: &str| t.contains(s);
    let start = |s: &str| t.chars().take(600).collect::<String>().contains(s);
    if start("gnu affero general public license") {
        return "AGPL-3.0";
    }
    if start("gnu lesser general public license") {
        return if start("version 2.1") {
            "LGPL-2.1"
        } else {
            "LGPL-3.0"
        };
    }
    if start("gnu general public license") {
        return if start("version 2") {
            "GPL-2.0"
        } else {
            "GPL-3.0"
        };
    }
    if start("mozilla public license") && has("2.0") {
        return "MPL-2.0";
    }
    if has("apache license") && has("version 2.0") && has("terms and conditions for use") {
        return "Apache-2.0";
    }
    if has("permission is hereby granted, free of charge")
        && has("the software is provided \"as is\"")
    {
        return if has("the above copyright notice and this permission notice") {
            "MIT"
        } else {
            "MIT-0"
        };
    }
    if has("redistribution and use in source and binary forms") {
        return if has("neither the name") {
            "BSD-3-Clause"
        } else {
            "BSD-2-Clause"
        };
    }
    if has("permission to use, copy, modify, and/or distribute this software for any purpose") {
        return if has("provided that the above copyright notice") {
            "ISC"
        } else {
            "0BSD"
        };
    }
    if has("this is free and unencumbered software released into the public domain") {
        return "Unlicense";
    }
    if has("boost software license") {
        return "BSL-1.0";
    }
    if has("sil open font license") && has("1.1") {
        return "OFL-1.1";
    }
    if has("altered source versions must be plainly marked as such") {
        return "Zlib";
    }
    if has("cc0 1.0") {
        return "CC0-1.0";
    }
    // Longest names first: each shorter one is part of a longer one.
    for (name, id) in [
        (
            "attribution-noncommercial-sharealike 4.0",
            "CC-BY-NC-SA-4.0",
        ),
        (
            "attribution-noncommercial-noderivatives 4.0",
            "CC-BY-NC-ND-4.0",
        ),
        ("attribution-noncommercial 4.0", "CC-BY-NC-4.0"),
        ("attribution-sharealike 4.0", "CC-BY-SA-4.0"),
        ("attribution-noderivatives 4.0", "CC-BY-ND-4.0"),
        ("attribution 4.0", "CC-BY-4.0"),
    ] {
        if has(name) {
            return id;
        }
    }
    if has("all rights reserved") && !has("permission is") && !has("redistribution") {
        return "all-rights-reserved";
    }
    "unknown"
}

/// Why a person should look at this licence before the files ship in a
/// closed product, or `None` when it only asks for credit.
pub fn concern(license: Option<&License>) -> Option<String> {
    let Some(l) = license else {
        return Some(
            "no licence found: without one, nobody but the author may use it. Ask them, or leave it out".into(),
        );
    };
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

fn is_license_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let stem = n.split('.').next().unwrap_or("");
    ["license", "licence", "copying", "unlicense", "ofl"]
        .iter()
        .any(|k| stem == *k || stem.starts_with(&format!("{k}-")))
}

/// Licence files that apply to `path`: those in the nearest folder, going
/// up from it, that has any.
fn license_files<'a>(all: &'a [TreeFile], path: &str) -> Vec<&'a TreeFile> {
    let mut dir = path;
    loop {
        let here: Vec<&TreeFile> = all
            .iter()
            .filter(|f| {
                let (d, n) = f.path.rsplit_once('/').unwrap_or(("", &f.path));
                d == dir && is_license_name(n) && matches!(f.mode, 0o100644 | 0o100755)
            })
            .collect();
        if !here.is_empty() || dir.is_empty() {
            return here;
        }
        dir = dir.rsplit_once('/').map_or("", |(d, _)| d);
    }
}

fn read_license(dir: &Path, files: &[&TreeFile]) -> Result<Option<License>> {
    let ids: Vec<String> = files.iter().map(|f| f.id.clone()).collect();
    let (mut names, mut spdx, mut text) = (vec![], vec![], String::new());
    fetch::contents(dir, &ids, |i, data| {
        let t = crate::web::clean_text(&String::from_utf8_lossy(
            &data[..data.len().min(MAX_LICENSE)],
        ));
        let id = recognise(&t);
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
    text.truncate(text.floor_char_boundary(MAX_LICENSE));
    // Two licence files (`LICENSE-MIT`, `LICENSE-APACHE`) are a choice.
    if spdx.len() > 1 {
        spdx.retain(|s| *s != "unknown");
    }
    Ok(Some(License {
        spdx: spdx.join(" OR "),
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
        skipped: vec![],
        warnings: vec![],
        single,
        path: w.path.into(),
    };
    let mut take: Vec<(&TreeFile, String)> = Vec::new();
    let never = crate::policy::Policy::parse("public **\n").expect("a valid rule");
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
        let name = rel.rsplit('/').next().unwrap_or("");
        let why = match f.mode {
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
        .or_else(|| {
            name.to_ascii_lowercase()
                .starts_with(".sc-")
                .then(|| "it would set rules for this repository".into())
        })
        .or_else(|| {
            (name == RECORD || name.ends_with(&format!(".{RECORD}")))
                .then(|| "a record of someone else's import".into())
        })
        .or_else(|| {
            (never.classify(&rel) == crate::policy::Class::Never)
                .then(|| "a kind of file SourceControl never stores (keys, .env)".into())
        })
        .or_else(|| {
            (!w.opts.control_files && is_control(&rel)).then(|| {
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
                v.skipped[0].path, v.skipped[0].why
            )
        }));
    }
    check_checkout_paths("the import", take.iter().map(|(_, r)| r), true)
        .map_err(|e| refused(e.to_string()))?;
    let licences = license_files(&all, if single { parent(w.path) } else { w.path });
    let ids: Vec<String> = take
        .iter()
        .map(|(f, _)| f.id.clone())
        .chain(licences.iter().map(|f| f.id.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    hub.fetch_files(dir, w.repo, &ids, w.signed_in, max)?;
    v.license = read_license(dir, &licences)?;
    let mut bytes = 0u64;
    let mut pointers: Vec<(String, Pointer)> = Vec::new();
    let take_ids: Vec<String> = take.iter().map(|(f, _)| f.id.clone()).collect();
    fetch::contents(dir, &take_ids, |i, data| {
        bytes += data.len() as u64;
        if bytes > max {
            return Err(refused(format!(
                "it is larger than the limit of {} MB; raise it with --max-mb, or bring in less",
                max >> 20
            )));
        }
        let rel = &take[i].1;
        if let Some(p) = Pointer::parse(&data) {
            pointers.push((rel.clone(), p));
        } else if has_bidi(&data) {
            v.warnings.push(format!(
                "{rel} holds characters that change the direction text is shown in, which can make code read differently from what it does"
            ));
        }
        v.files.insert(rel.clone(), data);
        Ok(())
    })?;
    if !pointers.is_empty() {
        let total: u64 = pointers.iter().map(|(_, p)| p.size).sum();
        if bytes.saturating_add(total) > max {
            return Err(refused(format!(
                "its large files (Git LFS) come to {} MB, over the limit of {} MB; raise it with --max-mb",
                total >> 20,
                max >> 20
            )));
        }
        hub.fetch_lfs(w.repo, w.signed_in, &pointers, |rel, data| {
            v.files.insert(rel.to_string(), data);
        })?;
    }
    Ok(v)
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
                        // GitHub keeps them on its own hosts and on Amazon's
                        // storage.
                        let ok = ["github.com", "amazonaws.com", "githubusercontent.com"]
                            .iter()
                            .any(|h| {
                                u.host == *h
                                    || u.host.strip_suffix(h).is_some_and(|r| r.ends_with('.'))
                            });
                        if ok {
                            Ok(())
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
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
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

fn page(repo: &str, commit: &str, path: &str, single: bool) -> String {
    let kind = if single { "blob" } else { "tree" };
    if path.is_empty() {
        format!("https://github.com/{repo}/tree/{commit}")
    } else {
        format!("https://github.com/{repo}/{kind}/{commit}/{path}")
    }
}

fn save_record(root: &Path, record: &str, o: &Origin) -> Result<()> {
    let mut raw = serde_json::to_vec_pretty(o).map_err(io::Error::other)?;
    raw.push(b'\n');
    write(root, record, &raw)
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
        include: opts.include.clone(),
        exclude: opts.exclude.clone(),
        control_files: opts.control_files,
        files: v.files.iter().map(|(k, d)| (k.clone(), hash(d))).collect(),
        skipped: v.skipped.clone(),
    };
    let mut warnings = v.warnings.clone();
    if !refs.public {
        warnings.push(format!(
            "{} is a private repository: check who may see its files here before you publish them",
            spec.repo
        ));
    }
    place_files(root, &place, &v.files, &origin, opts, warnings)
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
        warnings,
        bytes: files.values().map(|d| d.len() as u64).sum(),
        dry_run: opts.dry_run,
        ..Got::default()
    };
    if let Some(old) = read_here(root, &place.record)?
        && !opts.force
    {
        let from = serde_json::from_slice::<Origin>(&old)
            .map(|o| o.url)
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
    let mut in_the_way = Vec::new();
    for (rel, data) in files {
        let p = place.file(rel);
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
    if !opts.dry_run {
        let new: BTreeSet<&String> = got.written.iter().collect();
        for (rel, data) in files {
            let p = place.file(rel);
            if new.contains(&p) {
                write(root, &p, data)?;
            }
        }
        save_record(root, &place.record, origin)?;
    }
    Ok(got)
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
    if file.to_ascii_lowercase().starts_with(".sc-")
        || file.ends_with(RECORD)
        || is_control(&full)
        || crate::policy::Policy::parse("public **\n")
            .expect("a valid rule")
            .classify(&full)
            == crate::policy::Class::Never
    {
        return Err(refused(format!(
            "{file} is a kind of file that is not brought in from the web: it would set rules, steer agents or hold keys"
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
        url: asked.to_string(),
        fetched: crate::repo::utc_time(now()),
        license: license.map(|l| License {
            spdx: l.into(),
            file: String::new(),
            text: String::new(),
        }),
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

/// Every import, with what changed since.
pub fn list(root: &Path) -> Result<Vec<Found>> {
    records(root)?
        .into_iter()
        .map(|record| {
            let origin = load_record(root, &record)?;
            let dir = parent(&record).to_string();
            let (mut edited, mut missing) = (vec![], vec![]);
            for (rel, h) in &origin.files {
                let p = if dir.is_empty() {
                    rel.clone()
                } else {
                    format!("{dir}/{rel}")
                };
                match read_here(root, &p)? {
                    None => missing.push(p),
                    Some(d) if hash(&d) != *h => edited.push(p),
                    _ => {}
                }
            }
            Ok(Found {
                concern: concern(origin.license.as_ref()),
                record,
                origin,
                edited,
                missing,
            })
        })
        .collect()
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
    // The version it came from: the common ground of the merge. Only
    // believed where it matches the hashes in the record.
    let old = match want(&o.commit) {
        Ok(v) => v.files,
        Err(GithubError::Access(e)) => return Err(e.into()),
        Err(_) => BTreeMap::new(),
    };
    let mut got = Got {
        url: page(&o.repo, &commit, &o.path, new.single),
        commit: commit.clone(),
        record: record.into(),
        skipped: new.skipped.clone(),
        warnings: new.warnings.clone(),
        license: new.license.as_ref().map(|l| l.spdx.clone()),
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
    }
    let mut writes: Vec<(String, Vec<u8>)> = Vec::new();
    for (rel, theirs) in &new.files {
        let p = place.file(rel);
        let ours = read_here(root, &p)?;
        let known = o.files.get(rel);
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
            Some(ours) if ours == *theirs => got.unchanged += 1,
            Some(ours) if known == Some(&hash(&ours)) => {
                got.written.push(p.clone());
                writes.push((p, theirs.clone()));
            }
            // Edited here, unchanged there.
            Some(_) if known == Some(&hash(theirs)) => got.unchanged += 1,
            Some(ours) => {
                let base = old.get(rel).filter(|b| known == Some(&hash(b)));
                let texts = (
                    base.map_or(Some(""), |b| std::str::from_utf8(b).ok()),
                    std::str::from_utf8(&ours).ok(),
                    std::str::from_utf8(theirs).ok(),
                );
                if let (Some(b), Some(m), Some(t)) = texts
                    && !ours.contains(&0)
                    && !theirs.contains(&0)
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
                    // Not text: yours stays, theirs is put beside it.
                    got.conflicts.push(p.clone());
                    writes.push((format!("{p}.theirs"), theirs.clone()));
                }
            }
        }
    }
    let mut gone = Vec::new();
    for (rel, h) in &o.files {
        if new.files.contains_key(rel) {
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
    if opts.dry_run {
        return Ok(got);
    }
    for (p, d) in &writes {
        write(root, p, d)?;
    }
    for p in &gone {
        fs::remove_file(inside(root, p)?)?;
    }
    save_record(
        root,
        record,
        &Origin {
            reference,
            commit,
            url: got.url.clone(),
            fetched: crate::repo::utc_time(now()),
            license: new.license,
            files: new
                .files
                .iter()
                .map(|(k, d)| (k.clone(), hash(d)))
                .collect(),
            skipped: new.skipped,
            ..o
        },
    )?;
    Ok(got)
}

/// The credits a product owes: each import, where it came from and its
/// licence text, as Markdown.
pub fn credits(found: &[Found]) -> String {
    let mut s = String::from("# Third-party credits\n\nMade by `sc origins credits`.\n");
    for f in found {
        let o = &f.origin;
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
}
