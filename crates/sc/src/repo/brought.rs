//! No branch takes in a public file with a secret, whoever committed it.
//!
//! A commit refuses one ([`Repo::commit`]), by what the `sc` that made it
//! knew of. An older one, or a client that skips the check, commits what this
//! one would not. So where a branch moves to commits made elsewhere (a push,
//! a landing, a pull into the shared repository, a merge that only moves the
//! branch), the files they bring are scanned like those of a new commit:
//!
//! - of every commit that no branch of the receiving side has, all it adds or
//!   changes: what a later commit takes out again stays in the history;
//! - of the commit the branch moves to, what differs from where it was, also
//!   when another branch has it. That is what a merge commit scans.
//!
//! What a branch has already is not looked at: a scanner that learns
//! something new stops nobody's work (`sc leaks` looks through the history).

use super::*;

/// Where a file with the contents asked about is: its path, and the commit.
type At = (String, String);

/// Where in a file something looks like a secret: line and column. What
/// starts there may look like more than one kind.
type Place = (usize, usize);

/// What a person lets through ([`Repo::allow_secrets`]): one place in one
/// version (`blob`) of a file.
type Named = BTreeMap<(String, Place), String>;

impl Repo {
    /// Refuses to move `branch` of `to` from `old` to `tip` when that brings a
    /// public file with a secret. `self` has the objects: the sending side,
    /// so that nothing of it is copied first, or `to` itself. `refs` are the
    /// branches of `to`.
    pub(super) fn check_brought(
        &self,
        to: &Repo,
        refs: &Refs,
        branch: &str,
        old: Option<&str>,
        tip: &str,
    ) -> Result<()> {
        // By contents: every commit that adds them somewhere, oldest first.
        let mut files: BTreeMap<String, Vec<At>> = BTreeMap::new();
        for id in self.maybe_new(to, refs, branch, tip)? {
            let c = self.read_commit(&id)?;
            let mut before = Vec::new();
            for p in &c.parents {
                before.push(self.read_commit(p)?.tree);
            }
            let mut new = Vec::new();
            self.new_files(&c.tree, &before, "", 0, &mut new)?;
            for (path, blob) in new {
                files.entry(blob).or_default().push((path, id.clone()));
            }
        }
        let now = self.public_snapshot(tip, &self.read_commit(tip)?)?;
        if let Some(old) = old {
            let had = self.public_snapshot(old, &self.read_commit(old)?)?;
            for e in now.values() {
                files.entry(e.key.clone()).or_default();
            }
            for e in had.values() {
                files.remove(&e.key);
            }
        }
        let named = self.named_secrets()?;
        let mut used = HashSet::new();
        let mut cleared = Vec::new();
        let mut found = Vec::new();
        for (blob, added, secrets) in self.with_secrets(to, files)? {
            let at_tip = now.iter().find(|(_, e)| e.key == blob).map(|(p, _)| p);
            let at = match at_tip {
                // It is on another branch there, or new in any case.
                Some(p) if old.is_some() => Some((p.clone(), tip.to_string())),
                _ => match (self.added_by(to, refs, &blob, &added)?, at_tip) {
                    (Some(_), Some(p)) => Some((p.clone(), tip.to_string())),
                    (at, _) => at,
                },
            };
            let Some((path, id)) = at else { continue };
            for (place, kinds) in secrets.at {
                let name = format!("{}:{path}:{}:{}", &id[..12], place.0, place.1);
                let one = Found {
                    gone: at_tip.is_none(),
                    name: Some(name.clone()),
                    text: format!("{name} ({kinds})"),
                };
                let key = (blob.clone(), place);
                if named.contains_key(&key) {
                    to.let_in(format!("{} (contents {})", one.text, &blob[..12]));
                    used.insert(key);
                } else {
                    found.push(one);
                }
            }
            if secrets.more > 0 {
                found.push(Found {
                    gone: at_tip.is_none(),
                    name: None,
                    text: format!("{} more in {}:{path}", secrets.more, &id[..12]),
                });
            }
            cleared.push(blob);
        }
        if let Some((_, n)) = named.iter().find(|(k, _)| !used.contains(*k)) {
            return Err(RepoError::Usage(format!(
                "--allow-secret {n}: {branch} is not refused for this, so there is nothing to allow"
            )));
        }
        refuse(branch, found, true, to.served)?;
        // With all of it let in: `to` asks next, and not about this again.
        for blob in cleared {
            self.is_clean(to, &blob);
        }
        // All that `tip` holds was looked at, or is on a branch there.
        self.is_clean(to, tip);
        Ok(())
    }

    /// The commits below `tip` that may be on no branch of `to`, oldest
    /// first. Not told from every branch: there can be thousands. One that is
    /// there after all costs a scan, and is looked up before it counts.
    fn maybe_new(&self, to: &Repo, refs: &Refs, branch: &str, tip: &str) -> Result<Vec<String>> {
        if self.clean.lock().expect("clean lock").contains(tip)
            || refs.branches.values().any(|t| t == tip)
        {
            return Ok(vec![]);
        }
        let there = [branch, refs.head.as_str()];
        let there: Vec<&String> = (there.iter())
            .filter_map(|b| refs.branches.get(*b))
            .collect();
        self.new_to(to, &there, tip)
    }

    /// The commits below `tip` that none of these commits of `to` has, oldest
    /// first.
    pub(super) fn new_to(&self, to: &Repo, there: &[&String], tip: &str) -> Result<Vec<String>> {
        let mut near: Vec<String> = (there.iter())
            .filter(|t| self.has_object(t))
            .map(|t| t.to_string())
            .collect();
        if near.len() < there.len() {
            // This side is behind: it does not have what is newest there. So
            // from the first commits on that the other side does have. (One
            // may lie there and be on no branch, left by a push that failed.)
            let mut seen = HashSet::new();
            let mut look = vec![tip.to_string()];
            while let Some(id) = look.pop() {
                if !seen.insert(id.clone()) {
                    continue;
                }
                if to.has_object(&id) && to.is_on(there.iter().copied(), &id)? {
                    near.push(id);
                } else {
                    look.extend(self.read_commit(&id)?.parents);
                }
            }
        }
        let near: Vec<&str> = near.iter().map(String::as_str).collect();
        let mut new = Vec::new();
        for id in self.range_from(&near, tip)? {
            new.push((self.generation(&id)?, id));
        }
        new.sort();
        Ok(new.into_iter().map(|n| n.1).collect())
    }

    /// Whether one of these branches holds `id`. A "no" may be wrong.
    fn is_on<'a>(&self, tips: impl Iterator<Item = &'a String>, id: &str) -> Result<bool> {
        for t in tips {
            if self.is_ancestor_unconfirmed(id, t)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The first commit new to `to` that brought `blob` into the history, of
    /// those that added it somewhere: not one that only moved it. (That it
    /// moved in a new commit says nothing: another new one may have added
    /// it.)
    fn added_by(&self, to: &Repo, refs: &Refs, blob: &str, added: &[At]) -> Result<Option<At>> {
        'next: for (path, id) in added {
            for p in self.read_commit(id)?.parents {
                let s = self.public_snapshot(&p, &self.read_commit(&p)?)?;
                if s.values().any(|e| e.key == blob) {
                    continue 'next;
                }
            }
            // Before it refuses, to be exact: a damaged `commit-graph` takes
            // old commits for new ones.
            if to.has_object(id) {
                for tip in refs.branches.values() {
                    if to.is_ancestor(id, tip)? {
                        continue 'next;
                    }
                }
            }
            return Ok(Some((path.clone(), id.clone())));
        }
        Ok(None)
    }

    // ---- what a person lets in ----

    /// A person says that these may go to the shared repository, though they
    /// look like secrets (`sc push --allow-secret`). Each is one place in one
    /// version of one file, `COMMIT:PATH:LINE:COLUMN`, as the refusal names
    /// it: a yes to one false alarm says nothing of what stands beside it. No
    /// path holds a `:`. An agent cannot.
    pub fn allow_secrets(&mut self, names: Vec<String>) {
        self.secrets_ok = names;
    }

    /// Whether `by` may use [`Repo::allow_secrets`]. The journal keeps who it
    /// was, so there has to be a name.
    pub(super) fn may_allow_secrets(&self, by: &By) -> Result<()> {
        if self.secrets_ok.is_empty() {
            return Ok(());
        }
        if by.agent.is_some() {
            return Err(RepoError::Governance(
                "an agent cannot allow what looks like a secret (--allow-secret), nor can what an agent or a check started; a person runs this push".into(),
            ));
        }
        if by.person.as_ref().is_none_or(|p| p.trim().is_empty()) {
            return Err(RepoError::Usage(
                "--allow-secret: the journal keeps who allowed it. Say who you are with --person or SC_PERSON".into(),
            ));
        }
        Ok(())
    }

    fn named_secrets(&self) -> Result<Named> {
        let mut out = BTreeMap::new();
        for name in &self.secrets_ok {
            let parts = name.split_once(':').and_then(|(id, rest)| {
                let (rest, column) = rest.rsplit_once(':')?;
                let (path, line) = rest.rsplit_once(':')?;
                Some((id, path, (line.parse().ok()?, column.parse().ok()?)))
            });
            let Some((id, path, place)) = parts else {
                return Err(RepoError::Usage(format!(
                    "--allow-secret {name}: name one place as the refusal does, COMMIT:PATH:LINE:COLUMN"
                )));
            };
            let short = id;
            let id = self.resolve(id)?;
            // A branch moves, and another client can name one like a commit.
            if short.len() < 12 || !id.starts_with(short) {
                return Err(RepoError::Usage(format!(
                    "--allow-secret {name}: {short} is not the id of a commit as the refusal gives it"
                )));
            }
            let files = self.public_snapshot(&id, &self.read_commit(&id)?)?;
            let blob = files.get(path).ok_or_else(|| {
                RepoError::Usage(format!(
                    "--allow-secret {name}: there is no such public file in that commit"
                ))
            })?;
            out.insert((blob.key.clone(), place), name.clone());
        }
        Ok(out)
    }

    /// Notes for the journal of this repository what a person let in.
    fn let_in(&self, what: String) {
        self.let_in.lock().expect("let in").push(what);
    }

    /// What [`Repo::allow_secrets`] was used for.
    pub fn secrets_let_in(&self) -> Vec<String> {
        self.let_in.lock().expect("let in").clone()
    }

    fn is_clean(&self, to: &Repo, id: &str) {
        for r in [self, to] {
            r.clean.lock().expect("clean lock").insert(id.into());
        }
    }

    /// [`Repo::check_brought`] for files that go beside those of `had`: what
    /// a merge without a new commit brings, or the shared repository's own
    /// merge. All of it is on a branch here already.
    pub(super) fn check_files_brought<'a>(
        &self,
        branch: &str,
        had: &Snapshot,
        files: impl IntoIterator<Item = (&'a String, &'a String)>,
    ) -> Result<()> {
        let old: HashSet<&str> = had.values().map(|e| e.key.as_str()).collect();
        let new = files
            .into_iter()
            .filter(|(_, blob)| !old.contains(blob.as_str()))
            .map(|(p, blob)| (blob.clone(), p.clone()))
            .collect();
        let mut found = Vec::new();
        for (_, path, secrets) in self.with_secrets(self, new)? {
            for ((line, column), kinds) in secrets.at {
                found.push(Found {
                    gone: false,
                    name: None,
                    text: format!("{path}:{line}:{column} ({kinds})"),
                });
            }
        }
        refuse(branch, found, false, self.served)
    }

    /// The files of `tree` that none of `before` has under the same name with
    /// the same contents. Folders that did not change are not read.
    fn new_files(
        &self,
        tree: &str,
        before: &[String],
        at: &str,
        depth: usize,
        out: &mut Vec<(String, String)>,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(RepoError::Corrupt(format!(
                "tree {tree}: nested too deeply"
            )));
        }
        if before.iter().any(|b| b == tree) {
            return Ok(());
        }
        let node = self.read_tree_node(tree)?;
        let mut was = Vec::new();
        for b in before {
            was.push(self.read_tree_node(b)?);
        }
        for (name, blob) in &node.files {
            if !was.iter().any(|w| w.files.get(name) == Some(blob)) {
                out.push((format!("{at}{name}"), blob.clone()));
            }
        }
        for (name, sub) in &node.dirs {
            let was: Vec<String> = was
                .iter()
                .filter_map(|w| w.dirs.get(name).cloned())
                .collect();
            self.new_files(sub, &was, &format!("{at}{name}/"), depth + 1, out)?;
        }
        Ok(())
    }

    /// Which of these contents a commit would refuse, and for what. What was looked at once
    /// in this process is not read again, by `to` neither: the two sides of a
    /// push ask one after the other.
    fn with_secrets<T: Sync>(
        &self,
        to: &Repo,
        files: BTreeMap<String, T>,
    ) -> Result<Vec<(String, T, Secrets)>> {
        let todo: Vec<(String, T)> = {
            let clean = self.clean.lock().expect("clean lock");
            (files.into_iter())
                .filter(|f| !clean.contains(&f.0))
                .collect()
        };
        let hits = try_par_map(&todo, 2, |(blob, _)| {
            self.go_on()?;
            Ok(Secrets::of(&self.scan_blob(blob)?))
        })?;
        let mut found = Vec::new();
        for ((blob, t), secrets) in todo.into_iter().zip(hits) {
            match secrets.at.is_empty() {
                true => self.is_clean(to, &blob),
                false => found.push((blob, t, secrets)),
            }
        }
        Ok(found)
    }

    /// An error once whoever wanted this has gone.
    pub(super) fn go_on(&self) -> Result<()> {
        match &self.stop {
            Some(s) if s.load(std::sync::atomic::Ordering::SeqCst) => Err(RepoError::Io(
                io::Error::new(io::ErrorKind::Interrupted, "stopped while it was checked"),
            )),
            _ => Ok(()),
        }
    }

    /// Scans a stored public file. Read piece by piece; what was found counts
    /// only because the whole of it matched its id.
    pub(super) fn scan_blob(&self, blob: &str) -> Result<crate::scan::ScanResult> {
        let mut scanner = crate::scan::Scanner::new(crate::scan::cores());
        self.stream_blob(blob, |b| {
            scanner.feed(b);
            Ok(())
        })?;
        Ok(scanner.finish())
    }
}

pub(super) fn blocks(f: &crate::scan::Finding) -> bool {
    f.severity == crate::scan::Severity::Block
}

/// What a commit would refuse one file for.
struct Secrets {
    /// Where, and what kinds it looks like.
    at: BTreeMap<Place, String>,
    /// How many more there were than a scan keeps.
    more: usize,
}

impl Secrets {
    fn of(r: &crate::scan::ScanResult) -> Secrets {
        let mut at: BTreeMap<Place, String> = BTreeMap::new();
        for f in r.findings.iter().filter(|f| blocks(f)) {
            let kinds = at.entry((f.line, f.column)).or_default();
            if !kinds.is_empty() {
                kinds.push_str(", ");
            }
            kinds.push_str(f.kind);
        }
        Secrets {
            at,
            more: r.more.block,
        }
    }
}

/// One thing a branch is refused for.
struct Found {
    /// Not in the newest version any more.
    gone: bool,
    /// What `--allow-secret` takes for it.
    name: Option<String>,
    /// As the message says it: where, and what kind. Never the secret.
    text: String,
}

fn refuse(branch: &str, found: Vec<Found>, push: bool, served: bool) -> Result<()> {
    if found.is_empty() {
        return Ok(());
    }
    let past = match found.iter().any(|f| f.gone) {
        true => {
            ". One that a later commit took out stays in the history: make those commits again without it"
        }
        false => "",
    };
    let first = found.iter().find_map(|f| f.name.as_deref());
    let all_the_same = match first.filter(|_| push) {
        Some(name) => format!(
            ". If one is none, a person can send it all the same: `sc push --allow-secret {}`, once for each",
            for_the_shell(name, cfg!(windows))
        ),
        None => String::new(),
    };
    let all_the_same = match served {
        true => {
            ". A host lets none through, whoever sends it: if one is no secret, write it so that it does not look like one".into()
        }
        false => all_the_same,
    };
    let text: Vec<String> = found.into_iter().map(|f| f.text).collect();
    Err(RepoError::Secrets(format!(
        "{branch} does not take this: {} place(s) in public files look like a secret: {}. Move the secret to `sc vault put`, or make the file private in .sc-visibility{past}{all_the_same}",
        text.len(),
        all_of(&text),
    )))
}

/// `name`, to be pasted into a command: a path can hold what a shell runs.
/// On Windows no quotes work in both of its shells for every path, so where
/// those they share do not do, it says what to put there.
fn for_the_shell(name: &str, windows: bool) -> String {
    let plain = |c: char| c.is_alphanumeric() || "_-./:+,@=".contains(c);
    if name.chars().all(plain) {
        name.into()
    } else if !windows {
        format!("'{}'", name.replace('\'', "'\\''"))
    } else if name.chars().all(|c| plain(c) || " ()[]{}&'#;~".contains(c)) {
        format!("\"{name}\"")
    } else {
        "COMMIT:PATH:LINE:COLUMN".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_in_a_command_is_only_a_path() {
        let bad = "ab12:a $(touch X)'s.rs:1:2";
        assert_eq!(
            for_the_shell("ab12:src/s.rs:1:2", true),
            "ab12:src/s.rs:1:2"
        );
        assert_eq!(
            for_the_shell(bad, false),
            r"'ab12:a $(touch X)'\''s.rs:1:2'"
        );
        assert_eq!(for_the_shell("a b & c", true), "\"a b & c\"");
        for c in ["$", "%", "`", "\"", "!", "\u{201d}"] {
            let said = for_the_shell(&format!("a {c}"), true);
            assert_eq!(said, "COMMIT:PATH:LINE:COLUMN", "{c}");
        }
    }

    /// A clone in which others landed since: only its own commit is new, not
    /// the history that both have. Reading that cost a second and more.
    #[test]
    fn a_side_that_is_behind_does_not_look_through_the_history() {
        let d = tempfile::tempdir().unwrap();
        let at = |n: &str| d.path().join(n);
        let by = By {
            person: Some("ann".into()),
            ..Default::default()
        };
        let commit = |r: &Repo, name: &str| {
            fs::write(r.root.join(name), name).unwrap();
            let opts = CommitOpts {
                message: name.into(),
                by: by.clone(),
                ..Default::default()
            };
            r.commit(&opts, None).unwrap().id
        };
        fs::create_dir(at("w")).unwrap();
        let w = Repo::init(&at("w")).unwrap();
        fs::write(w.root.join(policy::POLICY_FILE), "public **\n").unwrap();
        for i in 0..12 {
            commit(&w, &format!("f{i}"));
        }
        Repo::init_bare(&at("hub"), None).unwrap();
        w.push(&at("hub"), "main", &by, None, None).unwrap();
        let (c, _) = Repo::clone_from(&at("hub"), &at("c"), &by, None, None).unwrap();
        // Others land.
        commit(&w, "theirs");
        w.push(&at("hub"), "main", &by, None, None).unwrap();
        let hub = Repo::open(&at("hub")).unwrap();
        let refs = hub.read_refs().unwrap();
        // On a new branch, on two steps of it, and on a `main` of one's own.
        c.switch("b1", None, true, &by).unwrap();
        let one = commit(&c, "mine");
        let two = commit(&c, "mine too");
        let new = |b: &str, tip: &str| c.maybe_new(&hub, &refs, b, tip).unwrap();
        assert_eq!(new("b1", &one), std::slice::from_ref(&one));
        assert_eq!(new("b1", &two), [one.clone(), two.clone()]);
        assert_eq!(new("main", &two), [one, two]);
        // To a repository with nothing in it, all of it is.
        Repo::init_bare(&at("empty"), None).unwrap();
        let empty = Repo::open(&at("empty")).unwrap();
        let none = empty.read_refs().unwrap();
        let tip = c.branches().unwrap()["main"].clone();
        assert_eq!(c.maybe_new(&empty, &none, "main", &tip).unwrap().len(), 12);
    }
}
