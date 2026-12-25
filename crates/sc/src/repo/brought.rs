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

use super::answered::{self, Alike, Secrets, Spot, Text, Told};
use super::*;
use std::cell::RefCell;
use std::collections::hash_map::Entry::{Occupied as Known, Vacant};

/// Where a file with the contents asked about is: its path, and the commit.
type At = (String, String);

/// What a person lets through ([`Repo::allow_secrets`]), and whether each was
/// named by itself.
type Named = BTreeMap<Spot, (String, bool)>;

fn spot_key((blob, (line, column)): &Spot) -> String {
    format!("{blob}:{line}:{column}")
}

impl Repo {
    /// Refuses to move `branch` of `to` from `old` to `tip` when that brings a
    /// public file with a secret, or one that the rules call private
    /// ([`Repo::check_readable`]). `self` has the objects: the sending side,
    /// so that nothing of it is copied first, or `to` itself. `refs` are the
    /// branches of `to`.
    pub(super) fn check_brought(
        &self,
        to: &Repo,
        refs: &Refs,
        branch: &str,
        old: Option<&str>,
        tip: &str,
        by: &By,
    ) -> Result<()> {
        let new = self.maybe_new(to, refs, branch, tip)?;
        self.check_readable(to, refs, branch, old, tip, &new, by)?;
        self.check_kept(to, refs, &new)?;
        // By contents: every commit that adds them somewhere, oldest first.
        let mut files: BTreeMap<String, Vec<At>> = BTreeMap::new();
        for id in new {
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
        let list = &self.let_through.list;
        let mut told = Told::default();
        let mut used = HashSet::new();
        let mut cleared = Vec::new();
        let mut found = Vec::new();
        let secret = self.with_secrets(to, files)?;
        let answered = match secret.is_empty() {
            true => HashSet::new(),
            // Of the side that takes it, and of no other.
            false => to.answered()?,
        };
        for (blob, added, secrets) in secret {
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
            // What stands there matters only to a list that compares some.
            let text = match list.iter().any(|l| l.same_as.is_some()) {
                true => self.get_object("blob", &blob).ok().map(Text::new),
                false => None,
            };
            for (place, kinds) in secrets.at {
                let key = (blob.clone(), place);
                if !list.is_empty() {
                    let says = text.as_ref().and_then(|t| t.at(place, &kinds));
                    told.is(spot_key(&key), &kinds, &blob, says);
                }
                if answered.contains(&key) {
                    continue;
                }
                let name = format!("{}:{path}:{}:{}", &id[..12], place.0, place.1);
                if named.contains_key(&key) {
                    to.let_in(answered::noted(&name, &kinds, &blob));
                    used.insert(key);
                } else {
                    found.push(Found {
                        gone: at_tip.is_none(),
                        text: format!("{name} ({kinds})"),
                        blob: blob.clone(),
                        looks: LooksSecret {
                            // The whole id, for a list.
                            name: answered::can_name(&path)
                                .then(|| format!("{id}{}", &name[answered::SHORT..])),
                            what: kinds,
                            commit: Some(id.clone()),
                            path: path.clone(),
                            line: place.0,
                            column: place.1,
                            same_as: None,
                            contents: Some(blob.clone()),
                        },
                    });
                }
            }
            if secrets.more > 0 {
                found.push(Found {
                    gone: at_tip.is_none(),
                    text: format!("{} more in {}:{path}", secrets.more, &id[..12]),
                    blob: blob.clone(),
                    looks: LooksSecret {
                        name: None,
                        what: format!("{} more", secrets.more),
                        commit: Some(id.clone()),
                        path: path.clone(),
                        line: 0,
                        column: 0,
                        same_as: None,
                        contents: None,
                    },
                });
            }
            cleared.push(blob);
        }
        let trees = RefCell::default();
        told.check(list, |n| Ok(self.spot_of(&trees, n)?.map(|k| spot_key(&k))))?;
        let unused = |(k, n): &(&Spot, &(String, bool))| n.1 && !used.contains(*k);
        if let Some((_, (n, _))) = named.iter().find(unused) {
            return Err(RepoError::Usage(format!(
                "--allow-secret {n}: {branch} is not refused for this, so there is nothing to allow"
            )));
        }
        self.refuse(branch, found, true, to.served)?;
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
    pub(super) fn maybe_new(
        &self,
        to: &Repo,
        refs: &Refs,
        branch: &str,
        tip: &str,
    ) -> Result<Vec<String>> {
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
        for id in self.range_from(&near, &[tip])? {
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
                let tips: Vec<&str> = refs.branches.values().map(String::as_str).collect();
                if to.is_on_any(&tips, id)? {
                    continue 'next;
                }
            }
            return Ok(Some((path.clone(), id.clone())));
        }
        Ok(None)
    }

    /// The versions of files that the names a person gave are about.
    fn named_secrets(&self) -> Result<Named> {
        let mut out = BTreeMap::new();
        // A list names many places of a few commits.
        let mut commits: HashMap<(&str, bool), Option<String>> = HashMap::new();
        for each in self.let_through.each() {
            let (name, short, path, place, one) = each?;
            let no = |why: &str| match one {
                true => Err(RepoError::Usage(format!("--allow-secret {name}: {why}"))),
                // Of a commit that is not there any more.
                false => Ok(()),
            };
            // Of a list the whole id: see `SHORT`.
            let of = commits.entry((short, one));
            let tree = match of {
                Known(t) => t.into_mut(),
                Vacant(t) => {
                    // A branch moves, and another client can name one like a
                    // commit.
                    let long = one && short.len() >= answered::SHORT;
                    let id = match self.resolve(short) {
                        Ok(id) if id == short || long && id.starts_with(short) => Some(id),
                        Err(e) if one => return Err(e),
                        _ => None,
                    };
                    let c = id.map(|id| self.read_commit(&id)).transpose()?;
                    t.insert(c.map(|c| c.tree))
                }
            };
            let Some(tree) = tree else {
                no(&format!(
                    "{short} is not the id of a commit as the refusal gives it"
                ))?;
                continue;
            };
            let Some(blob) = self.file_in(tree, path)? else {
                no("there is no such public file in that commit")?;
                continue;
            };
            let key = (blob, place);
            let given = out.entry(key).or_insert_with(|| (name.to_string(), one));
            given.1 |= one;
        }
        Ok(out)
    }

    /// The place that a line of a list names. `trees`: of commits read before.
    fn spot_of(
        &self,
        trees: &RefCell<HashMap<String, Option<String>>>,
        name: &str,
    ) -> Result<Option<Spot>> {
        let Some((id, path, place)) = answered::split_name(name) else {
            return Ok(None);
        };
        let mut trees = trees.borrow_mut();
        if !trees.contains_key(id) {
            let tree = match self.resolve(id) {
                Ok(whole) if whole == id => Some(self.read_commit(id)?.tree),
                _ => None,
            };
            trees.insert(id.to_string(), tree);
        }
        match &trees[id] {
            Some(tree) => Ok(self.file_in(tree, path)?.map(|blob| (blob, place))),
            None => Ok(None),
        }
    }

    /// The contents of one public file. Not all of them: a list can name many
    /// commits of a large project.
    fn file_in(&self, tree: &str, path: &str) -> Result<Option<String>> {
        let mut tree = tree.to_string();
        let mut names = path.split('/').peekable();
        while let Some(name) = names.next() {
            let mut node = self.read_tree_node(&tree)?;
            if names.peek().is_none() {
                return Ok(node.files.remove(name));
            }
            match node.dirs.remove(name) {
                Some(d) => tree = d,
                None => break,
            }
        }
        Ok(None)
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
        let secret = self.with_secrets(self, new)?;
        let answered = match secret.is_empty() {
            true => HashSet::new(),
            false => {
                let mut all = self.answered()?;
                all.extend(self.answered_there()?);
                all
            }
        };
        for (blob, path, secrets) in secret {
            let one = |text: String, what: String, (line, column)| Found {
                gone: false,
                text,
                blob: blob.clone(),
                looks: LooksSecret {
                    name: None,
                    what,
                    commit: None,
                    path: path.clone(),
                    line,
                    column,
                    same_as: None,
                    contents: None,
                },
            };
            if secrets.more > 0 {
                let what = format!("{} more", secrets.more);
                found.push(one(format!("{what} in {path}"), what, (0, 0)));
            }
            for (place, kinds) in secrets.at {
                if !answered.contains(&(blob.clone(), place)) {
                    let (line, column) = place;
                    let text = format!("{path}:{line}:{column} ({kinds})");
                    found.push(one(text, kinds, place));
                }
            }
        }
        self.refuse(branch, found, false, self.served)
    }

    /// The files of `tree` that none of `before` has under the same name with
    /// the same contents. Folders that did not change are not read.
    pub(super) fn new_files(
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

    /// The files that are not the same in both trees, by path. Folders that
    /// did not change are not read.
    pub(super) fn tree_changes(&self, a: &str, b: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        if self.read_tree_node(a)?.is_flat() != self.read_tree_node(b)?.is_flat() {
            // Whole paths as names on one side, as `sc` wrote them at first.
            let (mut a, b) = (self.read_tree(a)?, self.read_tree(b)?);
            for (p, blob) in b {
                if a.remove(&p) != Some(blob) {
                    out.push(p);
                }
            }
            out.extend(a.into_keys());
            return Ok(out);
        }
        let mut look = vec![(Some(a.to_string()), Some(b.to_string()), String::new(), 0)];
        while let Some((a, b, at, depth)) = look.pop() {
            if a == b {
                continue;
            }
            if depth > MAX_DEPTH {
                return Err(RepoError::Corrupt(format!("tree {b:?}: nested too deeply")));
            }
            let read = |id: Option<String>| match id {
                Some(id) => self.read_tree_node(&id),
                None => Ok(Tree::default()),
            };
            let (mut a, b) = (read(a)?, read(b)?);
            for (name, blob) in b.files {
                if a.files.remove(&name) != Some(blob) {
                    out.push(format!("{at}{name}"));
                }
            }
            out.extend(a.files.into_keys().map(|n| format!("{at}{n}")));
            for (name, sub) in b.dirs {
                let was = a.dirs.remove(&name);
                look.push((was, Some(sub), format!("{at}{name}/"), depth + 1));
            }
            for (name, was) in a.dirs {
                look.push((Some(was), None, format!("{at}{name}/"), depth + 1));
            }
        }
        Ok(out)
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

/// One thing a branch is refused for.
struct Found {
    /// Not in the newest version any more.
    gone: bool,
    /// As the message says it: where, and what kind. Never the secret.
    text: String,
    /// The version of the file it is in.
    blob: String,
    /// As a list for a person has it.
    looks: LooksSecret,
}

impl Repo {
    fn refuse(&self, branch: &str, mut found: Vec<Found>, push: bool, served: bool) -> Result<()> {
        if found.is_empty() {
            return Ok(());
        }
        // Those of one file and version are together: each is read once.
        let mut alike = Alike::default();
        let mut read: Option<(String, Option<Text>)> = None;
        for f in found.iter_mut().filter(|_| push && !served) {
            let Some(name) = &f.looks.name else { continue };
            if read.as_ref().is_none_or(|(b, _)| *b != f.blob) {
                // One too large to read is shown for itself.
                let text = self.get_object("blob", &f.blob).ok().map(Text::new);
                read = Some((f.blob.clone(), text));
            }
            let Some((_, Some(text))) = &read else {
                continue;
            };
            let text = text.at((f.looks.line, f.looks.column), &f.looks.what);
            f.looks.same_as = alike.of(text, name);
        }
        self.say_found(found.iter().map(|f| f.looks.clone()).collect());
        let past = match found.iter().any(|f| f.gone) {
            true => {
                ". One that a later commit took out stays in the history: make those commits again without it"
            }
            false => "",
        };
        let first = found.iter().find(|f| f.looks.name.is_some());
        let first = first.and_then(|f| f.text.rsplit_once(" (")).map(|t| t.0);
        let all_the_same = match first.filter(|_| push) {
            Some(name) => format!(
                ". If one is none, a person can send it all the same: `sc push --allow-secret {}`, once for each. For many, `sc push --list-secrets FILE` writes them all down for a person to look at, and `sc push --allow-secrets-in FILE` says yes to those in it",
                for_the_shell(name, cfg!(windows))
            ),
            None => String::new(),
        };
        let all_the_same = match served {
            true => {
                ". A host lets none through, whoever sends it. If one is none, write it so that it does not look like one, or see docs/host.md for made-up keys that have to stay".into()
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
