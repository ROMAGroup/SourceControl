//! No commit comes in with a readable file where its rules say private.
//!
//! `sc commit` stores every file as the rules beside it say, so in a commit
//! it made, the files everyone can read are the ones those rules call public.
//! A client that skips that can send a readable file under a private path.
//! So where a branch moves to commits made elsewhere, the side that takes
//! them judges as `sc commit` does ([`Policy::classify`]):
//!
//! - each commit that no branch here has, by its own rules, for every file
//!   it adds, changes or moves, and for all its files if it changed the rules;
//! - the commit the branch moves to, for what neither that branch nor the
//!   main line has, also when another branch here has it.
//!
//! What a commit's parent already held in the same way says nothing against
//! the commit: a history that is here stays usable. Encrypted files are not
//! looked at: nobody here can read them, nor their names.
//!
//! Rules that cannot be read here (they are private themselves, are not
//! there, or do not parse) judge nothing. Then the last ones before them that
//! can be read hold, else those of the main line: hiding the rules is no way
//! round them. Only what a person said yes to in such a commit (`exposed`) is
//! let in, by its path. If there are no rules at all, nobody here can tell, and
//! the commit is taken.

use super::*;
use std::sync::Arc;

/// The rules of commits, as far as they can be read here.
#[derive(Default)]
struct Rules {
    /// By the id of the file. `None`: it does not parse.
    parsed: HashMap<String, Option<Arc<Policy>>>,
    /// Which hold for a commit: its own, or the last ones before it.
    hold: HashMap<String, BTreeSet<String>>,
}

impl Rules {
    /// Whether any of these rules keep `path` from everyone. The rules file
    /// itself may always be read: it is what everything is judged by.
    fn close(&self, rules: &BTreeSet<String>, path: &str) -> bool {
        path != policy::POLICY_FILE
            && (rules.iter())
                .filter_map(|r| self.parsed.get(r)?.as_ref())
                .any(|p| p.classify(path) != Class::Public)
    }
}

impl Repo {
    /// Refuses to move `branch` of `to` from `old` to `tip` when that brings a
    /// file that anyone can read and the rules call private or `never`. `self`
    /// has the objects, `refs` are the branches of `to`, and `new` are the
    /// commits that may be on none of them, oldest first.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_readable(
        &self,
        to: &Repo,
        refs: &Refs,
        branch: &str,
        old: Option<&str>,
        tip: &str,
        new: &[String],
        by: &By,
    ) -> Result<()> {
        let main = refs.branches.get(&refs.head).filter(|m| self.has_object(m));
        let main = main.map(String::as_str);
        let mut rules = Rules::default();
        for id in new {
            self.go_on()?;
            let found = self.closed_but_readable(&mut rules, id, main)?;
            // Looked up before it counts: `new` may name one that is there.
            let tips: Vec<&str> = refs.branches.values().map(String::as_str).collect();
            if !found.is_empty() && !(to.has_object(id) && to.is_on_any(&tips, id)?) {
                self.readable(to, branch, id, found, by)?;
            }
        }
        // (Where its own rules are hidden, each new commit was asked about above.)
        let shown = self.own_rules_shown(&mut rules, tip)?;
        let Some(old) = old.filter(|_| shown) else {
            return Ok(());
        };
        let had = |id: &str| self.public_snapshot(id, &self.read_commit(id)?);
        let hold = self.rules_that_hold(&mut rules, tip, main)?;
        let now = self.public_snapshot(tip, &self.read_commit(tip)?)?;
        let before = had(old)?;
        let mut found: Vec<_> = (now.iter())
            .filter(|(p, e)| before.get(*p) != Some(*e) && rules.close(&hold, p))
            .collect();
        if let Some(main) = main.filter(|_| !found.is_empty()) {
            let there = had(main)?;
            found.retain(|(p, e)| there.get(*p) != Some(*e));
        }
        let found = found.into_iter().map(|(p, _)| p.clone()).collect();
        self.readable(to, branch, tip, found, by)
    }

    /// The readable files that this commit puts where the rules that hold for
    /// it close.
    fn closed_but_readable(
        &self,
        rules: &mut Rules,
        id: &str,
        main: Option<&str>,
    ) -> Result<Vec<String>> {
        let hold = self.rules_that_hold(rules, id, main)?;
        if hold.is_empty() {
            return Ok(vec![]);
        }
        let c = self.read_commit(id)?;
        let mut parents = Vec::new();
        let mut same = true;
        for p in &c.parents {
            let theirs = self.rules_that_hold(rules, p, main)?;
            same &= theirs == hold;
            parents.push((p, self.read_commit(p)?, theirs));
        }
        let files: Vec<(String, String)> = match same {
            true => {
                let before: Vec<String> = parents.iter().map(|p| p.1.tree.clone()).collect();
                let mut new = Vec::new();
                self.new_files(&c.tree, &before, "", 0, &mut new)?;
                new
            }
            false => (self.public_snapshot(id, &c)?.iter())
                .map(|(p, e)| (p.clone(), e.key.clone()))
                .collect(),
        };
        // What a person said yes to in this commit, where its rules are hidden:
        // those it is judged by here are older than the yes.
        let mut agreed = &[][..];
        if c.by.agent.is_none() && c.by.person.is_some() && !self.own_rules_shown(rules, id)? {
            agreed = &c.exposed;
        }
        let mut out = Vec::new();
        'next: for (path, blob) in files {
            if !rules.close(&hold, &path) || agreed.contains(&path) {
                continue;
            }
            for (p, c, theirs) in &parents {
                let had = self.public_snapshot(p, c)?;
                if had.get(&path).is_some_and(|e| e.key == blob) && rules.close(theirs, &path) {
                    continue 'next;
                }
            }
            out.push(path);
        }
        Ok(out)
    }

    /// The rules to judge the readable files of a commit by: see the top.
    fn rules_that_hold(
        &self,
        rules: &mut Rules,
        id: &str,
        main: Option<&str>,
    ) -> Result<BTreeSet<String>> {
        let mut out = self.last_rules(rules, id)?;
        if out.is_empty()
            && let Some(main) = main
        {
            out = self.last_rules(rules, main)?;
        }
        Ok(out)
    }

    /// The rules in this commit, else the last ones before it on every side.
    fn last_rules(&self, rules: &mut Rules, id: &str) -> Result<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        let mut seen = HashSet::new();
        let mut look = vec![id.to_string()];
        while let Some(at) = look.pop() {
            if let Some(known) = rules.hold.get(&at) {
                out.extend(known.iter().cloned());
                continue;
            }
            if !seen.insert(at.clone()) {
                continue;
            }
            self.go_on()?;
            let c = self.read_commit(&at)?;
            let own = self.read_tree_node(&c.tree)?;
            match own.files.get(policy::POLICY_FILE) {
                Some(blob) if self.parse_rules(rules, blob)? => {
                    out.insert(blob.clone());
                }
                _ => look.extend(c.parents),
            }
        }
        rules.hold.insert(id.to_string(), out.clone());
        Ok(out)
    }

    /// Whether the rules in this commit can be read here.
    fn own_rules_shown(&self, rules: &mut Rules, id: &str) -> Result<bool> {
        let own = self.read_tree_node(&self.read_commit(id)?.tree)?;
        match own.files.get(policy::POLICY_FILE) {
            Some(blob) => self.parse_rules(rules, blob),
            None => Ok(false),
        }
    }

    fn parse_rules(&self, rules: &mut Rules, blob: &str) -> Result<bool> {
        if !rules.parsed.contains_key(blob) {
            let text = self.get_object("blob", blob)?;
            let parsed = Policy::parse(&String::from_utf8_lossy(&text)).ok();
            rules.parsed.insert(blob.to_string(), parsed.map(Arc::new));
        }
        Ok(rules.parsed[blob].is_some())
    }

    /// What a landing here would bring from another branch, where the rules on
    /// this one close it.
    pub(super) fn first_closed<'a>(
        &self,
        at: &str,
        paths: impl IntoIterator<Item = &'a String>,
    ) -> Result<Option<&'a String>> {
        let mut rules = Rules::default();
        let hold = self.last_rules(&mut rules, at)?;
        Ok(paths.into_iter().find(|p| rules.close(&hold, p)))
    }

    fn readable(
        &self,
        to: &Repo,
        branch: &str,
        id: &str,
        found: Vec<String>,
        by: &By,
    ) -> Result<()> {
        if found.is_empty() {
            return Ok(());
        }
        if (self.exposure_ok || to.exposure_ok) && by.agent.is_none() {
            // Both sides of a push ask.
            let told = to.opened();
            let what = (found.iter()).map(|p| format!("the file {p}, on {branch}"));
            to.say_opened(what.filter(|w| !told.contains(w)));
            return Ok(());
        }
        let whose = match self.own_rules_shown(&mut Rules::default(), id)? {
            true => "its own rules (.sc-visibility) call",
            false => {
                "the last rules (.sc-visibility) that can be read here, since its own cannot, call"
            }
        };
        let way = match (to.served, by.agent.is_some()) {
            (true, _) => "",
            (_, true) => ". Or a person runs this, with --allow-exposure if they agree",
            _ => ". Or, if you agree, run it again with --allow-exposure",
        };
        Err(RepoError::Governance(format!(
            "refused: commit {} brings {} file(s) to {branch} that everyone could read, and {whose} them private or never to be stored: {}. Make that commit again with `sc commit`, which stores what is private encrypted{way}",
            &id[..12],
            found.len(),
            all_of(&found)
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHUT: &str = "public **\nprivate plans/**\n";

    fn who(agent: Option<&str>) -> By {
        By {
            person: Some("p".into()),
            agent: agent.map(String::from),
            model: None,
        }
    }

    fn put(r: &Repo, p: &str, s: &str) {
        let at = r.root().join(p);
        fs::create_dir_all(at.parent().unwrap()).unwrap();
        fs::write(at, s).unwrap();
    }

    /// By `sc commit`, without a vault, with a yes to all it asks.
    fn commit(r: &Repo) -> String {
        let opts = CommitOpts {
            message: "m".into(),
            by: who(None),
            allow_exposure: true,
            skip_private: true,
        };
        r.commit(&opts, None).unwrap().id
    }

    /// `main` goes on to a commit that has one readable file more, whatever
    /// its rules say.
    fn plant(r: &Repo, path: &str) -> String {
        let old = r.head().unwrap().unwrap();
        let c = r.read_commit(&old).unwrap();
        let mut files = r.read_tree(&c.tree).unwrap();
        let mut batch = vec![];
        let blob = framed("blob", b"for a few only");
        let id = crypto::hex(&crypto::public_id(&blob));
        files.insert(path.into(), id.clone());
        batch.push((id, blob));
        let tree = r.write_tree(&files, &mut batch).unwrap();
        let parents = vec![old];
        let c = Commit { tree, parents, ..c };
        let full = framed("commit", &serde_json::to_vec(&c).unwrap());
        let id = crypto::hex(&crypto::public_id(&full));
        batch.push((id.clone(), full));
        r.write_in_order(&batch).unwrap();
        let mut refs = serde_json::to_value(r.read_refs().unwrap()).unwrap();
        refs["branches"]["main"] = id.as_str().into();
        r.write_refs(&serde_json::from_value(refs).unwrap())
            .unwrap();
        id
    }

    fn pair() -> (tempfile::TempDir, Repo, Repo) {
        let top = tempfile::tempdir().unwrap();
        let (a, hub) = (top.path().join("a"), top.path().join("hub"));
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&hub).unwrap();
        let (a, hub) = (
            Repo::init(&a).unwrap(),
            Repo::init_bare(&hub, None).unwrap(),
        );
        (top, a, hub)
    }

    /// T400: between two directories as well, by a push and by a pull there,
    /// and before any of it is copied. Only a person lets it in.
    #[test]
    fn t400_a_directory_takes_no_readable_file_under_a_private_path() {
        let (_top, a, hub) = pair();
        put(&a, policy::POLICY_FILE, SHUT);
        let first = commit(&a);
        let push = |a: &Repo, by: &By| a.push(hub.root(), "main", by, None, None);
        push(&a, &who(None)).unwrap();
        let hub = Repo::open(hub.root()).unwrap();
        let bad = plant(&a, "plans/x.txt");
        let refused = |r: Result<SyncResult>, way: &str| {
            let said = r.unwrap_err().to_string();
            assert!(said.contains("plans/x.txt") && said.contains(way), "{said}");
            assert_eq!(hub.branches().unwrap()["main"], first);
            assert!(!hub.has_object(&bad));
        };
        let mut a = Repo::open(a.root()).unwrap();
        refused(push(&a, &who(None)), "if you agree");
        let pulled = hub.pull(a.root(), "main", false, &who(None), None, None);
        refused(pulled, "if you agree");
        a.confirm_exposure();
        refused(push(&a, &who(Some("bot"))), "a person runs this");
        push(&a, &who(None)).unwrap();
        assert_eq!(a.opened(), ["the file plans/x.txt, on main"]);
        assert_eq!(hub.branches().unwrap()["main"], bad);
    }

    /// T400: whatever `sc commit` makes of rules that change is taken, also
    /// when they cannot be read by others.
    #[test]
    fn t400_what_sc_commits_is_not_refused() {
        let (_top, a, hub) = pair();
        let push = || a.push(hub.root(), "main", &who(None), None, None);
        for (rules, plans) in [
            ("public **\n", true),
            (SHUT, false),
            ("public **\nnever plans/**\n", false),
            ("public **\n# open\n", true),
            (SHUT, false),
            // The rules themselves are private from here on, and a person
            // agreed to what they open.
            ("public src/**\n", false),
            ("public src/**\npublic plans/**\n", true),
        ] {
            put(&a, policy::POLICY_FILE, rules);
            put(&a, "plans/x.txt", "for a few only");
            put(&a, "src/x.rs", rules);
            let tip = commit(&a);
            let all = a.public_snapshot(&tip, &a.read_commit(&tip).unwrap());
            assert_eq!(all.unwrap().contains_key("plans/x.txt"), plans, "{rules}");
            push().unwrap_or_else(|e| panic!("{rules}: {e}"));
        }
        // Nobody agreed to this one, and those who judge see no such rules.
        plant(&a, "plans/y.txt");
        let said = push().unwrap_err().to_string();
        let what = said.contains("plans/y.txt") && !said.contains("plans/x.txt");
        assert!(what && said.contains("its own cannot"), "{said}");
    }

    /// T400: a repository whose rules nobody here could ever read is taken as
    /// it is.
    #[test]
    fn t400_rules_that_were_never_shown_judge_nothing() {
        let (_top, a, hub) = pair();
        put(&a, policy::POLICY_FILE, "public src/**\n");
        put(&a, "src/x.rs", "x");
        commit(&a);
        plant(&a, "plans/x.txt");
        a.push(hub.root(), "main", &who(None), None, None).unwrap();
        // Once they are, they hold.
        put(
            &a,
            policy::POLICY_FILE,
            "public src/**\npublic .sc-visibility\n",
        );
        fs::remove_dir_all(a.root().join("plans")).ok();
        commit(&a);
        a.push(hub.root(), "main", &who(None), None, None).unwrap();
        plant(&a, "plans/y.txt");
        a.push(hub.root(), "main", &who(None), None, None)
            .unwrap_err();
    }
}
