//! No commit takes away private files that its maker could not read.
//!
//! A commit names all its private files by one token, and a shared repository
//! that keeps them encrypted cannot look at the list ([`super::sealed`]). So a
//! commit by somebody who sees none of them (no vault, or one that nobody let
//! in yet) can say "no private files", or name a list with theirs alone. On
//! the branch that deletes everybody's, and nobody is told.
//!
//! So a commit whose token is not that of a parent that has one says that its
//! maker could read that parent's list ([`Commit::replaces_private`]). Where
//! private files are shared by key, commits made elsewhere are judged by it
//! before anything of them is stored. One that does not say so is taken only
//! - when it is a merge that leaves private files as they were, all of one
//!   side, and the other side had not changed them since the two parted: that
//!   is what `sc commit --skip-private` makes of a merge;
//! - when its history has nothing of what is shared there: the first push of
//!   an older repository.
//!
//! It is the word of whoever made the commit, no proof. Who writes one by hand
//! can say it without having read anything, just as whoever may push can delete
//! public files. The history keeps both.

use super::*;

/// What is on the branches of the shared side, looked up only when a commit
/// would be refused.
#[derive(Default)]
struct There {
    /// Every commit that a branch has or had there.
    all: Option<HashSet<String>>,
    /// Commits that go on from nothing private there.
    apart: HashSet<String>,
}

impl Repo {
    /// Whether a new commit with these parents and this token says that it
    /// puts others in the place of private files its maker could read: this
    /// vault has the list of every parent whose private files it does not
    /// keep. (Or of a parent that goes on from that one: it knew.)
    pub(super) fn replaces_private(
        &self,
        parents: &[String],
        token: Option<&String>,
        v: Option<&Vault>,
    ) -> Result<bool> {
        let Some(v) = v else {
            return Ok(false);
        };
        // Which ones, and whether this vault opens them.
        let mut sides = Vec::new();
        for p in parents {
            let had = self.read_commit(p)?.private;
            let reads = match &had {
                Some(t) => v.contains(&manifest_name(&self.id, t))?,
                None => true,
            };
            sides.push((p, had, reads));
        }
        let mut replaces = false;
        for (p, had, reads) in &sides {
            if had.is_none() || had.as_ref() == token {
                continue;
            }
            replaces = true;
            let mut knew = *reads;
            for (q, _, reads) in &sides {
                knew = knew || *reads && q != p && self.is_ancestor(p, q)?;
            }
            if !knew {
                return Ok(false);
            }
        }
        Ok(replaces)
    }

    /// Refuses `new`, commits that may be on no branch of `to` yet, oldest
    /// first, when one of them takes away shared private files and does not
    /// say that its maker could read them: see the top. `self` has the
    /// objects, and `refs` are the branches of `to`.
    pub(super) fn check_kept(&self, to: &Repo, refs: &Refs, new: &[String]) -> Result<()> {
        // Where none ever came encrypted, they go from vault to vault, or there
        // are none.
        if !refs.branches.contains_key(SEALED) {
            return Ok(());
        }
        let mut there = There::default();
        for id in new {
            self.go_on()?;
            let c = self.read_commit(id)?;
            if c.replaces_private {
                continue;
            }
            for p in &c.parents {
                let had = self.read_commit(p)?.private;
                if had.is_none() || had == c.private || self.other_side_goes_on(&c, p, &had)? {
                    continue;
                }
                let all = match &mut there.all {
                    Some(all) => all,
                    none => none.insert(to.ever_there(refs)?),
                };
                if all.contains(id) || !self.goes_on_from_private(all, &mut there.apart, p)? {
                    continue;
                }
                let last = new.last() == Some(id);
                return Err(RepoError::Usage(taken_away(id, p, &c, last)));
            }
        }
        Ok(())
    }

    /// Whether the merge `c` has the private files of another parent than
    /// `p`, and those of `p`, `had`, are as they were where the two parted.
    fn other_side_goes_on(&self, c: &Commit, p: &str, had: &Option<String>) -> Result<bool> {
        for q in c.parents.iter().filter(|q| *q != p) {
            if self.read_commit(q)?.private != c.private {
                continue;
            }
            // In the order in which a commit looks for it.
            let first = c.parents.iter().find(|x| *x == p || *x == q);
            let (a, b) = match first.is_some_and(|x| x == p) {
                true => (p, q.as_str()),
                false => (q.as_str(), p),
            };
            if let Some(base) = self.merge_base(a, b)?
                && self.read_commit(&base)?.private == *had
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Every commit that is on a branch here or was once: a removed branch
    /// comes back as it was, also with commits of before this rule.
    fn ever_there(&self, refs: &Refs) -> Result<HashSet<String>> {
        let on = refs.branches.iter().filter(|(b, _)| *b != SEALED);
        let mut tips: BTreeSet<String> = on.map(|(_, t)| t.clone()).collect();
        let was = self.journal_entries()?.into_iter();
        let was = was.filter(|e| e.branch != SEALED).filter_map(|e| e.old);
        tips.extend(was.filter(|t| self.has_object(t)));
        let tips: Vec<&str> = tips.iter().map(String::as_str).collect();
        self.ancestors_but(&tips, &HashSet::new())
    }

    /// Whether `id` is one of `there` that has private files, or goes on from
    /// one, with none of the others in between. Not told by its token alone:
    /// one that changed shared files a commit ago holds the rest of them.
    fn goes_on_from_private(
        &self,
        there: &HashSet<String>,
        apart: &mut HashSet<String>,
        id: &str,
    ) -> Result<bool> {
        let mut look = vec![id.to_string()];
        while let Some(at) = look.pop() {
            if apart.contains(&at) {
                continue;
            }
            let c = self.read_commit(&at)?;
            if there.contains(&at) {
                if c.private.is_some() {
                    return Ok(true);
                }
            } else {
                look.extend(c.parents);
            }
            apart.insert(at);
        }
        Ok(false)
    }
}

/// `last`: whether an undo gets to what comes before the commit `id`. It goes
/// one move back, and the next one goes forward again.
fn taken_away(id: &str, parent: &str, c: &Commit, last: bool) -> String {
    let again = match (last, c.parents.len()) {
        (true, 0 | 1) => {
            "Then make it again: `sc undo`, which leaves your files as they are, and `sc commit`"
        }
        (true, _) => {
            "Then make it again: `sc undo`, which leaves your files as they are, `sc commit`, and merge again"
        }
        // What came there since is in the files first, or it would be undone.
        (false, _) => {
            "Then make it and those after it again, in a new clone, because `sc undo` takes back only the last one: bring in what is new there (`sc pull` says how), `sc clone` the repository to another folder, make the files there the same as yours (all but `.sc`), and `sc commit` there"
        }
    };
    format!(
        "refused: commit {} would take away private files that others share here, those of commit {}, and does not say that whoever made it could read them. Nothing of it was taken in. If you cannot open them yet: someone who can runs `sc private share` for you, and you run `sc pull` (docs/private-files.md). {again}; with a new `sc`, if yours is older than this rule. To leave the private files as they are: `sc commit --skip-private`",
        &id[..12],
        &parent[..12],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who() -> By {
        By {
            person: Some("p".into()),
            ..By::default()
        }
    }

    /// Somebody's copy, and a shared directory where private files are shared
    /// by key.
    struct T {
        _top: tempfile::TempDir,
        a: Repo,
        hub: Repo,
        clock: std::cell::Cell<u64>,
    }

    const SHARED: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const OTHER: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const THIRD: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

    impl T {
        fn new() -> T {
            let top = tempfile::tempdir().unwrap();
            let (a, hub) = (top.path().join("a"), top.path().join("hub"));
            fs::create_dir_all(&a).unwrap();
            fs::create_dir_all(&hub).unwrap();
            let (a, hub) = (
                Repo::init(&a).unwrap(),
                Repo::init_bare(&hub, None).unwrap(),
            );
            T {
                _top: top,
                a,
                hub,
                clock: 1_000_000.into(),
            }
        }

        /// `main` there at a commit with [`SHARED`]. Returns the first commit,
        /// from before there were private files, and that one.
        fn shared() -> (T, String, String) {
            let t = T::new();
            let first = t.plain(&[], None);
            let tip = t.plain(&[&first], Some(SHARED));
            t.push("main", &tip).unwrap();
            t.by_key();
            (t, first, tip)
        }

        fn by_key(&self) {
            let hub = self.there();
            let mut all = hub.branches().unwrap();
            let any = all["main"].clone();
            all.insert(SEALED.into(), any);
            hub.write_refs(&Refs::carried("main", &all)).unwrap();
        }

        fn there(&self) -> Repo {
            Repo::open(self.hub.root()).unwrap()
        }

        /// A commit by hand, which says that its maker could read, or not.
        fn make(&self, parents: &[&str], token: Option<&str>, says: bool) -> String {
            self.clock.set(self.clock.get() + 1);
            let mut batch = vec![];
            let commit = Commit {
                format: FORMAT,
                parents: parents.iter().map(|p| p.to_string()).collect(),
                tree: self.a.write_tree(&BTreeMap::new(), &mut batch).unwrap(),
                private: token.map(String::from),
                replaces_private: says,
                message: "m".into(),
                by: who(),
                time: self.clock.get(),
                exposed: vec![],
                git: None,
            };
            let full = framed("commit", &serde_json::to_vec(&commit).unwrap());
            let id = crypto::hex(&crypto::public_id(&full));
            batch.push((id.clone(), full));
            self.a.write_in_order(&batch).unwrap();
            id
        }

        /// As an older `sc` makes it.
        fn plain(&self, parents: &[&str], token: Option<&str>) -> String {
            self.make(parents, token, false)
        }

        fn at(&self, branch: &str, tip: &str) {
            let mut all = self.a.branches().unwrap();
            all.insert(branch.into(), tip.into());
            self.a.write_refs(&Refs::carried("main", &all)).unwrap();
        }

        fn push(&self, branch: &str, tip: &str) -> Result<SyncResult> {
            self.at(branch, tip);
            self.a.push(self.hub.root(), branch, &who(), None, None)
        }

        /// Not taken, for this reason, by any way in, and nothing of it is
        /// there.
        fn refused(&self, tip: &str, bad: &str) {
            let before = self.there().branches().unwrap();
            let is = |r: Result<SyncResult>| {
                let said = r.unwrap_err().to_string();
                let named = said.contains(&bad[..12]) && said.contains("sc private share");
                assert!(named && said.contains("take away private files"), "{said}");
                assert!(!self.there().has_object(bad));
                assert_eq!(self.there().branches().unwrap(), before);
            };
            for branch in ["new", "main"] {
                is(self.push(branch, tip));
                is(self
                    .there()
                    .pull(self.a.root(), branch, false, &who(), None, None));
            }
            is(self
                .a
                .land(self.hub.root(), "new", "main", &who(), None, None));
        }

        fn taken(&self, tip: &str) {
            // Each by itself: what one brought is there for the next.
            self.push("new", tip).unwrap_or_else(|e| panic!("{e}"));
            let hub = self.there();
            hub.remove_branch("new", Some(tip), true, &who(), None)
                .unwrap();
        }
    }

    /// T430: whatever program made it.
    #[test]
    fn t430_no_commit_takes_shared_private_files_away_in_silence() {
        for token in [None, Some(OTHER)] {
            let (t, first, tip) = T::shared();
            let bad = t.plain(&[&tip], token);
            t.refused(&bad, &bad);
            // Nor with more on top of it, that says so or puts them back.
            t.refused(&t.make(&[&bad], Some(SHARED), true), &bad);
            t.refused(&t.plain(&[&bad], token), &bad);
            // Nor by a merge, on whichever side they are: with an older
            // commit, or with work from before there were any.
            let own = t.plain(&[&first], token);
            for sides in [[&tip, &own], [&own, &tip], [&tip, &first]] {
                let bad = t.plain(&sides.map(|s| &s[..]), token);
                t.refused(&bad, &bad);
            }
            // Nor one with something that has nothing to do with it.
            let apart = t.plain(&[], token);
            let bad = t.plain(&[&tip, &apart], token);
            t.refused(&bad, &bad);
            t.taken(&t.make(&[&tip], token, true));
        }
    }

    /// T430: what changed the shared files in the same push holds the rest of
    /// them, and so does what comes after they were gone for a commit.
    #[test]
    fn t430_nor_after_other_commits_of_the_same_push() {
        let (t, _, tip) = T::shared();
        let mut at = t.make(&[&tip], Some(OTHER), true);
        let bad = t.plain(&[&at], None);
        t.refused(&bad, &bad);
        at = t.make(&[&at], None, true);
        at = t.make(&[&at], Some(SHARED), true);
        at = t.plain(&[&at], Some(SHARED));
        let bad = t.plain(&[&at], None);
        t.refused(&bad, &bad);
        t.taken(&at);
    }

    /// T430: a merge by somebody who sees none of them keeps those of the side
    /// that changed them.
    #[test]
    fn t430_a_merge_that_keeps_one_side_whole_is_taken() {
        let (t, first, tip) = T::shared();
        let own = t.plain(&[&tip], Some(SHARED));
        let newer = t.make(&[&tip], Some(OTHER), true);
        let gone = t.make(&[&tip], None, true);
        let before = t.plain(&[&first], None);
        for (sides, token) in [
            ([&own, &newer], Some(OTHER)),
            ([&newer, &own], Some(OTHER)),
            ([&own, &gone], None),
            ([&gone, &own], None),
            ([&before, &tip], Some(SHARED)),
            ([&tip, &before], Some(SHARED)),
        ] {
            t.taken(&t.plain(&sides.map(|s| &s[..]), token));
        }
        // Both changed them: no side is whole.
        let third = t.make(&[&tip], Some(THIRD), true);
        for token in [Some(OTHER), Some(THIRD), Some(SHARED), None] {
            let bad = t.plain(&[&newer, &third], token);
            t.refused(&bad, &bad);
        }
        // The older side, though the other one went on.
        for token in [Some(SHARED), None] {
            let bad = t.plain(&[&own, &newer], token);
            t.refused(&bad, &bad);
        }
    }

    /// T430: a history by an older `sc` says nothing, and takes nothing away
    /// from a repository that has none of it.
    #[test]
    fn t430_the_first_push_of_an_older_history_is_taken() {
        let t = T::new();
        let mut line = vec![t.plain(&[], Some(SHARED))];
        for token in [Some(OTHER), None, Some(THIRD), Some(SHARED), None] {
            line.push(t.plain(&[line.last().unwrap()], token));
        }
        // A host that has another one already, and one that has the beginning,
        // from before there was anything private.
        let public = t.plain(&[], None);
        t.push("main", &public).unwrap();
        t.by_key();
        t.taken(line.last().unwrap());
        let mut at = public;
        for token in [Some(THIRD), Some(OTHER), None] {
            at = t.plain(&[&at], token);
        }
        t.taken(&at);
        t.push("main", &at).unwrap();
        let t = T::new();
        let first = t.plain(&[], Some(SHARED));
        let old = t.plain(&[&first], Some(OTHER));
        t.push("main", &old).unwrap();
        t.by_key();
        // Another branch of it is no first push any more.
        let bad = t.plain(&[&first], None);
        t.refused(&bad, &bad);
    }

    /// T430: what is there, or was, comes in again as it was made. An older
    /// host took it.
    #[test]
    fn t430_what_was_taken_before_the_rule_stays_and_comes_back() {
        let (t, _, tip) = T::shared();
        let hub = t.there();
        let old = t.plain(&[&tip], None);
        let mut without = hub.branches().unwrap();
        without.remove(SEALED);
        hub.write_refs(&Refs::carried("main", &without)).unwrap();
        t.push("old", &old).unwrap();
        t.by_key();
        let hub = t.there();
        hub.remove_branch("old", Some(&old), true, &who(), None)
            .unwrap();
        hub.restore_branch("old", &who(), None).unwrap();
        t.push("again", &old).unwrap();
        // It says nothing for the next.
        let bad = t.plain(&[&tip], None);
        t.refused(&bad, &bad);
    }

    /// T430: the ids of commits that do not say so are what they were, and
    /// what an `sc` of before reads of the others is all it knows.
    #[test]
    fn t430_commits_of_before_keep_their_ids_and_new_ones_can_be_read() {
        /// As it was.
        #[derive(Serialize, Deserialize)]
        struct Before {
            format: u32,
            parents: Vec<String>,
            tree: String,
            #[serde(skip_serializing_if = "Option::is_none", default)]
            private: Option<String>,
            message: String,
            by: By,
            time: u64,
            #[serde(skip_serializing_if = "Vec::is_empty", default)]
            exposed: Vec<String>,
            #[serde(skip_serializing_if = "Option::is_none", default)]
            git: Option<GitOrigin>,
        }
        let t = T::new();
        for says in [false, true] {
            let id = t.make(&[&"0".repeat(64)], Some(SHARED), says);
            let raw = t.a.get_object("commit", &id).unwrap();
            let read: Before = serde_json::from_slice(&raw).unwrap();
            assert_eq!(read.private.as_deref(), Some(SHARED));
            let again = serde_json::to_vec(&read).unwrap();
            assert_eq!(again == *raw, !says);
            assert_eq!(t.a.read_commit(&id).unwrap().replaces_private, says);
        }
    }

    /// T430: only a vault that has the list of every parent whose private
    /// files go says so.
    #[test]
    fn t430_only_who_reads_the_list_says_so() {
        let t = T::new();
        let v = Vault::init(&t._top.path().join("v"), &crypto::Key::generate().unwrap()).unwrap();
        v.put_many(&[(manifest_name(t.a.id(), SHARED), &b"{}"[..])])
            .unwrap();
        let none = t.plain(&[], None);
        let read = t.plain(&[&none], Some(SHARED));
        let unread = t.plain(&[&none], Some(OTHER));
        let after = t.plain(&[&unread], Some(SHARED));
        let says = |parents: &[&String], token: Option<&str>| {
            let parents: Vec<String> = parents.iter().map(|p| p.to_string()).collect();
            let token = token.map(String::from);
            let says = |v| t.a.replaces_private(&parents, token.as_ref(), v).unwrap();
            assert!(!says(None), "without a vault");
            says(Some(&v))
        };
        for token in [None, Some(THIRD)] {
            assert!(says(&[&read], token));
            assert!(says(&[&read, &none], token));
            assert!(!says(&[&unread], token));
            assert!(!says(&[&read, &unread], token));
            assert!(!says(&[&unread, &read], token));
            // Whoever made the later one had read the earlier.
            assert!(says(&[&unread, &after], token));
            assert!(!says(&[&none], token));
        }
        assert!(!says(&[&read], Some(SHARED)));
        assert!(!says(&[], Some(SHARED)));
    }

    /// T430: what comes from Git holds the private files of each commit, so an
    /// import says so, and one that leaves them out takes none away.
    #[test]
    fn t430_an_import_from_git_says_what_it_knew() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("g");
        fs::create_dir_all(&src).unwrap();
        let g = |args: &[&str]| {
            let mut c = std::process::Command::new("git");
            c.args(["-c", "user.name=t", "-c", "user.email=t@studio.example"]);
            let o = c.args(args).current_dir(&src).output().unwrap();
            assert!(o.status.success(), "{o:?}");
        };
        let put = |f: &str, text: &str| fs::write(src.join(f), text).unwrap();
        let commit = || {
            g(&["add", "-A"]);
            g(&["commit", "-q", "--allow-empty", "-m", "x"]);
        };
        g(&["init", "-q", "-b", "main"]);
        put("a.key.txt", "one");
        commit();
        put("a.key.txt", "two");
        commit();
        let v = Vault::init(&d.path().join("v"), &crypto::Key::generate().unwrap()).unwrap();
        let mut hub = Repo::init_bare(&d.path().join("r"), None).unwrap();
        hub.confirm_exposure();
        let rules = "public **\nprivate *.key.txt\n";
        fs::write(hub.root().join(policy::POLICY_FILE), rules).unwrap();
        let import = |v: Option<&Vault>| {
            let opts = ImportOpts {
                skip_private: true,
                ..ImportOpts::default()
            };
            hub.import_git(&src, &opts, &who(), v)
        };
        let tip = || hub.read_commit(&hub.branches().unwrap()["main"]).unwrap();
        import(Some(&v)).unwrap();
        assert!(tip().private.is_some() && tip().replaces_private);
        let mut all = hub.branches().unwrap();
        all.insert(SEALED.into(), all["main"].clone());
        hub.write_refs(&Refs::carried("main", &all)).unwrap();
        // Another run goes on from it, as somebody who reads them.
        put("a.key.txt", "three");
        commit();
        import(Some(&v)).unwrap();
        assert!(tip().private.is_some() && tip().replaces_private);
        put("b.txt", "b");
        commit();
        let before = hub.branches().unwrap();
        let said = import(None).unwrap_err().to_string();
        assert!(said.contains("take away private files"), "{said}");
        assert_eq!(hub.branches().unwrap(), before);
        fs::remove_file(src.join("a.key.txt")).unwrap();
        commit();
        import(Some(&v)).unwrap();
        assert!(tip().private.is_none() && tip().replaces_private);
    }
}
