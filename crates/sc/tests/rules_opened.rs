//! Rules that open what was closed are a person's decision, also when no
//! closed file is there at that moment: the next file of that name would be
//! for everyone to read, and nobody would have been asked.

use sc::crypto::Key;
use sc::repo::{By, CommitOpts, Repo, RepoError};
use sc::vault::Vault;
use std::fs;
use std::path::PathBuf;

const SHUT: &str = "public **\nprivate plans/**\n";
const OPEN: &str = "public **\n";

struct E {
    _d: tempfile::TempDir,
    root: PathBuf,
    vault: Vault,
    repo: Repo,
}

fn person() -> By {
    By {
        person: Some("p".into()),
        agent: None,
        model: None,
    }
}

fn agent() -> By {
    By {
        agent: Some("bot".into()),
        model: Some("m".into()),
        ..person()
    }
}

impl E {
    fn new(rules: &str) -> E {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("w");
        fs::create_dir_all(&root).unwrap();
        let vault = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
        let repo = Repo::init(&root).unwrap();
        let e = E {
            _d: d,
            root,
            vault,
            repo,
        };
        e.put("a.txt", "a\n");
        e.rules(rules);
        e.ok(person());
        e
    }
    fn put(&self, p: &str, s: &str) {
        let f = self.root.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, s).unwrap();
    }
    fn rules(&self, s: &str) {
        self.put(".sc-visibility", s);
    }
    fn rm(&self, p: &str) {
        fs::remove_file(self.root.join(p)).unwrap();
    }
    fn commit(&self, by: By, yes: bool) -> Result<String, RepoError> {
        let opts = CommitOpts {
            message: "m".into(),
            by,
            allow_exposure: yes,
            ..Default::default()
        };
        self.repo.commit(&opts, Some(&self.vault)).map(|r| r.id)
    }
    fn ok(&self, by: By) {
        self.commit(by, false).unwrap();
    }
    /// An agent is refused, also with the yes that only a person can give;
    /// a person is asked, and told which rule it is about.
    fn asks(&self, about: &str) {
        let head = self.repo.head().unwrap();
        for (by, yes) in [(agent(), false), (agent(), true), (person(), false)] {
            let who = format!("{by:?} {yes}");
            let e = self.commit(by, yes).expect_err(&who).to_string();
            assert!(yes || e.contains(about), "{who}: {e}");
        }
        assert_eq!(self.repo.head().unwrap(), head);
    }
}

#[test]
fn taking_the_private_files_away_first_does_not_help() {
    let e = E::new(SHUT);
    e.put("plans/a.md", "the plan of the year\n");
    e.ok(person());
    e.rm("plans/a.md");
    e.rules(OPEN);
    e.asks("private plans/**");
    // What the files were called is nobody's business (RT-H7).
    let said = e.commit(person(), false).unwrap_err().to_string();
    assert!(!said.contains("a.md"), "{said}");

    // Taken away in a commit of its own.
    e.rules(SHUT);
    e.ok(agent());
    e.rules(OPEN);
    e.asks("private plans/**");

    // A person can say yes, and then it is open.
    e.commit(person(), true).unwrap();
    e.put("plans/new.md", "for everyone\n");
    e.ok(agent());
}

#[test]
fn a_rule_that_never_had_a_file_counts_too() {
    let e = E::new(SHUT);
    e.rules(OPEN);
    e.asks("private plans/**");
    e.rules("public **\nprivate plans/**\npublic plans/shared/**\n");
    e.asks("public plans/shared/**");

    // So does being private because no rule says otherwise.
    let e = E::new("public *.txt\npublic .sc-visibility\n");
    e.rules("public *.txt\npublic .sc-visibility\npublic docs/**\n");
    e.asks("public docs/**");
}

#[test]
fn an_agent_may_still_change_rules_that_open_nothing() {
    let e = E::new(SHUT);
    for rules in [
        "# plans stay here\npublic **\nprivate plans/**\n",
        "public **\nprivate plans/**\nprivate art/**\n",
        "public **\nprivate {art,plans}/**\n",
        "public **\nnever plans/**\nprivate art/**\n",
        "public /*.txt\npublic /.sc-visibility\nprivate art/**\n",
    ] {
        e.rules(rules);
        e.commit(agent(), false)
            .unwrap_or_else(|x| panic!("{rules}: {x}"));
    }
    // No rules at all: everything is private.
    e.rm(".sc-visibility");
    e.rm("a.txt");
    e.put("b", "b\n");
    e.ok(agent());
}

#[test]
fn a_merge_brings_what_a_person_said_yes_to() {
    let e = E::new(SHUT);
    let sw = |b: &str| {
        let v = Some(&e.vault);
        e.repo.switch(b, v, false, &person()).unwrap();
    };
    e.repo.create_branch("side", None, &person()).unwrap();
    sw("side");
    e.rules(OPEN);
    e.commit(person(), true).unwrap();
    sw("main");
    e.put("a.txt", "a, more\n");
    e.ok(agent());
    e.repo.merge("side", &agent(), Some(&e.vault)).unwrap();
    assert!(e.repo.merging().is_none());

    // Rules changed while a merge waits are asked about.
    let e = E::new(SHUT);
    let sw = |b: &str| {
        let v = Some(&e.vault);
        e.repo.switch(b, v, false, &person()).unwrap();
    };
    e.repo.create_branch("side", None, &person()).unwrap();
    sw("side");
    e.put("a.txt", "theirs\n");
    e.ok(agent());
    sw("main");
    e.put("a.txt", "ours\n");
    e.ok(agent());
    e.repo.merge("side", &agent(), Some(&e.vault)).unwrap();
    e.put("a.txt", "both\n");
    e.rules(OPEN);
    e.asks("private plans/**");
    e.rules(SHUT);
    e.ok(agent());
}

/// The other side of a merge still has the rules from before something was
/// closed here. Nobody said yes to those since, so they are no answer.
#[test]
fn an_older_branch_does_not_bring_open_rules_back() {
    let e = E::new(OPEN);
    let v = Some(&e.vault);
    e.repo.create_branch("side", None, &person()).unwrap();
    e.rules(SHUT);
    e.put("a.txt", "ours\n");
    e.ok(person());
    e.repo.switch("side", v, false, &agent()).unwrap();
    e.put("a.txt", "theirs\n");
    e.ok(agent());
    e.repo.switch("main", v, false, &agent()).unwrap();
    e.repo.merge("side", &agent(), v).unwrap();
    assert!(e.repo.merging().is_some());
    e.put("a.txt", "both\n");
    e.rules(OPEN);
    e.asks("private plans/**");
    e.rules(SHUT);
    e.ok(agent());
}

/// An agent without the vault works next to rules that are private: they are
/// not in its commit, so it changes nothing about them.
#[test]
fn private_rules_do_not_stop_an_agent_without_the_vault() {
    let e = E::new("public **\nprivate plans/**\nprivate .sc-visibility\n");
    e.put("a.txt", "a, more\n");
    let opts = CommitOpts {
        message: "m".into(),
        by: agent(),
        skip_private: true,
        ..Default::default()
    };
    e.repo.commit(&opts, None).unwrap();
}

/// `sc undo` of the commit that closed something opens it again.
#[test]
fn an_agent_does_not_undo_a_rule_that_closed_something() {
    let e = E::new(OPEN);
    e.rules(SHUT);
    e.ok(person());
    let v = Some(&e.vault);
    let no = e.repo.undo(&agent(), v).unwrap_err().to_string();
    assert!(no.contains("private plans/**"), "{no}");
    e.repo.undo(&person(), v).unwrap();
    // Bringing it back closes it, which anyone may do.
    e.repo.undo(&agent(), v).unwrap();
    // Its own mistake it may take back.
    e.rules("public **\nprivate plans/**\nprivate art/**\n");
    e.ok(agent());
    e.repo.undo(&agent(), v).unwrap();
    e.rules(SHUT);
    // As may undoing anything else.
    e.put("a.txt", "a, more\n");
    e.ok(agent());
    e.repo.undo(&agent(), v).unwrap();
}

/// Rules that a commit goes by and cannot store are asked about as well, and
/// once: a link in their place, or private rules without the vault.
#[test]
fn rules_that_are_not_stored_ask_once() {
    let skip = |e: &E, by: By, yes: bool| {
        let opts = CommitOpts {
            message: "m".into(),
            by,
            allow_exposure: yes,
            skip_private: true,
        };
        e.repo.commit(&opts, None).map(|_| ())
    };
    // Private rules, as nothing says `public .sc-visibility`.
    let shut = "public *.txt\nprivate plans/**\n";
    let e = E::new(shut);
    // Unchanged, they are no question for one without the vault.
    e.put("a.txt", "2\n");
    skip(&e, agent(), false).unwrap();
    e.put("a.txt", "3\n");
    skip(&e, agent(), false).unwrap();
    e.rules("public *.txt\n");
    e.put("a.txt", "4\n");
    for yes in [false, true] {
        let no = skip(&e, agent(), yes).expect_err("opened");
        assert!(
            matches!(no, RepoError::RulesOpen(_) | RepoError::Governance(_)),
            "{no}"
        );
    }
    skip(&e, person(), true).unwrap();
    e.put("a.txt", "5\n");
    skip(&e, agent(), false).unwrap();
    // Opened further, that is a new question.
    e.rules("public *.txt\npublic *.md\n");
    e.put("a.txt", "6\n");
    skip(&e, agent(), false).unwrap_err();

    #[cfg(unix)]
    {
        let e = E::new(SHUT);
        let far = e.root.parent().unwrap().join("rules");
        fs::write(&far, OPEN).unwrap();
        e.rm(".sc-visibility");
        std::os::unix::fs::symlink(&far, e.root.join(".sc-visibility")).unwrap();
        e.asks("private plans/**");
        e.commit(person(), true).unwrap();
        e.put("a.txt", "2\n");
        e.ok(agent());
        fs::write(&far, "public **\npublic more/**\n").unwrap();
        e.put("a.txt", "3\n");
        e.asks("no rule named");
    }
}

/// Every kind of rule means its pattern in full, or says that it cannot.
#[test]
fn patterns_in_rules_mean_all_that_they_say() {
    let e = E::new("public **\nprivate {,old-}secret/**\nnever draft?\n");
    e.put("secret/k", "the key to it all\n");
    e.put("old-secret/k", "the key to it all, before\n");
    e.put("draft\u{e9}", "not for anyone\n");
    e.ok(agent());
    let head = e.repo.head().unwrap().unwrap();
    let snap = e.repo.diff(None, &head, Some(&e.vault)).unwrap();
    let class = |p: &str| snap.iter().find(|c| c.path == p).map(|c| c.class);
    assert_eq!(class("a.txt"), Some(sc::policy::Class::Public));
    assert_eq!(class("secret/k"), Some(sc::policy::Class::Private));
    assert_eq!(class("old-secret/k"), Some(sc::policy::Class::Private));
    assert_eq!(class("draft\u{e9}"), None);

    // Everything but `k` and `K`, so also but the Kelvin sign's other cases:
    // that is nothing, and a rule that closes nothing is refused.
    e.rules("public **\nprivate s/[!\u{1}-JL-jl-\u{10ffff}]/**\n");
    let no = e.commit(person(), false).unwrap_err().to_string();
    assert!(no.contains("line 2"), "{no}");
    e.rules("public **\nprivate {,old-}secret/**\nnever draft?\n");

    // The rules of `.sc-governance`: refused when they are new, and never
    // read as less than they say.
    let gov = |s: &str| {
        e.put(".sc-governance", &format!("branch main\n{s}\n"));
        e.commit(person(), false).map_err(|e| e.to_string())
    };
    for (rule, about) in [
        ("protect ./build/**", "would match nothing"),
        ("tests a//b", "would match nothing"),
        ("holdout build\\x", "use / between folders"),
        ("agent-deny * C#/**", "is a comment"),
        ("owner ../x p", "would match nothing"),
        ("protect {a,b", "other half"),
    ] {
        let no = gov(rule).expect_err(rule);
        assert!(no.contains(about), "{rule}: {no}");
    }
}

/// `sc` and `git` in the folders `r` and `g`.
struct Two(tempfile::TempDir);

impl Two {
    fn new() -> Two {
        let t = Two(tempfile::tempdir().unwrap());
        for d in ["g", "r"] {
            fs::create_dir_all(t.0.path().join(d)).unwrap();
        }
        t.git(&["init", "-q", "-b", "main"]);
        t.ok(&["init"]);
        t
    }
    fn put(&self, p: &str, s: &str) {
        fs::write(self.0.path().join(p), s).unwrap();
    }
    fn run(&self, dir: &str, program: &str, args: &[&str]) -> (bool, String) {
        let o = std::process::Command::new(program)
            .current_dir(self.0.path().join(dir))
            .args(args)
            .env("SC_PERSON", "p")
            .env_remove("SC_AGENT")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        let said = [o.stdout, o.stderr].concat();
        (o.status.success(), String::from_utf8_lossy(&said).into())
    }
    fn sc(&self, args: &[&str]) -> (bool, String) {
        self.run("r", env!("CARGO_BIN_EXE_sc"), args)
    }
    fn ok(&self, args: &[&str]) {
        let (ok, said) = self.sc(args);
        assert!(ok, "{args:?}: {said}");
    }
    fn git(&self, args: &[&str]) {
        let who = ["-c", "user.name=t", "-c", "user.email=t@studio.example"];
        let (ok, said) = self.run("g", "git", &[&who, args].concat());
        assert!(ok, "{args:?}: {said}");
    }
    fn git_commit(&self, m: &str) {
        self.git(&["add", "."]);
        self.git(&["commit", "-q", "-m", m]);
    }
}

/// A pattern that nothing can match is refused when it is written, not when
/// it comes with a merge: that would hold up everyone but the one who can
/// put it right.
#[test]
fn a_merge_brings_older_rules_as_they_are() {
    let t = Two::new();
    t.put("g/.sc-visibility", OPEN);
    t.put("r/.sc-visibility", OPEN);
    t.git_commit("first");
    t.ok(&["git", "import", "../g"]);
    t.ok(&["switch", "-c", "mine"]);
    t.put("r/mine.txt", "mine\n");
    t.ok(&["commit", "-m", "mine"]);
    t.ok(&["switch", "main"]);
    let old = "branch main\nprotect ./build/**\n";
    t.put("g/.sc-governance", old);
    t.git_commit("rules of an older sc");
    t.ok(&["git", "import", "../g"]);
    t.ok(&["switch", "mine"]);
    t.ok(&["merge", "main"]);
    // Written again, it is refused, and says where.
    t.put("r/.sc-governance", &format!("{old}protect src/**\n"));
    let (ok, said) = t.sc(&["commit", "-m", "more"]);
    assert!(
        !ok && said.contains("line 2") && said.contains("./build"),
        "{said}"
    );
}

/// A branch that shares nothing with this one: nobody here was asked about
/// its rules.
#[test]
fn rules_of_a_branch_from_nowhere_are_asked_about() {
    let t = Two::new();
    t.put("g/.sc-visibility", SHUT);
    t.put("r/.sc-visibility", SHUT);
    t.git_commit("first");
    t.git(&["checkout", "-q", "--orphan", "other"]);
    t.put("g/.sc-visibility", OPEN);
    t.git_commit("open");
    t.git(&["checkout", "-q", "main"]);
    let (ok, said) = t.sc(&["git", "import", "../g"]);
    assert!(!ok && said.contains("waits       other"), "{said}");
    assert!(said.contains("There is no other yet"), "{said}");
    // A yes for that branch is none for `main`.
    t.ok(&["git", "import", "../g", "--allow-exposure"]);
    let (_, said) = t.sc(&["merge", "other"]);
    let (ok, took) = t.sc(&["resolve", ".sc-visibility", "--take", "theirs"]);
    assert!(ok, "{said}{took}");
    let (ok, said) = t.sc(&["commit", "-m", "merged"]);
    assert!(!ok && said.contains("private plans/**"), "{said}");
}

/// A branch from before the rules closed something merges the closed side,
/// keeps its own open rules, and goes back into `main` (review of this).
#[test]
fn a_merge_that_keeps_older_open_rules_asks() {
    let e = E::new(OPEN);
    e.repo.create_branch("b", None, &agent()).unwrap();
    e.put("a.txt", "main\n");
    e.rules(SHUT);
    e.ok(person());
    e.repo.switch("b", Some(&e.vault), false, &agent()).unwrap();
    e.put("a.txt", "b\n");
    e.ok(agent());
    e.repo.merge("main", &agent(), Some(&e.vault)).unwrap();
    e.put("a.txt", "both\n");
    e.rules(OPEN);
    e.asks("private plans/**");
    // With the closed ones it goes through, both ways.
    e.rules(SHUT);
    e.ok(agent());
    e.repo
        .switch("main", Some(&e.vault), false, &agent())
        .unwrap();
    e.repo.merge("b", &agent(), Some(&e.vault)).unwrap();
}

/// A Git commit opens the rules. The import keeps what came in, and `main`
/// where it was, until a person agrees.
#[test]
fn an_import_that_opens_the_rules_waits_for_a_person() {
    let t = Two::new();
    t.put("g/.sc-visibility", SHUT);
    t.put("r/.sc-visibility", SHUT);
    t.git_commit("shut");
    t.ok(&["git", "import", "../g"]);
    t.put("g/.sc-visibility", OPEN);
    t.git_commit("open");
    let now = || t.sc(&["cat", "main", ".sc-visibility"]).1;
    for args in [
        &[
            "--agent",
            "bot",
            "git",
            "import",
            "../g",
            "--allow-exposure",
        ][..],
        &["git", "import", "../g"],
    ] {
        let (ok, said) = t.sc(args);
        assert!(!ok && said.contains("private plans/**"), "{said}");
        assert!(said.contains("waits"), "{said}");
        assert_eq!(now(), SHUT);
        assert_eq!(t.sc(&["status"]).1, "on branch main\nnothing changed\n");
    }
    t.ok(&["git", "import", "../g", "--allow-exposure"]);
    assert_eq!(now(), OPEN);
}

/// The same yes would also store what was never to be stored.
#[test]
fn a_question_about_files_names_those_for_the_vault_too() {
    let e = E::new("public **\nnever a/**\nnever b/**\n");
    e.put("a/one.txt", "the first of the two\n");
    e.put("b/two.txt", "the second of the two\n");
    e.rules("public **\nprivate b/**\n");
    let no = e.commit(person(), false).unwrap_err().to_string();
    for part in [
        "a/one.txt",
        "`never a/**`",
        "1 file(s) that were never stored",
        "b/two.txt",
    ] {
        assert!(no.contains(part), "{part}: {no}");
    }
}

/// The real program (second review of this).
mod by_hand {
    use super::{OPEN, SHUT};
    use std::{
        fs,
        path::Path,
        process::{Command, Output},
    };

    fn sc(top: &Path, d: &Path, a: &[&str]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
        for (k, _) in std::env::vars().filter(|(k, _)| k.starts_with("SC_")) {
            c.env_remove(k);
        }
        c.args(a)
            .current_dir(d)
            .env("HOME", top)
            .env("SC_PERSON", "pat")
            .output()
            .unwrap()
    }
    fn ok(top: &Path, d: &Path, a: &[&str]) {
        let o = sc(top, d, a);
        assert!(
            o.status.success(),
            "{a:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    fn rules(top: &Path, d: &Path) -> String {
        String::from_utf8(sc(top, d, &["cat", "main", ".sc-visibility"]).stdout).unwrap()
    }
    /// An agent brings in what a person closed, and takes "its own" move back.
    #[test]
    fn hole_an_agent_undoes_a_closing_that_it_only_brought() {
        for way in ["merge", "pull", "push"] {
            let t = tempfile::tempdir().unwrap();
            let (top, d, hub, c2) = (
                t.path(),
                t.path().join("r"),
                t.path().join("hub"),
                t.path().join("c2"),
            );
            ok(top, top, &["init", "r"]);
            fs::write(d.join("x"), "1\n").unwrap();
            fs::write(d.join(".sc-visibility"), OPEN).unwrap();
            ok(top, &d, &["commit", "-m", "open"]);
            ok(top, &d, &["init", "--bare", "../hub"]);
            ok(top, &d, &["remote", "../hub"]);
            ok(top, &d, &["push", "main"]);
            ok(top, &d, &["clone", "../hub", "../c2"]);
            if way == "merge" {
                ok(top, &d, &["switch", "-c", "side"]);
            }
            fs::write(d.join(".sc-visibility"), SHUT).unwrap();
            ok(top, &d, &["commit", "-m", "a person closes p"]);
            let at = match way {
                "merge" => {
                    ok(top, &d, &["switch", "main"]);
                    ok(top, &d, &["--agent", "bot", "merge", "side"]);
                    &d
                }
                "pull" => {
                    ok(top, &d, &["push", "main"]);
                    ok(top, &c2, &["--agent", "bot", "pull"]);
                    &c2
                }
                _ => {
                    ok(top, &d, &["--agent", "bot", "push", "main"]);
                    &hub
                }
            };
            assert_eq!(rules(top, at), SHUT, "{way}");
            let o = sc(top, at, &["--agent", "bot", "undo"]);
            assert_eq!(rules(top, at), SHUT, "{way}: opened, and nobody was asked");
            assert!(!o.status.success());
        }
    }

    /// A person is told all that their yes will open, not only the files.
    #[test]
    fn the_question_names_the_rules_beside_the_files() {
        let t = tempfile::tempdir().unwrap();
        let (top, d) = (t.path(), t.path().join("r"));
        ok(top, top, &["init", "r"]);
        fs::write(d.join("a"), "long enough to be known\n").unwrap();
        fs::write(
            d.join(".sc-visibility"),
            "public **\nnever a\nprivate q/**\n",
        )
        .unwrap();
        ok(top, &d, &["commit", "-m", "shut"]);
        fs::write(d.join(".sc-visibility"), OPEN).unwrap();
        let o = sc(top, &d, &["commit", "-m", "open"]);
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(
            !o.status.success() && said.contains("private q/**"),
            "{said}"
        );
    }

    /// All that one yes covers, however much it is; and it is told afterwards too.
    #[test]
    fn a_yes_is_shown_whole_before_and_after() {
        let t = tempfile::tempdir().unwrap();
        let (top, d) = (t.path(), t.path().join("r"));
        ok(top, top, &["init", "r"]);
        fs::create_dir_all(d.join("art/new")).unwrap();
        for i in 0..30 {
            fs::write(
                d.join(format!("art/new/{i}")),
                format!("drawing number {i}\n"),
            )
            .unwrap();
        }
        fs::write(d.join("x"), "1\n").unwrap();
        fs::write(
            d.join(".sc-visibility"),
            "public **\nnever art/**\nprivate q/**\n",
        )
        .unwrap();
        ok(top, &d, &["commit", "-m", "shut"]);
        fs::write(d.join(".sc-visibility"), OPEN).unwrap();
        let o = sc(top, &d, &["commit", "-m", "open"]);
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        for part in [
            "30 file(s)",
            " and 10 more. Mark them",
            "not named: 10 in art/new/",
            "never art/**",
            "private q/**",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
        fs::write(d.join(".sc-visibility"), OPEN).unwrap();
        let o = sc(top, &d, &["commit", "-m", "open", "--allow-exposure"]);
        let said = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(
            o.status.success() && said.contains("private q/**"),
            "{said}"
        );
        assert_eq!(
            said.matches("now public (confirmed): art/").count(),
            30,
            "{said}"
        );

        // By a merge, the flag comes before any question.
        ok(top, &d, &["switch", "-c", "side"]);
        fs::write(d.join(".sc-visibility"), SHUT).unwrap();
        ok(top, &d, &["commit", "-m", "shut again"]);
        ok(top, &d, &["switch", "main"]);
        ok(top, &d, &["--agent", "bot", "merge", "side"]);
        // A person's own move, but not only their own commits.
        let o = sc(top, &d, &["undo"]);
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(
            !o.status.success() && said.contains("private plans/**"),
            "{said}"
        );
        let o = sc(top, &d, &["undo", "--allow-exposure", "--json"]);
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "{said}");
        assert!(
            said.contains("now public (confirmed): what `private plans/**`"),
            "{said}"
        );
    }
}

/// Rules that stop storing private files ask first, and one yes is for all
/// that they do.
#[test]
fn a_question_about_dropped_files_names_the_rest_too() {
    let e = E::new(&format!("{SHUT}private keep/**\nnever own/**\n"));
    e.put("plans/a.md", "the plan for one reader\n");
    e.put("keep/b.md", "kept for a few\n");
    e.put("own/c.md", "never to be stored\n");
    e.ok(person());
    e.rules("public **\nnever plans/**\nprivate own/**\n");
    for by in [person(), agent()] {
        let said = e.commit(by, false).unwrap_err().to_string();
        for part in [
            "`never` for 1 private file(s) this repository holds: plans/a.md",
            "makes 1 file(s) public that were not: keep/b.md",
            "puts 1 file(s) that were never stored into the vault: own/c.md",
            "make public what `private keep/**` kept closed",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
    assert!(e.commit(agent(), true).is_err());
    e.commit(person(), true).unwrap();
}
