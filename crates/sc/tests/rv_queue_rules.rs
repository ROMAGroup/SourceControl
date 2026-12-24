//! What waits in line opens a rule, and nobody was asked: it does not land.
//! Where the rules are private, the queue, which everyone can read, does not
//! quote them, and says everything else as before.
mod queue_common;
use queue_common::*;
use sc::crypto::Key;
use sc::repo::{CommitOpts, ImportOpts, Lander, LanderOpts, QueueState, Repo};
use sc::vault::Vault;
use std::path::Path;
use std::{fs, process::Command};

struct Vaults(tempfile::TempDir, Key);

impl Vaults {
    fn new() -> Vaults {
        let s = Vaults(tempfile::tempdir().unwrap(), Key::generate().unwrap());
        for n in ["v", "hub", "bench"] {
            Vault::init(&s.0.path().join(n), &s.1).unwrap();
        }
        s
    }

    fn open(&self, n: &str) -> Vault {
        Vault::open(&self.0.path().join(n), &self.1).unwrap()
    }

    /// Works through the line, then gives all that the queue wrote.
    fn land(&self, hub: &Path) -> String {
        let bench = self.0.path().join("at");
        let (b, h) = (Some(self.open("bench")), Some(self.open("hub")));
        let (o, by) = (LanderOpts::default(), person("ops"));
        drain(&mut Lander::start(hub, &bench, o, &by, None, b, h).unwrap());
        ["state.json", "log.jsonl"]
            .iter()
            .map(|f| fs::read_to_string(hub.join(".sc/queue").join(f)).unwrap())
            .collect()
    }
}

/// Queues a branch with these rules, commit by commit, for a main with the
/// rules `shut`. It is sent back, and only when `read` does the queue name
/// the rule about `buyout`.
fn sent_back(shut: &str, commits: &[String], approve: bool, read: bool) {
    let vaults = Vaults::new();
    let (v, hv) = (vaults.open("v"), vaults.open("hub"));
    let d = tempfile::tempdir().unwrap();
    let (g, root, hub) = (d.path().join("g"), d.path().join("w"), d.path().join("hub"));
    fs::create_dir_all(g.join("keep")).unwrap();
    fs::create_dir_all(&root).unwrap();
    let git = |a: &[&str]| {
        let o = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@studio.example"])
            .args(a)
            .current_dir(&g)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
    };
    let save = |at: &Path, rules: &str| fs::write(at.join(".sc-visibility"), rules).unwrap();
    git(&["init", "-q", "-b", "main"]);
    save(&g, shut);
    let bob = Key::generate().unwrap();
    let mut gov = format!("{}\n", check());
    if approve {
        let key = sc::gov::public_key_hex(&bob).unwrap();
        gov += &format!("branch main\napprover bob {key}\n");
    }
    fs::write(g.join(".sc-governance"), gov).unwrap();
    fs::write(g.join("keep/note"), "a note\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "shut"]);
    let w = Repo::init(&root).unwrap();
    save(&root, shut);
    let (ann, bot, opts) = (person("ann"), agent("bot"), ImportOpts::default());
    w.import_git(&g, &opts, &ann, Some(&v)).unwrap();
    Repo::init_bare(&hub, None).unwrap();
    w.push(&hub, "main", &ann, Some(&v), Some(&hv)).unwrap();
    w.set_remote(&hub).unwrap();
    git(&["checkout", "-qb", "side"]);
    for (n, rules) in commits.iter().enumerate() {
        save(&g, rules);
        git(&["commit", "-qam", &n.to_string()]);
    }
    // (A Git commit's rules are never more open than those here.)
    save(&root, commits.last().unwrap());
    // The import asks a person too; what they say there is not for `main`.
    let mut agreed = Repo::open(&root).unwrap();
    agreed.confirm_exposure();
    agreed.import_git(&g, &opts, &ann, Some(&v)).unwrap();
    agreed
        .push(&hub, "side", &ann, Some(&v), Some(&hv))
        .unwrap();
    save(&root, shut);
    let e = w.queue_add("side", "main", "", &bot, Some(&v), Some(&hv));
    let id = e.unwrap().id;
    if approve {
        let by = person("bob");
        w.approve("side", "main", &bob, "bob", false, "read", &by)
            .unwrap();
        w.push(&hub, "side", &by, Some(&v), Some(&hv)).unwrap();
    }
    let tip = || Repo::open(&hub).unwrap().branches().unwrap()["main"].clone();
    let before = tip();
    let written = vaults.land(&hub);
    assert_eq!(tip(), before, "main got open rules, and nobody was asked");
    assert_eq!(w.queue_entry(id).unwrap().state, QueueState::SentBack);
    assert_eq!(
        written.contains("buyout"),
        read,
        "{shut:?} {commits:?} {written}"
    );
    assert_eq!(written.contains("sc merge side"), !read, "{written}");
}

#[test]
fn the_queue_lands_no_opened_rules_and_quotes_no_private_ones() {
    let mine = "private .sc-visibility\n";
    let keep = "private keep/**\n";
    // What the rules begin with on main, in the branch's first commit and in
    // its last, and whether a refusal may be read.
    for (main, first, side, read) in [
        ("", "", "", true),
        // Another private file changes nothing.
        (keep, keep, keep, true),
        (mine, mine, mine, false),
        (mine, "", "", false),
        ("", "", mine, false),
        ("", mine, "", false),
        // Private files on main, whose rules anyone can read, hide no others.
        (keep, "", &format!("{keep}{mine}"), false),
    ] {
        let shut = format!("public **\n{main}private buyout/**\n");
        let open = format!("public **\n{side}");
        let commits = [format!("{shut}{first}# first\n"), open];
        sent_back(&shut, &commits, false, read);
    }
}

/// The same where only the last merge finds it: a person approved the commit,
/// so it is tested as itself. (Agreeing to the rules is another question.)
#[test]
fn an_approved_change_quotes_no_private_rules_either() {
    let shut = "public **\nprivate keep/**\nprivate a/**\n";
    for mine in ["", "private .sc-visibility\n"] {
        let open = format!("public **\nprivate keep/**\n{mine}private a/**\npublic a/buyout/**\n");
        sent_back(shut, &[open], true, mine.is_empty());
    }
}

/// Main made its rules private after the branch parted: the merge of the two
/// is refused, by a rule that only main has.
#[test]
fn rules_that_main_made_private_since_are_not_quoted() {
    let vaults = Vaults::new();
    let (v, hv) = (vaults.open("v"), vaults.open("hub"));
    let base = "public **\nprivate keep/**\n# 1\n# 2\n# 3\n# 4\n# 5\n# 6\n";
    let q = Q::with(base, &format!("{}\n", check()), Some((&v, &hv)));
    let ann = person("ann");
    let write = |branch: &str, rules: &str| {
        q.w.switch("main", Some(&v), false, &ann).unwrap();
        if branch != "main" {
            q.w.switch(branch, Some(&v), true, &ann).unwrap();
        }
        let root = q.w.root();
        fs::create_dir_all(root.join("keep")).unwrap();
        fs::write(root.join("keep/note"), "a note\n").unwrap();
        fs::write(root.join(".sc-visibility"), rules).unwrap();
        let o = CommitOpts {
            message: branch.into(),
            by: ann.clone(),
            ..Default::default()
        };
        q.w.commit(&o, Some(&v)).unwrap();
    };
    write("side", &format!("{base}public plans/*.md\n"));
    let closed = "# 1\nprivate .sc-visibility\nprivate plans/buyout.md\n";
    write("main", &base.replace("# 1\n", closed));
    q.w.push(&q.hub, "main", &ann, Some(&v), Some(&hv)).unwrap();
    let e = q.w.queue_add("side", "main", "", &ann, Some(&v), Some(&hv));
    let (id, before) = (e.unwrap().id, q.tip());
    let written = vaults.land(&q.hub);
    assert_eq!(q.tip(), before);
    assert_eq!(q.state(id), QueueState::SentBack);
    assert!(!written.contains("buyout"), "{written}");
    assert!(written.contains("sc merge side"), "{written}");
}

/// Private rules are no reason to keep quiet about anything else.
#[test]
fn private_rules_leave_the_other_reasons_readable() {
    let vaults = Vaults::new();
    let (v, hv) = (vaults.open("v"), vaults.open("hub"));
    let rules = "public start\npublic bad\npublic .sc-governance\n";
    let q = Q::with(rules, &format!("{}\n", check()), Some((&v, &hv)));
    let ann = person("ann");
    let write = |from: &str, branch: &str, file: &str, text: &str| {
        q.w.switch(from, Some(&v), false, &ann).unwrap();
        if branch != from {
            q.w.switch(branch, Some(&v), true, &ann).unwrap();
        }
        fs::write(q.w.root().join(file), text).unwrap();
        let o = CommitOpts {
            message: branch.into(),
            by: ann.clone(),
            ..Default::default()
        };
        q.w.commit(&o, Some(&v)).unwrap();
    };
    write("main", "conflict", "start", "theirs\n");
    write("main", "check-failed", "bad", "bad\n");
    write("main", "refused", ".sc-governance", "# no check\n");
    write("main", "main", "start", "ours\n");
    q.w.push(&q.hub, "main", &ann, Some(&v), Some(&hv)).unwrap();
    let says = [
        ("conflict", "the same places"),
        ("check-failed", "fails the check"),
        ("refused", "no `check` line left"),
    ];
    let ids = says.map(|(b, _)| {
        let e = q.w.queue_add(b, "main", "", &ann, Some(&v), Some(&hv));
        e.unwrap().id
    });
    vaults.land(&q.hub);
    for ((kind, words), id) in says.iter().zip(ids) {
        let why = q.entry(id).why.unwrap();
        assert_eq!(why.kind, *kind, "{why:?}");
        assert!(why.summary.contains(words), "{why:?}");
    }
    assert_eq!(q.entry(ids[0]).why.unwrap().files, ["start"]);
}
