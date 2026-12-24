//! History and governance: functional tests plus attacks (`t4x_...` names
//! match threat ids in docs/security/threat-model.md).

mod addrules;

use sc::crypto::Key;
use sc::gov;
use sc::repo::{By, CommitOpts, Repo, RepoError};
use sc::vault::Vault;
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    _d: tempfile::TempDir,
    root: PathBuf,
    vault: Vault,
    repo: Repo,
}

fn env(policy: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let vault = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
    let repo = Repo::init(&root).unwrap();
    fs::write(root.join(".sc-visibility"), policy).unwrap();
    Env {
        _d: d,
        root,
        vault,
        repo,
    }
}

fn put(e: &Env, p: &str, s: &str) {
    let f = e.root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

fn agent(a: &str, p: &str) -> By {
    By {
        person: Some(p.into()),
        agent: Some(a.into()),
        model: Some("m".into()),
    }
}

fn commit(e: &Env, msg: &str, by: By) -> Result<String, RepoError> {
    e.repo
        .commit(
            &CommitOpts {
                message: msg.into(),
                by,
                ..Default::default()
            },
            Some(&e.vault),
        )
        .map(|r| r.id)
}

fn all_files(p: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    for e in fs::read_dir(p).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(all_files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn commit_branch_merge_and_history_round_trip() {
    let e = env("public **\nprivate design/**\n");
    put(&e, "src/a.rs", "1\n2\n3\n4\n5\n");
    put(&e, "design/plot.md", "plan\n");
    let c1 = commit(&e, "first", person("p")).unwrap();
    e.repo
        .switch("feat", Some(&e.vault), true, &person("p"))
        .unwrap();
    put(&e, "src/a.rs", "1\n2\n3\n4\nFIVE\n");
    put(&e, "design/plot.md", "plan v2\n");
    commit(&e, "feat", agent("claude", "p")).unwrap();
    e.repo
        .switch("main", Some(&e.vault), false, &person("p"))
        .unwrap();
    assert_eq!(
        fs::read_to_string(e.root.join("design/plot.md")).unwrap(),
        "plan\n"
    );
    put(&e, "src/a.rs", "ONE\n2\n3\n4\n5\n");
    commit(&e, "main edit", person("p")).unwrap();
    let m = e.repo.merge("feat", &person("p"), Some(&e.vault)).unwrap();
    assert_eq!(m.outcome, "merged");
    assert_eq!(
        fs::read_to_string(e.root.join("src/a.rs")).unwrap(),
        "ONE\n2\n3\n4\nFIVE\n"
    );
    assert_eq!(
        fs::read_to_string(e.root.join("design/plot.md")).unwrap(),
        "plan v2\n"
    );
    let log = e.repo.log(&e.repo.head().unwrap().unwrap(), 100).unwrap();
    assert_eq!(log.len(), 4);
    assert_eq!(log.last().unwrap().0, c1);
    assert!(e.repo.status().unwrap().is_empty());
    assert!(e.repo.fsck().unwrap().is_empty());
}

#[test]
fn conflicting_edits_wait_for_a_person_and_abort_restores() {
    let e = env("public **\n");
    put(&e, "a.txt", "x\n");
    commit(&e, "1", person("p")).unwrap();
    e.repo.switch("b", None, true, &person("p")).unwrap();
    put(&e, "a.txt", "theirs\n");
    put(&e, "new.txt", "from b\n");
    commit(&e, "b", person("p")).unwrap();
    e.repo.switch("main", None, false, &person("p")).unwrap();
    put(&e, "a.txt", "ours\n");
    commit(&e, "main", person("p")).unwrap();
    let m = e.repo.merge("b", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "conflicts");
    assert!(
        fs::read_to_string(e.root.join("a.txt"))
            .unwrap()
            .contains("<<<<<<< ours")
    );
    e.repo.merge_abort(None).unwrap();
    assert_eq!(fs::read_to_string(e.root.join("a.txt")).unwrap(), "ours\n");
    assert!(!e.root.join("new.txt").exists());
    assert!(e.repo.status().unwrap().is_empty());
}

/// Audit 2026-12-17 (C3): `sc commit` after a conflicted merge stored the
/// conflict markers as the file. A file the merge left with markers must be
/// settled (edited or `sc resolve`) before the merge commits.
#[test]
fn commit_refuses_a_file_still_holding_this_merges_markers() {
    let e = env("public **\nprivate secret/**\n");
    put(&e, "a.txt", "x\n");
    put(&e, "secret/s.txt", "x\n");
    commit(&e, "1", person("p")).unwrap();
    e.repo
        .switch("feat", Some(&e.vault), true, &person("p"))
        .unwrap();
    put(&e, "a.txt", "theirs\n");
    put(&e, "secret/s.txt", "theirs\n");
    commit(&e, "b", person("p")).unwrap();
    e.repo
        .switch("main", Some(&e.vault), false, &person("p"))
        .unwrap();
    put(&e, "a.txt", "ours\n");
    put(&e, "secret/s.txt", "ours\n");
    commit(&e, "main", person("p")).unwrap();
    let main_before = e.repo.resolve("main").unwrap();
    let m = e.repo.merge("feat", &person("p"), Some(&e.vault)).unwrap();
    assert_eq!(m.outcome, "conflicts");

    // Untouched markers: refused, nothing committed, merge still open.
    let err = commit(&e, "merge", person("p")).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("a.txt") && msg.contains("marker"), "{msg}");
    assert!(msg.contains("secret/s.txt"), "private files too: {msg}");
    assert_eq!(e.repo.resolve("main").unwrap(), main_before);
    assert_eq!(e.repo.merging().as_deref(), Some("feat"));

    // Half settled: one block of markers left in a file is still refused.
    let half = fs::read_to_string(e.root.join("a.txt"))
        .unwrap()
        .replace("<<<<<<< ours\n", "");
    put(&e, "a.txt", &half);
    e.repo
        .resolve_conflict("secret/s.txt", sc::merge::Take::Theirs, Some(&e.vault))
        .unwrap();
    let msg = commit(&e, "merge", person("p")).unwrap_err().to_string();
    assert!(
        msg.contains("a.txt") && !msg.contains("secret/s.txt"),
        "{msg}"
    );

    // Settled by hand: the merge commits.
    put(&e, "a.txt", "ours and theirs\n");
    commit(&e, "merge", person("p")).unwrap();
    assert_eq!(e.repo.merging(), None);
    let head = e.repo.resolve("main").unwrap();
    let c = e.repo.read_commit(&head).unwrap();
    assert_eq!(c.parents.len(), 2);
}

/// Audit 2026-12-17 (C1): a public file too large to read back was
/// committed, and then `cat`, `clone` and `switch` failed on that history
/// for good. Commit refuses it up front, before reading it.
/// Linux only: the test file is sparse, which Linux file systems keep
/// without writing it to disk. (The limit was 2 GiB until files were
/// streamed; the rule is the same.)
#[cfg(target_os = "linux")]
#[test]
fn commit_refuses_a_public_file_too_large_to_read_back() {
    let e = env("public **\n");
    put(&e, "a.txt", "x\n");
    commit(&e, "1", person("p")).unwrap();
    let head = e.repo.resolve("main").unwrap();
    let f = fs::File::create(e.root.join("big.bin")).unwrap();
    f.set_len(sc::repo::MAX_FILE + 1).unwrap();
    drop(f);
    let msg = commit(&e, "big", person("p")).unwrap_err().to_string();
    assert!(
        msg.contains("big.bin") && msg.contains("too large"),
        "{msg}"
    );
    assert_eq!(e.repo.resolve("main").unwrap(), head);
}

#[test]
fn undo_moves_the_branch_back_and_again_redoes_without_touching_files() {
    let e = env("public **\n");
    put(&e, "a", "1");
    let c1 = commit(&e, "1", person("p")).unwrap();
    put(&e, "a", "2");
    let c2 = commit(&e, "2", person("p")).unwrap();
    e.repo.undo(&person("p"), None).unwrap();
    assert_eq!(e.repo.head().unwrap().unwrap(), c1);
    assert_eq!(fs::read_to_string(e.root.join("a")).unwrap(), "2");
    e.repo.undo(&person("p"), None).unwrap();
    assert_eq!(e.repo.head().unwrap().unwrap(), c2);
    assert!(e.repo.audit().unwrap().ok);
}

/// T40: a crash mid-commit (objects written, branch not moved, temp files
/// left behind) leaves the old history readable and healthy.
#[test]
fn t40_crash_mid_commit_keeps_history_readable() {
    let e = env("public **\n");
    put(&e, "a", "1");
    let c1 = commit(&e, "1", person("p")).unwrap();
    // Simulate the crash: new objects exist (a later commit was being
    // written), a half-written temp file sits next to them, refs unchanged.
    let shard = e.root.join(".sc/objects/00");
    fs::create_dir_all(&shard).unwrap();
    fs::write(shard.join(".tmp-deadbeef"), b"half").unwrap();
    let refs_before = fs::read(e.root.join(".sc/refs.json")).unwrap();
    put(&e, "a", "2");
    // A commit that fails after writing objects: a public secret is checked
    // before objects, so use the vault-less private path instead.
    put(&e, "private.bin", "p");
    fs::write(
        e.root.join(".sc-visibility"),
        "public **\nprivate private.bin\n",
    )
    .unwrap();
    assert!(matches!(
        e.repo.commit(
            &CommitOpts {
                message: "x".into(),
                by: person("p"),
                ..Default::default()
            },
            None
        ),
        Err(RepoError::NeedVault(_))
    ));
    assert_eq!(fs::read(e.root.join(".sc/refs.json")).unwrap(), refs_before);
    assert_eq!(e.repo.head().unwrap().unwrap(), c1);
    assert!(e.repo.fsck().unwrap().is_empty(), "{:?}", e.repo.fsck());
    // A torn journal line (crash while appending) is reported, and the
    // next entry starts on its own line so the chain continues.
    let j = e.root.join(".sc/journal.jsonl");
    let mut raw = fs::read(&j).unwrap();
    raw.extend_from_slice(b"{\"time\":1,\"bra");
    fs::write(&j, raw).unwrap();
    fs::write(e.root.join(".sc-visibility"), "public **\n").unwrap();
    commit(&e, "after crash", person("p")).unwrap();
    let a = e.repo.audit().unwrap();
    assert_eq!(a.entries, 2);
    assert_eq!(a.problems.len(), 1, "{:?}", a.problems);
    assert!(a.problems[0].contains("not a journal entry"));
}

/// T41: a damaged or swapped object is an error, never wrong data.
#[test]
fn t41_corrupt_objects_are_detected() {
    let e = env("public **\n");
    put(&e, "a", "hello");
    commit(&e, "1", person("p")).unwrap();
    let objs = all_files(&e.root.join(".sc/objects"));
    for o in &objs {
        let orig = fs::read(o).unwrap();
        let mut bad = orig.clone();
        let n = bad.len() - 1;
        bad[n] ^= 1;
        fs::write(o, &bad).unwrap();
        assert!(
            !e.repo.fsck().unwrap().is_empty(),
            "{} damage missed",
            o.display()
        );
        fs::write(o, &orig).unwrap();
    }
    // Swap two objects: ids no longer match contents.
    let (a, b) = (fs::read(&objs[0]).unwrap(), fs::read(&objs[1]).unwrap());
    fs::write(&objs[0], &b).unwrap();
    fs::write(&objs[1], &a).unwrap();
    assert!(e.repo.fsck().unwrap().len() >= 2);
    // Whichever two were swapped, reading them back fails: every object
    // (commit, tree, blobs) is reached by one of these reads.
    // A fresh handle: one that already read these objects keeps the
    // checked copies it read.
    let fresh = Repo::open(&e.root).unwrap();
    let head = fresh.head().unwrap().unwrap();
    let reads = [
        fresh.log(&head, 10).is_err(),
        fresh.status().is_err(),
        fresh.read_file(&head, "a", None).is_err(),
        fresh.read_file(&head, ".sc-visibility", None).is_err(),
    ];
    assert!(reads.iter().filter(|x| **x).count() >= 1, "{reads:?}");
}

/// T42: a tree written by a hostile client names paths outside the working
/// tree (`..`, absolute, `.sc`); switching to it refuses and writes nothing.
#[test]
fn t42_hostile_tree_paths_cannot_escape() {
    for bad in [
        "../escape",
        "/abs",
        ".sc/refs.json",
        "a/../../x",
        "C:/x",
        "a\\..\\x",
        ".git/hooks/pre-commit",
        "sub/.GIT/config",
        ".sc./refs.json",
        ".SC /x",
        "CON",
        "dir/nul.txt",
        "com1.rs",
        "x/trail.",
    ] {
        let e = env("public **\n");
        put(&e, "a", "1");
        commit(&e, "1", person("p")).unwrap();
        // Forge a tree and commit by hand, as another client could.
        let tree = serde_json::json!({ "files": { bad: sc::repo::blob_id(b"pwn") } }).to_string();
        let tid = write_obj(&e.root, "tree", tree.as_bytes());
        write_obj(&e.root, "blob", b"pwn");
        let c = serde_json::json!({ "format": 1, "parents": [], "tree": tid, "message": "evil", "by": {}, "time": 1 }).to_string();
        let cid = write_obj(&e.root, "commit", c.as_bytes());
        let mut refs: serde_json::Value =
            serde_json::from_slice(&fs::read(e.root.join(".sc/refs.json")).unwrap()).unwrap();
        refs["branches"]["evil"] = cid.into();
        fs::write(e.root.join(".sc/refs.json"), refs.to_string()).unwrap();
        let r = e.repo.switch("evil", None, false, &person("p"));
        assert!(matches!(r, Err(RepoError::Corrupt(_))), "{bad}: {r:?}");
        assert!(!e.root.parent().unwrap().join("escape").exists());
        let refs: serde_json::Value =
            serde_json::from_slice(&fs::read(e.root.join(".sc/refs.json")).unwrap()).unwrap();
        assert_eq!(refs["head"], "main", "{bad}");
    }
}

fn write_obj(root: &Path, kind: &str, data: &[u8]) -> String {
    let mut full = format!("sc-{kind}\n").into_bytes();
    full.extend_from_slice(data);
    let id = sc::crypto::hex(blake3::hash(&full).as_bytes());
    let p = root.join(".sc/objects").join(&id[..2]);
    fs::create_dir_all(&p).unwrap();
    fs::write(p.join(&id[2..]), full).unwrap();
    id
}

/// T43: private files' contents and names never reach public objects or
/// the journal; never files are not stored at all.
#[test]
fn t43_private_contents_and_names_stay_out_of_public_storage() {
    let e = env("public **\nprivate design/**\n");
    put(
        &e,
        "design/boss-secret-plan.md",
        "the dragon is the king's brother",
    );
    put(&e, ".env", "TOKEN=zzz-never-stored");
    put(&e, "src/a.rs", "fn main() {}");
    commit(&e, "1", person("p")).unwrap();
    for f in all_files(&e.root.join(".sc")) {
        if f.components().any(|c| c.as_os_str() == "local") {
            continue; // client-only by design (never synced)
        }
        let raw = fs::read(&f).unwrap();
        let text = String::from_utf8_lossy(&raw);
        for needle in ["dragon", "boss-secret-plan", "zzz-never-stored", ".env"] {
            assert!(!text.contains(needle), "{needle} found in {}", f.display());
        }
    }
}

/// T44: a public file with a secret cannot be committed.
#[test]
fn t44_secret_in_public_file_is_refused() {
    let e = env("public **\n");
    put(
        &e,
        "config.py",
        &format!(
            "TOKEN = \"{}\"\n",
            ["ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ3bC5"].concat()
        ),
    );
    assert!(
        matches!(commit(&e, "x", person("p")), Err(RepoError::Blocked(f)) if f == ["config.py"])
    );
    assert!(e.repo.head().unwrap().is_none());
}

/// T24 / T45: a change to .sc-visibility that makes files public is
/// refused unless a person confirms; the commit records what was exposed.
#[test]
fn t45_policy_change_exposing_files_needs_confirmation() {
    let e = env("public **\nprivate design/**\n");
    put(&e, "design/a.md", "x");
    put(&e, "src/a.rs", "x");
    commit(&e, "1", person("p")).unwrap();
    fs::write(e.root.join(".sc-visibility"), "public **\n").unwrap();
    assert!(
        matches!(commit(&e, "expose", agent("claude", "p")), Err(RepoError::Exposure(f)) if f == ["design/a.md"])
    );
    let r = e
        .repo
        .commit(
            &CommitOpts {
                message: "expose".into(),
                by: person("p"),
                allow_exposure: true,
                ..Default::default()
            },
            Some(&e.vault),
        )
        .unwrap();
    assert_eq!(r.exposed, ["design/a.md"]);
    assert_eq!(e.repo.read_commit(&r.id).unwrap().exposed, ["design/a.md"]);
}

// ---- governance ----

struct Gov {
    e: Env,
    alice: Key,
    bob: Key,
}

fn governed(extra: &str) -> Gov {
    let e = env("public **\n");
    let alice = Key::generate().unwrap();
    let bob = Key::generate().unwrap();
    put(
        &e,
        ".sc-governance",
        &format!(
            "branch main\nowner net/** bob\nprotect build/\nagent-deny * .github/**\napprover alice {}\napprover bob {}\n{extra}",
            gov::public_key_hex(&alice).unwrap(),
            gov::public_key_hex(&bob).unwrap()
        ),
    );
    put(&e, "net/a.rs", "a\n");
    put(&e, "src/s.rs", "s\n");
    commit(&e, "init", person("alice")).unwrap();
    Gov { e, alice, bob }
}

fn feature(g: &Gov, path: &str, by: By) -> String {
    g.e.repo.switch("feat", None, true, &person("x")).unwrap();
    put(&g.e, path, "changed\n");
    let id = commit(&g.e, "change", by).unwrap();
    g.e.repo.switch("main", None, false, &person("x")).unwrap();
    id
}

#[test]
fn routine_changes_land_without_a_person() {
    let g = governed("");
    put(&g.e, "src/s.rs", "routine\n");
    commit(&g.e, "routine", agent("claude", "p")).unwrap();
    let f = feature(&g, "src/t.rs", agent("claude", "p"));
    assert_eq!(
        g.e.repo
            .merge("feat", &agent("claude", "p"), None)
            .unwrap()
            .outcome,
        "merged"
    );
    let ev = g.e.repo.evidence("main", 0, None).unwrap();
    assert!(ev.ok && ev.summary.violations == 0, "{ev:?}");
    let _ = f;
}

/// T46: protected paths need a person; agents never approve; authors do
/// not count; the right owner must approve.
#[test]
fn t46_protected_change_needs_an_owner_who_did_not_write_it() {
    let g = governed("");
    put(&g.e, "net/a.rs", "direct\n");
    assert!(matches!(
        commit(&g.e, "direct", person("bob")),
        Err(RepoError::Governance(_))
    ));
    put(&g.e, "net/a.rs", "a\n");
    let tip = feature(&g, "net/a.rs", agent("claude", "bob"));
    assert!(matches!(
        g.e.repo.merge("feat", &person("x"), None),
        Err(RepoError::Governance(_))
    ));
    // An agent cannot approve, even holding a key.
    assert!(
        g.e.repo
            .approve(
                &tip,
                "main",
                &g.bob,
                "bob",
                false,
                "",
                &agent("claude", "bob")
            )
            .is_err()
    );
    // Alice is an approver but not an owner of net/.
    g.e.repo
        .approve(&tip, "main", &g.alice, "alice", false, "", &person("alice"))
        .unwrap();
    let err =
        g.e.repo
            .merge("feat", &person("x"), None)
            .unwrap_err()
            .to_string();
    assert!(err.contains("owners"), "{err}");
    // Bob owns net/ but the commit is on his behalf: an author's approval does not count.
    g.e.repo
        .approve(
            &tip,
            "main",
            &g.bob,
            "bob",
            false,
            "",
            &person("bob-reviewer"),
        )
        .ok();
    assert!(g.e.repo.merge("feat", &person("x"), None).is_err());
}

/// T149: a rule that names everything binds everything. `protect **`,
/// `owner **` and `agent-deny * **` matched no file, so all of it landed on
/// `main` with nobody asked.
#[test]
fn t149_a_rule_for_everything_covers_everything() {
    for rule in ["protect **", "owner ** bob"] {
        let g = governed(rule);
        put(&g.e, "src/s.rs", "direct\n");
        assert!(
            matches!(
                commit(&g.e, "direct", agent("claude", "p")),
                Err(RepoError::Governance(_))
            ),
            "{rule}: committed straight onto main"
        );
        put(&g.e, "src/s.rs", "s\n");
        let tip = feature(&g, "top.txt", agent("claude", "p"));
        let go = || g.e.repo.merge("feat", &agent("claude", "p"), None);
        assert!(matches!(go(), Err(RepoError::Governance(_))), "{rule}");
        g.e.repo
            .approve(&tip, "main", &g.bob, "bob", false, "", &person("bob"))
            .unwrap();
        assert_eq!(go().unwrap().outcome, "merged", "{rule}");
    }
    let g = governed("agent-deny * **");
    put(&g.e, "top.txt", "x\n");
    assert!(matches!(
        commit(&g.e, "x", agent("claude", "p")),
        Err(RepoError::Governance(_))
    ));
    commit(&g.e, "x", person("p")).unwrap();
}

#[test]
fn owner_approval_lets_a_protected_change_land_and_evidence_shows_it() {
    let g = governed("");
    let tip = feature(&g, "net/a.rs", agent("claude", "carol"));
    g.e.repo
        .approve(
            &tip,
            "main",
            &g.bob,
            "bob",
            false,
            "read it",
            &person("bob"),
        )
        .unwrap();
    assert_eq!(
        g.e.repo
            .merge("feat", &person("carol"), None)
            .unwrap()
            .outcome,
        "merged"
    );
    let ev = g.e.repo.evidence("main", 0, None).unwrap();
    assert!(ev.ok, "{ev:?}");
    let m = &ev.commits[0];
    assert_eq!(
        (m.kind, m.protected_changes.as_slice()),
        ("merge", ["net/a.rs".to_string()].as_slice())
    );
    assert!(m.approvals.iter().any(|a| a.name == "bob" && a.valid));
}

/// T47: an edited or forged approval does not count.
#[test]
fn t47_forged_or_edited_approvals_do_not_count() {
    let g = governed("");
    let tip = feature(&g, "net/a.rs", agent("claude", "carol"));
    let mallory = Key::generate().unwrap();
    g.e.repo
        .approve(&tip, "main", &mallory, "bob", false, "", &person("mallory"))
        .unwrap();
    assert!(g.e.repo.merge("feat", &person("x"), None).is_err());
    // Edit a real approval for another commit to name this one.
    let other = g.e.repo.resolve("main").unwrap();
    let a =
        g.e.repo
            .approve(&other, "main", &g.bob, "bob", false, "", &person("bob"))
            .unwrap();
    let mut forged = a.clone();
    forged.commit = tip.clone();
    let p = g.e.root.join(".sc/approvals").join(format!("{tip}.jsonl"));
    let mut raw = fs::read(&p).unwrap();
    raw.extend_from_slice(format!("{}\n", serde_json::to_string(&forged).unwrap()).as_bytes());
    fs::write(&p, raw).unwrap();
    assert!(g.e.repo.merge("feat", &person("x"), None).is_err());
}

/// T48: an approval is for one exact commit; a later commit needs a new one.
#[test]
fn t48_new_commit_after_approval_needs_a_new_approval() {
    let g = governed("");
    let tip = feature(&g, "net/a.rs", agent("claude", "carol"));
    g.e.repo
        .approve(&tip, "main", &g.bob, "bob", false, "", &person("bob"))
        .unwrap();
    g.e.repo.switch("feat", None, false, &person("x")).unwrap();
    put(&g.e, "net/a.rs", "sneaky extra\n");
    commit(&g.e, "after approval", agent("claude", "carol")).unwrap();
    g.e.repo.switch("main", None, false, &person("x")).unwrap();
    assert!(g.e.repo.merge("feat", &person("x"), None).is_err());
}

/// T49: a branch that weakens .sc-governance cannot use its own weaker
/// rules: the protected branch's rules decide, and the governance file is
/// itself protected.
#[test]
fn t49_a_branch_cannot_approve_its_own_rules() {
    let g = governed("");
    g.e.repo.switch("feat", None, true, &person("x")).unwrap();
    let gtext = fs::read_to_string(g.e.root.join(".sc-governance")).unwrap();
    put(
        &g.e,
        ".sc-governance",
        &gtext
            .replace("branch main\n", "")
            .replace("owner net/** bob\n", ""),
    );
    put(&g.e, "net/a.rs", "pwn\n");
    // An agent cannot change the rules file at all, on any branch.
    assert!(matches!(
        commit(&g.e, "weaken", agent("claude", "carol")),
        Err(RepoError::Governance(_))
    ));
    // Even when a person does, the protected branch's own rules decide.
    commit(&g.e, "weaken", person("carol")).unwrap();
    g.e.repo.switch("main", None, false, &person("x")).unwrap();
    let err =
        g.e.repo
            .merge("feat", &person("x"), None)
            .unwrap_err()
            .to_string();
    assert!(
        err.contains(".sc-governance") || err.contains("net/a.rs"),
        "{err}"
    );
}

/// T50: editing, removing or reordering journal lines breaks the chain.
#[test]
fn t50_journal_tampering_is_detected() {
    let g = governed("");
    put(&g.e, "src/s.rs", "2\n");
    commit(&g.e, "2", person("alice")).unwrap();
    put(&g.e, "src/s.rs", "3\n");
    commit(&g.e, "3", person("alice")).unwrap();
    let j = g.e.root.join(".sc/journal.jsonl");
    let orig = fs::read_to_string(&j).unwrap();
    assert!(g.e.repo.audit().unwrap().ok);
    let lines: Vec<&str> = orig.lines().collect();
    let edited = orig.replacen("alice", "mallory", 1);
    let removed = format!("{}\n{}\n", lines[0], lines[2]);
    let reordered = format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]);
    for t in [edited, removed, reordered] {
        fs::write(&j, t).unwrap();
        assert!(!g.e.repo.audit().unwrap().ok);
    }
}

/// T51: an agent-deny rule cannot be dodged by committing on a branch whose
/// governance drops the rule: the merge re-checks every commit.
#[test]
fn t51_agent_deny_is_rechecked_at_merge() {
    let g = governed("");
    g.e.repo.switch("feat", None, true, &person("x")).unwrap();
    put(&g.e, ".github/ci.yml", "x");
    assert!(matches!(
        commit(&g.e, "ci", agent("claude", "p")),
        Err(RepoError::Governance(_))
    ));
    let gtext = fs::read_to_string(g.e.root.join(".sc-governance")).unwrap();
    fs::remove_file(g.e.root.join(".github/ci.yml")).unwrap();
    put(
        &g.e,
        ".sc-governance",
        &gtext.replace("agent-deny * .github/**\n", ""),
    );
    commit(&g.e, "drop rule", person("p")).unwrap();
    put(&g.e, ".github/ci.yml", "x");
    // `main`'s rule still binds the branch (issue #44); a client that skips
    // that check makes the commit all the same.
    assert!(commit(&g.e, "ci", agent("claude", "p")).is_err());
    addrules::as_older_sc(&g.e.root, || commit(&g.e, "ci", agent("claude", "p"))).unwrap();
    g.e.repo.switch("main", None, false, &person("x")).unwrap();
    g.e.repo
        .approve("feat", "main", &g.bob, "bob", false, "", &person("bob"))
        .unwrap();
    let err =
        g.e.repo
            .merge("feat", &person("x"), None)
            .unwrap_err()
            .to_string();
    assert!(err.contains("reserve for people"), "{err}");
}

/// T52: protected history only moves forward; a legal hold stops undo anywhere.
#[test]
fn t52_protected_history_and_holds_cannot_be_rewound() {
    let g = governed("");
    put(&g.e, "src/s.rs", "2\n");
    commit(&g.e, "2", person("alice")).unwrap();
    assert!(matches!(
        g.e.repo.undo(&person("alice"), None),
        Err(RepoError::Governance(_))
    ));
    let h = governed("hold\n");
    h.e.repo.switch("dev", None, true, &person("x")).unwrap();
    put(&h.e, "src/s.rs", "2\n");
    commit(&h.e, "2", person("alice")).unwrap();
    assert!(matches!(
        h.e.repo.undo(&person("alice"), None),
        Err(RepoError::Governance(_))
    ));
}

/// T53: a freeze stops changes to its branch; an approver's override lets one through.
#[test]
fn t53_freeze_windows_hold_until_overridden() {
    let g = governed("freeze main 2000-01-01 2999-12-31\n");
    put(&g.e, "src/s.rs", "2\n");
    assert!(matches!(
        commit(&g.e, "2", person("alice")),
        Err(RepoError::Governance(_))
    ));
    put(&g.e, "src/s.rs", "s\n");
    let tip = feature(&g, "src/t.rs", agent("claude", "carol"));
    assert!(g.e.repo.merge("feat", &person("x"), None).is_err());
    g.e.repo
        .approve(&tip, "main", &g.alice, "alice", false, "", &person("alice"))
        .unwrap();
    assert!(g.e.repo.merge("feat", &person("x"), None).is_err());
    g.e.repo
        .approve(
            &tip,
            "main",
            &g.alice,
            "alice",
            true,
            "hotfix",
            &person("alice"),
        )
        .unwrap();
    assert_eq!(
        g.e.repo.merge("feat", &person("x"), None).unwrap().outcome,
        "merged"
    );
}

/// Evidence flags a protected change that landed without approval (for
/// example by someone editing .sc directly to get around the local check).
#[test]
fn evidence_flags_changes_that_skipped_approval() {
    let g = governed("");
    let tip = feature(&g, "net/a.rs", agent("claude", "carol"));
    // Bypass: move main straight to the feature commit by hand.
    let p = g.e.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    refs["branches"]["main"] = tip.into();
    fs::write(&p, refs.to_string()).unwrap();
    let ev = g.e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok && ev.summary.violations == 1, "{ev:?}");
}

/// T42: a file and a directory whose names differ only in case (`Notes` and
/// `notes/a.md`) can sit side by side on Linux but are one name on Windows
/// and macOS. Commit refuses them, so history never holds a tree that half
/// the team cannot check out. Linux only: elsewhere the file system itself
/// refuses to make the pair, which is the point.
#[cfg(target_os = "linux")]
#[test]
fn t42_file_and_directory_differing_in_case_cannot_be_committed() {
    let e = env("public **\n");
    put(&e, "Notes", "file\n");
    put(&e, "notes/a.md", "in a directory\n");
    match commit(&e, "both", person("p")) {
        Err(RepoError::Usage(m)) => assert!(m.contains("which is also a file"), "{m}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// T53 at a shared remote: a freeze holds on a branch that is not protected
/// too. A commit that reached the frozen branch locally (here by editing
/// `.sc` by hand) is refused by the remote; a merge a person approved with
/// `--override-freeze` lands.
#[test]
fn t53_a_remote_holds_a_freeze_on_an_unprotected_branch() {
    let e = env("public **\n");
    let alice = Key::generate().unwrap();
    put(
        &e,
        ".sc-governance",
        &format!(
            "freeze dev 2000-01-01 2999-12-31\napprover alice {}\n",
            gov::public_key_hex(&alice).unwrap()
        ),
    );
    put(&e, "a", "1\n");
    commit(&e, "init", person("alice")).unwrap();
    let h = e._d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    e.repo.push(&h, "main", &person("p"), None, None).unwrap();
    e.repo.create_branch("dev", None, &person("p")).unwrap();
    e.repo.push(&h, "dev", &person("p"), None, None).unwrap();
    e.repo.switch("work", None, true, &person("p")).unwrap();
    put(&e, "a", "2\n");
    let work = commit(&e, "work", agent("claude", "p")).unwrap();
    // Get the commit onto dev without the local freeze check.
    let p = e.root.join(".sc/refs.json");
    let mut refs: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    let dev_before = refs["branches"]["dev"].clone();
    refs["branches"]["dev"] = work.clone().into();
    fs::write(&p, refs.to_string()).unwrap();
    let r = e.repo.push(&h, "dev", &person("p"), None, None);
    assert!(
        matches!(r, Err(RepoError::Governance(ref m)) if m.contains("frozen")),
        "{r:?}"
    );
    assert_eq!(
        Repo::open(&h).unwrap().branches().unwrap()["dev"],
        dev_before.as_str().unwrap()
    );
    // Put dev back, then merge with an approved override: that lands.
    refs["branches"]["dev"] = dev_before;
    fs::write(&p, refs.to_string()).unwrap();
    e.repo
        .approve(
            &work,
            "dev",
            &alice,
            "alice",
            true,
            "hotfix",
            &person("alice"),
        )
        .unwrap();
    e.repo.switch("dev", None, false, &person("p")).unwrap();
    // During a freeze a merge always makes a merge commit, so the remote
    // can check that it holds exactly what was approved; it lands.
    let m = e.repo.merge("work", &person("p"), None).unwrap();
    assert_eq!(m.outcome, "merged");
    e.repo.push(&h, "dev", &person("p"), None, None).unwrap();
    assert_eq!(
        Repo::open(&h).unwrap().branches().unwrap()["dev"],
        m.commit.unwrap()
    );
}

/// Names Windows cannot write (`"`, `<`, `>`, `|`, `?`, `*`) are refused in
/// new commits, so a tree made on Linux or macOS checks out on Windows.
#[cfg(not(windows))]
#[test]
fn t42_names_windows_cannot_write_cannot_be_committed() {
    for bad in ["a\"b.txt", "x<y", "x>y", "p|q", "what?", "star*"] {
        let e = env("public **\n");
        put(&e, bad, "x\n");
        match commit(&e, "c", person("p")) {
            Err(RepoError::Usage(m)) => assert!(m.contains("Windows"), "{bad}: {m}"),
            other => panic!("{bad}: expected a refusal, got {other:?}"),
        }
    }
}

/// Issue #30: the remote remembers each commit's rules file between pushes
/// (`local/rules-index`). A branch whose rules gain a freeze after the index
/// was filled must still stop a new frozen branch: entries are per commit,
/// and a commit's rules never change. Junk in the index is ignored.
#[test]
fn t53_a_warm_rules_index_still_sees_a_new_freeze() {
    let e = env("public **\n");
    put(&e, ".sc-governance", "\n");
    put(&e, "a", "1\n");
    commit(&e, "init", person("p")).unwrap();
    let h = e._d.path().join("hub");
    Repo::init_bare(&h, None).unwrap();
    e.repo.push(&h, "main", &person("p"), None, None).unwrap();
    e.repo.create_branch("dev", None, &person("p")).unwrap();
    e.repo.push(&h, "dev", &person("p"), None, None).unwrap();
    // Fill the index: a new branch push reads every branch's rules.
    e.repo.switch("warm", None, true, &person("p")).unwrap();
    put(&e, "w", "w\n");
    commit(&e, "warm", person("p")).unwrap();
    e.repo.push(&h, "warm", &person("p"), None, None).unwrap();
    let index = h.join(".sc/local/rules-index");
    assert!(index.exists(), "the push filled the index");
    // Junk and a torn line are skipped.
    let mut text = fs::read_to_string(&index).unwrap();
    text.push_str("not an id at all\nabc");
    fs::write(&index, text).unwrap();
    // Now dev freezes `later`, by a person, pushed to the remote.
    e.repo.switch("dev", None, false, &person("p")).unwrap();
    put(&e, ".sc-governance", "freeze later 2000-01-01 2999-12-31\n");
    commit(&e, "freeze later", person("p")).unwrap();
    e.repo.push(&h, "dev", &person("p"), None, None).unwrap();
    // A new `later` from new commits is refused.
    e.repo.switch("main", None, false, &person("p")).unwrap();
    e.repo.switch("later", None, true, &person("p")).unwrap();
    put(&e, "b", "2\n");
    commit(&e, "work", agent("claude", "p")).unwrap();
    let r = e.repo.push(&h, "later", &person("p"), None, None);
    assert!(
        matches!(r, Err(RepoError::Governance(ref m)) if m.contains("frozen")),
        "{r:?}"
    );
}

/// T116: Windows also reserves `COM` and `LPT` with a superscript 1, 2 or 3
/// (Microsoft's "Naming Files" list), with or without an extension; the
/// device check only knows ASCII digits.
#[cfg(not(windows))]
#[test]
fn t42_names_windows_reserves_superscript_devices_cannot_be_committed() {
    for bad in ["COM\u{b9}", "com\u{b2}.txt", "dir/LPT\u{b3}.log"] {
        let e = env("public **\n");
        put(&e, bad, "x\n");
        match commit(&e, "c", person("p")) {
            Err(RepoError::Usage(m)) => assert!(m.contains("Windows"), "{bad}: {m}"),
            other => panic!("{bad}: expected a refusal, got {other:?}"),
        }
    }
}

/// `sc why` and `sc rules` read a path from the folder they run in, like
/// `sc add`: run inside `secret/`, `plan.txt` is `secret/plan.txt`. Before,
/// they read it from the repository root and called a private file public.
#[test]
fn why_and_rules_read_paths_from_the_current_folder() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let sc = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .current_dir(dir)
            .env_remove("SC_VAULT_KEY")
            .env_remove("SC_VAULT_KEY_FILE")
            .env_remove("SC_VAULT_DIR")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sc {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    sc(root, &["init"]);
    fs::write(
        root.join(".sc-visibility"),
        "public **\nprivate secret/**\n",
    )
    .unwrap();
    fs::write(root.join(".sc-governance"), "owner secret/** alice\n").unwrap();
    fs::create_dir(root.join("secret")).unwrap();
    fs::write(root.join("secret/plan.txt"), "x").unwrap();
    let sub = root.join("secret");
    for (dir, p) in [
        (root, "secret/plan.txt"),
        (&sub, "plan.txt"),
        (&sub, "./plan.txt"),
        (&sub, "../secret/plan.txt"),
    ] {
        let out = sc(dir, &["why", p]);
        assert!(
            out.starts_with("secret/plan.txt: Private"),
            "`sc why {p}` in {}: {out}",
            dir.display()
        );
    }
    let at_root = sc(root, &["rules", "secret/plan.txt", "--json"]);
    let in_sub = sc(&sub, &["rules", "plan.txt", "--json"]);
    assert_eq!(in_sub, at_root, "`sc rules plan.txt` inside secret/");
}

/// Review of #56: an absolute path, or one that leaves the repository's
/// folder and comes back, names the same private file and must not be
/// answered Public by `sc why` or `sc rules`.
#[test]
fn review_56_why_and_rules_take_absolute_and_roundabout_paths() {
    let d = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(d.path()).unwrap().join("repo");
    fs::create_dir(&root).unwrap();
    let sc = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .current_dir(dir)
            .env_remove("SC_VAULT_KEY")
            .env_remove("SC_VAULT_KEY_FILE")
            .env_remove("SC_VAULT_DIR")
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    sc(&root, &["init"]);
    fs::write(
        root.join(".sc-visibility"),
        "public **\nprivate secret/**\n",
    )
    .unwrap();
    fs::create_dir(root.join("secret")).unwrap();
    fs::write(root.join("secret/plan.txt"), "x").unwrap();
    let sub = root.join("secret");
    let abs = root.join("secret/plan.txt");
    let abs = abs.to_str().unwrap();
    let mut wrong = Vec::new();
    for (dir, p) in [
        (&root, abs),
        (&sub, abs),
        (&sub, "../../repo/secret/plan.txt"),
    ] {
        let why = sc(dir, &["why", p]);
        if why.contains("Public") {
            wrong.push(format!("`sc why {p}` in {}: {why}", dir.display()));
        }
        let rules = sc(dir, &["rules", p]);
        if rules.contains("Public") {
            wrong.push(format!("`sc rules {p}` in {}: {rules}", dir.display()));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What is private on the branch being merged in is private to the merge
/// too, whichever side's rules it keeps (RV96-17). No conflict is needed:
/// here only our side changed the rules.
#[test]
fn rv96_17_a_merge_does_not_make_the_other_sides_private_files_public() {
    let e = env("public a*\n");
    let p = || person("p");
    let v = || Some(&e.vault);
    let exposed = |r: Result<String, RepoError>| match r {
        Err(RepoError::Exposure(l)) => l,
        r => panic!("{r:?}"),
    };
    let open = || {
        all_files(&e.root.join(".sc")).iter().any(|f| {
            let d = fs::read(f).unwrap();
            d.windows(10)
                .any(|w| w == b"the secret" || w == b"our secret")
        })
    };
    put(&e, "a.txt", "one\n");
    put(&e, "both.txt", "1\n2\n3\n4\n5\n");
    commit(&e, "base", p()).unwrap();
    e.repo.create_branch("side", None, &p()).unwrap();
    e.repo.switch("side", v(), false, &p()).unwrap();
    put(&e, "plan.txt", "the secret plan\n");
    put(&e, "both.txt", "the secret\n2\n3\n4\n5\n");
    commit(&e, "private work", p()).unwrap();
    e.repo.switch("main", v(), false, &p()).unwrap();
    // Everything here now is meant to be public, and a person says so.
    put(&e, ".sc-visibility", "public **\n");
    put(&e, "both.txt", "1\n2\n3\n4\nfive\n");
    e.repo
        .commit(
            &CommitOpts {
                message: "open".into(),
                by: p(),
                allow_exposure: true,
                ..Default::default()
            },
            v(),
        )
        .unwrap();
    // The other branch's file, and the text joined from both.
    let l = exposed(e.repo.merge("side", &p(), v()).map(|m| m.outcome.into()));
    assert_eq!(l, ["both.txt", "plan.txt"]);
    // Trying again as a plain commit says the same, also after an edit or
    // under another name.
    put(&e, "plan.txt", "the secret plan, edited\n");
    assert_eq!(exposed(commit(&e, "m", p())), ["both.txt", "plan.txt"]);
    fs::write(e.root.join("plan.txt"), "the secret plan\n").unwrap();
    fs::rename(e.root.join("plan.txt"), e.root.join("moved.txt")).unwrap();
    assert_eq!(exposed(commit(&e, "m", p())), ["both.txt", "moved.txt"]);
    assert!(!open());
    // An agent cannot say yes.
    let r = e.repo.commit(
        &CommitOpts {
            message: "m".into(),
            by: agent("a", "p"),
            allow_exposure: true,
            ..Default::default()
        },
        v(),
    );
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
    // Marked private, it goes through and nothing lies in the open.
    fs::rename(e.root.join("moved.txt"), e.root.join("plan.txt")).unwrap();
    put(
        &e,
        ".sc-visibility",
        "public **\nprivate plan.txt\nprivate both.txt\n",
    );
    commit(&e, "m", p()).unwrap();
    assert!(!open());
}
