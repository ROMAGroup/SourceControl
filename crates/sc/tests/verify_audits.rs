//! Audits on landing: `sc verify` runs the audits the target branch's
//! rules name and keeps a summary in the check record; a merge into a
//! protected branch with blocking findings needs a person's approval.
//! Threat ids (`t137_...` onwards) match docs/security/threat-model.md.

use sc::crypto::Key;
use sc::gov::{self, CheckRecord};
use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    _d: tempfile::TempDir,
    root: PathBuf,
    repo: Repo,
    alice: Key,
}

fn person(n: &str) -> By {
    By {
        person: Some(n.into()),
        agent: None,
        model: None,
    }
}

fn agent() -> By {
    By {
        person: Some("p".into()),
        agent: Some("claude".into()),
        model: None,
    }
}

fn put(root: &Path, p: &str, s: &str) {
    let f = root.join(p);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, s).unwrap();
}

fn commit(e: &Env, msg: &str, by: By) -> Result<String, RepoError> {
    e.repo
        .commit(
            &CommitOpts {
                message: msg.into(),
                by,
                ..Default::default()
            },
            None,
        )
        .map(|c| c.id)
}

/// Shell spelling of "write this finding, then exit with this code".
fn emit(finding: &str, code: i32) -> String {
    if cfg!(windows) {
        format!("echo {finding}>>\"%SC_AUDIT_FINDINGS%\" & exit /b {code}")
    } else {
        format!("printf '%s\\n' '{finding}' >> \"$SC_AUDIT_FINDINGS\"; exit {code}")
    }
}

const PRIVATE_WORDS: &str = "the-launch-codename";

fn high() -> String {
    format!(
        r#"{{"severity":"high","rule":"leak","path":"src/{PRIVATE_WORDS}.rs","line":3,"message":"mentions {PRIVATE_WORDS}"}}"#
    )
}

/// `main` is protected (an approver is listed) with `audits` as its audit
/// lines; branch `feat`, made by an agent, adds one file.
fn setup(audits: &str) -> (Env, String) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    let e = Env {
        _d: d,
        root,
        repo,
        alice,
    };
    put(&e.root, ".sc-visibility", "public **\n");
    put(
        &e.root,
        ".sc-governance",
        &format!(
            "branch main\napprover alice {}\n{audits}",
            gov::public_key_hex(&e.alice).unwrap()
        ),
    );
    put(&e.root, "src/a.rs", "fn a() {}\n");
    commit(&e, "main", person("alice")).unwrap();
    e.repo.switch("feat", None, true, &person("x")).unwrap();
    put(&e.root, "src/b.rs", "fn b() {}\n");
    let tip = commit(&e, "feat", agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    (e, tip)
}

/// T137: a change an audit finds something blocking in does not land on a
/// protected branch without a person, and lands once one approves.
#[test]
fn t137_blocking_findings_need_a_person_to_land() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    // No record at all: refused, whatever the audits would say.
    let err = e
        .repo
        .merge("feat", &agent(), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("sc verify"), "{err}");
    let res = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    assert_eq!(res.record.format, 2);
    assert_eq!(res.record.audits.len(), 1);
    assert_eq!(res.record.audits[0].counts, [0, 0, 0, 1, 0]);
    assert_eq!(res.audits.as_ref().unwrap().blocking, 1);
    // Checks: none named, so the record passes on that side.
    assert!(res.record.passed());
    let err = e.repo.merge("feat", &agent(), None).unwrap_err();
    assert!(matches!(err, RepoError::Governance(_)), "{err}");
    assert!(err.to_string().contains("audit leak"), "{err}");
    e.repo
        .approve(
            &tip,
            "main",
            &e.alice,
            "alice",
            false,
            "known",
            &person("alice"),
        )
        .unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "merged"
    );
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(ev.ok, "{ev:?}");
}

/// Findings below the block level, or under `block=never`, land without
/// a person.
#[test]
fn findings_that_do_not_block_land_on_their_own() {
    let low = r#"{"severity":"low","rule":"style","message":"m"}"#;
    let rules = format!(
        "audit style {}\naudit loud block=never {}\n",
        emit(low, 1),
        emit(&high(), 1)
    );
    let (e, tip) = setup(&rules);
    e.repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    assert_eq!(
        e.repo.merge("feat", &agent(), None).unwrap().outcome,
        "merged"
    );
}

/// T138: the stored record keeps only counts, never what an audit
/// found: findings can name or quote private files.
#[test]
fn t138_the_record_keeps_no_finding_text() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    let res = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    // The command is the rules' own (public) text; everything else in the
    // summary is counts (no hash either: RT VA-3).
    for a in &res.record.audits {
        let mut a = a.clone();
        a.command.clear();
        let stored = serde_json::to_string(&a).unwrap();
        assert!(!stored.contains(PRIVATE_WORDS), "{stored}");
        assert!(!stored.contains("mentions"), "{stored}");
    }
    // The full findings go to whoever ran it.
    let full = serde_json::to_string(res.audits.as_ref().unwrap()).unwrap();
    assert!(full.contains(PRIVATE_WORDS));
    let mut r = e.repo.check_records(&tip).unwrap().pop().unwrap();
    for a in &mut r.audits {
        a.command.clear();
    }
    assert!(!serde_json::to_string(&r).unwrap().contains(PRIVATE_WORDS));
}

/// T139: a record that leaves the audits out, or names other ones, is not
/// accepted where the rules name audits; and a signed record's audits are
/// covered by the signature.
#[test]
fn t139_records_without_the_rules_audits_are_not_accepted() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    let gov = e.repo.branch_rules("main", None, None).unwrap();
    let rec = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .record;
    assert!(rec.verify(&gov, &rec.repository, &tip, "main").is_ok());
    let mut stripped = rec.clone();
    stripped.audits.clear();
    stripped.format = 1;
    let why = stripped
        .verify(&gov, &rec.repository, &tip, "main")
        .unwrap_err();
    assert!(why.contains("different audits"), "{why}");
    let mut renamed = rec.clone();
    renamed.audits[0].command = "true".into();
    assert!(renamed.verify(&gov, &rec.repository, &tip, "main").is_err());
    // Signed: changing the counts breaks the signature.
    let runner = Key::generate().unwrap();
    let mut signed = rec.clone();
    signed.sign(&runner, "ci").unwrap();
    let before = signed.signed_bytes();
    signed.audits[0].counts = [0; 5];
    assert_ne!(before, signed.signed_bytes());
}

/// Format 1 records (before audits) sign the same bytes as before, so
/// records already signed stay valid.
#[test]
fn format_one_records_keep_their_signed_bytes() {
    let rec: CheckRecord = serde_json::from_str(
        r#"{"format":1,"repository":"r","commit":"c","into":"main","base":null,"checks":[],"replay":"not-needed","restored":[],"held_out":0,"replay_checks":[],"time":7,"runner":"ci","key":"k","sig":null}"#,
    )
    .unwrap();
    assert!(rec.audits.is_empty());
    let want = serde_json::to_vec(&(
        "sc-check-v1",
        1u32,
        "r",
        "c",
        "main",
        None::<String>,
        Vec::<u8>::new(),
        "not-needed",
        Vec::<String>::new(),
        0usize,
        Vec::<u8>::new(),
        7u64,
        Some("ci"),
        Some("k"),
    ))
    .unwrap();
    assert_eq!(rec.signed_bytes(), want);
}

/// The rules on the target branch at merge time decide what blocks: a
/// record made before a rule moved to `block=never` no longer needs a
/// person (the command, and so the record, stays the same).
#[test]
fn the_block_level_comes_from_the_rules_at_merge_time() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    let rec = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .record;
    let strict = e.repo.branch_rules("main", None, None).unwrap();
    assert_eq!(rec.blocking_audits(&strict), ["leak"]);
    let text = fs::read_to_string(e.root.join(".sc-governance")).unwrap();
    let relaxed =
        gov::Governance::parse(&text.replace("audit leak ", "audit leak block=never ")).unwrap();
    assert!(rec.verify(&relaxed, &rec.repository, &tip, "main").is_ok());
    assert!(rec.blocking_audits(&relaxed).is_empty());
    let critical_only =
        gov::Governance::parse(&text.replace("audit leak ", "audit leak block=critical ")).unwrap();
    assert!(rec.blocking_audits(&critical_only).is_empty());
}
