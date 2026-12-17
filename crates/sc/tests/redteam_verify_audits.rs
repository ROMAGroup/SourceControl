//! Red team: audits on landing (`sc verify` runs the rules' audits, the
//! check record keeps a summary, blocking findings need a person).
//! Report: docs/security/redteam/2026-12-17-verify-audits.md.
//!
//! The holes this red team found (RT VA-1, 2, 3, 4, 17) are fixed; each
//! test asserts the safe behaviour.

use sc::audit::{AuditFinding, Severity};
use sc::crypto::Key;
use sc::gov::{self, CheckRecord, Governance};
use sc::repo::{By, CommitOpts, Repo, RepoError};
use std::fs;
use std::path::{Path, PathBuf};

struct Env {
    d: tempfile::TempDir,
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

/// `main` is protected (approver alice) with `rules` added to its rules;
/// HEAD stays on `main`.
fn repo_with(rules: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    fs::create_dir_all(&root).unwrap();
    let repo = Repo::init(&root).unwrap();
    let alice = Key::generate().unwrap();
    let e = Env {
        d,
        root,
        repo,
        alice,
    };
    put(&e.root, ".sc-visibility", "public **\n");
    put(
        &e.root,
        ".sc-governance",
        &format!(
            "branch main\napprover alice {}\n{rules}",
            gov::public_key_hex(&e.alice).unwrap()
        ),
    );
    put(&e.root, "src/a.rs", "fn a() {}\n");
    commit(&e, "main", person("alice")).unwrap();
    e
}

/// Branch `name` from the current HEAD (`main`), written by an agent.
fn branch(e: &Env, name: &str, files: &[(&str, &str)]) -> String {
    e.repo.switch(name, None, true, &person("x")).unwrap();
    for (p, s) in files {
        put(&e.root, p, s);
    }
    let tip = commit(e, name, agent()).unwrap();
    e.repo.switch("main", None, false, &person("x")).unwrap();
    tip
}

fn setup(rules: &str) -> (Env, String) {
    let e = repo_with(rules);
    let tip = branch(&e, "feat", &[("src/b.rs", "fn b() {}\n")]);
    (e, tip)
}

fn checks_file(e: &Env, commit: &str) -> PathBuf {
    e.root
        .join(".sc")
        .join("checks")
        .join(format!("{commit}.jsonl"))
}

fn append_record(e: &Env, commit: &str, rec: &CheckRecord) {
    let mut text = fs::read_to_string(checks_file(e, commit)).unwrap_or_default();
    text.push_str(&serde_json::to_string(rec).unwrap());
    text.push('\n');
    fs::write(checks_file(e, commit), text).unwrap();
}

fn approve(e: &Env, tip: &str) {
    e.repo
        .approve(
            tip,
            "main",
            &e.alice,
            "alice",
            false,
            "known",
            &person("alice"),
        )
        .unwrap();
}

fn runner_line(k: &Key) -> String {
    format!("runner ci {}\n", gov::public_key_hex(k).unwrap())
}

/// RT VA-1: a runner-signed format 1 record (made before the audit was
/// added) takes on any audits, counts and all, without breaking its
/// signature: format 1 signed bytes leave `audits` out, and `verify`
/// accepts audits on a format 1 record.
/// Fix: refuse a record with audits unless `format >= 2` (and require
/// format 2 wherever the rules name audits).
#[test]
fn rt_va1_a_signed_format_one_record_takes_forged_audits() {
    let runner = Key::generate().unwrap();
    let (e, tip) = setup(&format!(
        "{}check ok exit 0\naudit leak {}\n",
        runner_line(&runner),
        emit(&high(), 1)
    ));
    let gov = e.repo.branch_rules("main", None, None).unwrap();
    let real = e
        .repo
        .verify(&tip, "main", Some(("ci", &runner)), &person("ci"), None)
        .unwrap()
        .record;
    assert_eq!(real.blocking_audits(&gov), ["leak"]);
    assert!(matches!(
        e.repo.merge("feat", &agent(), None),
        Err(RepoError::Governance(_))
    ));
    // What CI signed before the audit line was added: format 1, no audits.
    let mut before = real.clone();
    before.format = 1;
    before.audits.clear();
    before.sign(&runner, "ci").unwrap();
    assert!(before.verify(&gov, &real.repository, &tip, "main").is_err());
    // The agent adds clean audits to it; the signature still holds.
    let mut forged = before.clone();
    forged.audits = real.audits.clone();
    forged.audits[0].counts = [0; 5];
    append_record(&e, &tip, &forged);
    assert!(
        e.repo.merge("feat", &agent(), None).is_err(),
        "landed with blocking findings and no person"
    );
    assert!(
        forged.verify(&gov, &real.repository, &tip, "main").is_err(),
        "a format 1 record with audits verifies"
    );
}

/// RT VA-2: two signed records for one commit (the audit's answer changed
/// between runs, e.g. a new advisory). The file's last acceptable line
/// decides, and nothing signed says which is newer in the file, so the
/// older clean one is moved last and the change lands.
/// Fix: decide by the signed `time` (on a tie, the stricter record), or let
/// any accepted record with blocking audits block.
#[cfg(unix)]
#[test]
fn rt_va2_an_older_clean_record_moved_last_decides() {
    let runner = Key::generate().unwrap();
    let flags = tempfile::tempdir().unwrap();
    let flag = flags.path().join("advisory");
    let cmd = format!(
        "if [ -f '{}' ]; then printf '%s\\n' '{}' >> \"$SC_AUDIT_FINDINGS\"; exit 1; fi; exit 0",
        flag.display(),
        high()
    );
    let (e, tip) = setup(&format!("{}audit deps {cmd}\n", runner_line(&runner)));
    let clean = e
        .repo
        .verify(&tip, "main", Some(("ci", &runner)), &person("ci"), None)
        .unwrap();
    assert_eq!(clean.record.audits[0].counts, [0; 5]);
    fs::write(&flag, "1").unwrap();
    let found = e
        .repo
        .verify(&tip, "main", Some(("ci", &runner)), &person("ci"), None)
        .unwrap();
    assert_eq!(found.record.audits[0].counts, [0, 0, 0, 1, 0]);
    assert!(matches!(
        e.repo.merge("feat", &agent(), None),
        Err(RepoError::Governance(_))
    ));
    let text = fs::read_to_string(checks_file(&e, &tip)).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.reverse();
    fs::write(checks_file(&e, &tip), lines.join("\n") + "\n").unwrap();
    assert!(
        e.repo.merge("feat", &agent(), None).is_err(),
        "the older clean record decided"
    );
}

/// RT VA-3: the findings hash was plain BLAKE3 of the findings JSON, so
/// anyone with the public record could confirm a guess at what an audit
/// found (a private path or codename from a short list).
/// Fixed: the record keeps no hash of the findings, only counts.
#[test]
fn rt_va3_the_record_confirms_no_guess() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    e.repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    let stored = e.repo.check_records(&tip).unwrap().pop().unwrap();
    let text = serde_json::to_string(&stored).unwrap();
    let guesses = ["project-x", "the-launch-codename", "winter-update"];
    let confirmed: Vec<&str> = guesses
        .iter()
        .copied()
        .filter(|g| {
            let f = vec![AuditFinding {
                severity: Severity::High,
                rule: "leak".into(),
                path: Some(format!("src/{g}.rs")),
                line: Some(3),
                message: format!("mentions {g}"),
            }];
            let json = serde_json::to_vec(&f).unwrap();
            let plain = sc::crypto::hex(blake3::hash(&json).as_bytes());
            text.contains(&plain)
        })
        .collect();
    assert!(
        confirmed.is_empty(),
        "the stored record confirms {confirmed:?}"
    );
}

/// RT VA-4: counts that overflow when summed. Debug builds panic in
/// `AuditSummary::blocking` (a merge, `sc evidence` or a remote judging a
/// push); release builds wrap to 0 and call it clean.
/// Fix: sum with `saturating_add`, and refuse a record whose counts exceed
/// what an audit can report (`MAX_FINDINGS` plus its own failure).
#[test]
fn rt_va4_overflowing_counts_neither_panic_nor_wrap() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    let mut rec = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .record;
    rec.audits[0].counts = [0, 0, 0, usize::MAX, 1];
    append_record(&e, &tip, &rec);
    let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        e.repo.merge("feat", &agent(), None).map(|r| r.outcome)
    }));
    match got {
        Err(_) => panic!("merge panicked on the record's counts"),
        Ok(r) => assert!(r.is_err(), "landed on wrapped counts: {r:?}"),
    }
}

/// Counts of the wrong length, negative or text, and lines that are not
/// records: not accepted, no panic, and a real record still decides.
#[test]
fn rt_va5_malformed_records_are_ignored_without_panic() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    let rec = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .record;
    let real = fs::read_to_string(checks_file(&e, &tip)).unwrap();
    let mut bad = Vec::new();
    for counts in [
        serde_json::json!([0, 0, 0, 0]),
        serde_json::json!([0, 0, 0, 0, 0, 0]),
        serde_json::json!([0, 0, 0, -1, 0]),
        serde_json::json!("zero"),
        serde_json::json!(null),
    ] {
        let mut v = serde_json::to_value(&rec).unwrap();
        v["audits"][0]["counts"] = counts;
        bad.push(serde_json::to_string(&v).unwrap());
    }
    bad.push("{\"format\":2,".into());
    bad.push("not json".into());
    bad.push("x".repeat(100_000));
    // Only malformed lines: refused as having no record.
    fs::write(checks_file(&e, &tip), bad.join("\n") + "\n").unwrap();
    let err = e.repo.merge("feat", &agent(), None).unwrap_err();
    assert!(matches!(err, RepoError::Checks(_)), "{err}");
    // The real (blocking) record first, malformed ones after: it decides.
    fs::write(checks_file(&e, &tip), real + &bad.join("\n") + "\n").unwrap();
    let err = e.repo.merge("feat", &agent(), None).unwrap_err();
    assert!(matches!(err, RepoError::Governance(_)), "{err}");
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(ev.ok, "{ev:?}");
}

/// A record for another commit, branch or repository is not accepted.
#[test]
fn rt_va6_record_for_another_commit_branch_or_repository() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    let gov = e.repo.branch_rules("main", None, None).unwrap();
    let rec = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .record;
    let id = rec.repository.clone();
    let other = "0".repeat(tip.len());
    assert!(rec.verify(&gov, &id, &other, "main").is_err());
    assert!(rec.verify(&gov, &id, &tip, "release").is_err());
    assert!(rec.verify(&gov, "another-repo", &tip, "main").is_err());
    // Through a merge: feat's record copied to a second branch's tip.
    let tip2 = branch(&e, "feat2", &[("src/c.rs", "fn c() {}\n")]);
    let mut moved = rec.clone();
    moved.audits[0].counts = [0; 5];
    append_record(&e, &tip2, &moved);
    let err = e.repo.merge("feat2", &agent(), None).unwrap_err();
    assert!(matches!(err, RepoError::Checks(_)), "{err}");
}

/// Audits reordered, renamed, recommanded, duplicated, dropped or added:
/// not accepted.
#[test]
fn rt_va7_audits_must_be_exactly_the_rules_audits() {
    let low = r#"{"severity":"low","rule":"style","message":"m"}"#;
    let (e, tip) = setup(&format!(
        "audit leak {}\naudit style {}\n",
        emit(&high(), 1),
        emit(low, 1)
    ));
    let gov = e.repo.branch_rules("main", None, None).unwrap();
    let rec = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .record;
    let id = rec.repository.clone();
    assert!(rec.verify(&gov, &id, &tip, "main").is_ok());
    let mut tries: Vec<CheckRecord> = Vec::new();
    let mut r = rec.clone();
    r.audits.reverse();
    tries.push(r);
    let mut r = rec.clone();
    r.audits[0].name = "leak2".into();
    tries.push(r);
    let mut r = rec.clone();
    r.audits[0].command = "builtin:secrets".into();
    tries.push(r);
    let mut r = rec.clone();
    let dup = r.audits[1].clone();
    r.audits.push(dup);
    tries.push(r);
    let mut r = rec.clone();
    r.audits.remove(0);
    tries.push(r);
    let mut r = rec.clone();
    let mut extra = r.audits[1].clone();
    extra.name = "extra".into();
    r.audits.push(extra);
    tries.push(r);
    for (i, t) in tries.iter().enumerate() {
        assert!(t.verify(&gov, &id, &tip, "main").is_err(), "try {i}");
    }
}

/// A signed format 2 record: changing its format, or its audits, breaks
/// the signature.
#[test]
fn rt_va8_format_or_audit_edits_break_a_signed_record() {
    let runner = Key::generate().unwrap();
    let (e, tip) = setup(&format!(
        "{}audit leak {}\n",
        runner_line(&runner),
        emit(&high(), 1)
    ));
    let gov = e.repo.branch_rules("main", None, None).unwrap();
    let rec = e
        .repo
        .verify(&tip, "main", Some(("ci", &runner)), &person("ci"), None)
        .unwrap()
        .record;
    let id = rec.repository.clone();
    assert!(rec.verify(&gov, &id, &tip, "main").is_ok());
    for f in [0, 1, 3] {
        let mut r = rec.clone();
        r.format = f;
        assert!(r.verify(&gov, &id, &tip, "main").is_err(), "format {f}");
    }
    let mut r = rec.clone();
    r.audits[0].counts = [1, 0, 0, 0, 0];
    assert!(r.verify(&gov, &id, &tip, "main").is_err());
    let mut r = rec.clone();
    r.audits[0].completed = false;
    assert!(r.verify(&gov, &id, &tip, "main").is_err());
    let mut r = rec.clone();
    r.audits[0].name = "other".into();
    assert!(r.verify(&gov, &id, &tip, "main").is_err());
}

/// An audit that did not complete (here: exit 3) counts as a critical
/// finding, so it blocks even at `block=critical`. `blocking_audits`
/// reads only counts, not `completed`; this holds because every
/// incomplete run carries a critical finding.
#[test]
fn rt_va9_an_audit_that_fails_blocks() {
    let cmd = if cfg!(windows) { "exit /b 3" } else { "exit 3" };
    let (e, tip) = setup(&format!("audit broken block=critical {cmd}\n"));
    let res = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    assert!(!res.record.audits[0].completed);
    assert_eq!(res.record.audits[0].counts[4], 1);
    let err = e.repo.merge("feat", &agent(), None).unwrap_err();
    assert!(err.to_string().contains("audit broken"), "{err}");
}

/// Block levels that are not severities are refused when the rules are
/// read, so they never reach `counts[b..]`.
#[test]
fn rt_va10_out_of_range_block_levels_are_refused() {
    for b in ["extreme", "5", "-1", "", "HIGHEST", "high,low"] {
        let text = format!("branch main\naudit a block={b} exit 0\n");
        assert!(Governance::parse(&text).is_err(), "block={b}");
    }
}

/// Both sides changed: the merge commit's own record has no audits, so
/// `sc evidence` flags it until `sc verify` of the merge commit; the
/// change's own blocking findings still need the person's approval there.
/// Observed: that `sc verify` of the merge commit, once it is on `main`,
/// audits an empty change list (its base is itself).
#[cfg(unix)]
#[test]
fn rt_va11_the_merge_commit_path_keeps_the_audit_items() {
    let finding = high();
    let cmd = format!(
        "if grep -q bad \"$SC_AUDIT_CHANGED\"; then printf '%s\\n' '{finding}' >> \"$SC_AUDIT_FINDINGS\"; exit 1; fi; exit 0"
    );
    let e = repo_with(&format!("audit leak {cmd}\n"));
    let bad = branch(&e, "feat", &[("src/bad.rs", "fn bad() {}\n")]);
    let good = branch(&e, "feat2", &[("src/good.rs", "fn good() {}\n")]);
    // main moves on with the clean change.
    e.repo
        .verify(&good, "main", None, &person("ci"), None)
        .unwrap();
    e.repo.merge("feat2", &agent(), None).unwrap();
    // The bad change, against where it started: blocking.
    let res = e
        .repo
        .verify(&bad, "main", None, &person("ci"), None)
        .unwrap();
    assert_eq!(res.record.audits[0].counts[3], 1);
    let err = e.repo.merge("feat", &agent(), None).unwrap_err();
    assert!(matches!(err, RepoError::Governance(_)), "{err}");
    approve(&e, &bad);
    e.repo.merge("feat", &agent(), None).unwrap();
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "a both-sides merge with no audited record passed");
    let m = e.repo.branches().unwrap()["main"].clone();
    let res = e
        .repo
        .verify(&m, "main", None, &person("ci"), None)
        .unwrap();
    assert_eq!(res.audits.as_ref().unwrap().changed, 0);
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(ev.ok, "{ev:?}");
    // Without the approval, the theirs record's audit item is still owed.
    fs::remove_file(
        e.root
            .join(".sc")
            .join("approvals")
            .join(format!("{bad}.jsonl")),
    )
    .unwrap();
    let ev = e.repo.evidence("main", 0, None).unwrap();
    assert!(!ev.ok, "the merge passed without the approval");
}

/// A shared remote judges a push by its own rules: a merge that landed on
/// an approval the remote never got is refused there, audit item named.
#[test]
fn rt_va12_a_remote_refuses_blocking_findings_without_approval() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    let hub = e.d.path().join("hub");
    Repo::init_bare(&hub, None).unwrap();
    e.repo.push(&hub, "main", &person("p"), None, None).unwrap();
    e.repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    approve(&e, &tip);
    e.repo.merge("feat", &agent(), None).unwrap();
    // The approval stays here (or is dropped on the way).
    fs::remove_file(
        e.root
            .join(".sc")
            .join("approvals")
            .join(format!("{tip}.jsonl")),
    )
    .unwrap();
    let err = e
        .repo
        .push(&hub, "main", &person("p"), None, None)
        .unwrap_err();
    assert!(matches!(err, RepoError::Governance(_)), "{err}");
    assert!(err.to_string().contains("audit leak"), "{err}");
}

/// An audit named like a protected directory: the audit item and the path
/// are both listed; neither absorbs the other.
#[test]
fn rt_va13_an_audit_named_like_a_protected_path() {
    let (e, tip) = setup(&format!("protect src/**\naudit src {}\n", emit(&high(), 1)));
    e.repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    let err = e
        .repo
        .merge("feat", &agent(), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("src/b.rs"), "{err}");
    assert!(err.contains("audit src"), "{err}");
    approve(&e, &tip);
    e.repo.merge("feat", &agent(), None).unwrap();
}

/// What the audit found (here: a word taken from the change's own file,
/// not from the rules) reaches neither the stored record nor the journal.
#[cfg(unix)]
#[test]
fn rt_va14_findings_reach_neither_record_nor_journal() {
    let cmd = "w=$(cat \"$SC_AUDIT_DIR/src/b.rs\"); echo \"$w\"; printf '{\"severity\":\"high\",\"rule\":\"x\",\"path\":\"%s\",\"message\":\"%s\"}\\n' \"$w\" \"$w\" >> \"$SC_AUDIT_FINDINGS\"; exit 1";
    let e = repo_with(&format!("audit leak {cmd}\n"));
    let tip = branch(&e, "feat", &[("src/b.rs", PRIVATE_WORDS)]);
    let res = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    let full = serde_json::to_string(res.audits.as_ref().unwrap()).unwrap();
    assert!(full.contains(PRIVATE_WORDS), "the audit did not see it");
    let rec = fs::read_to_string(checks_file(&e, &tip)).unwrap();
    assert!(!rec.contains(PRIVATE_WORDS), "{rec}");
    let journal = fs::read_to_string(e.root.join(".sc").join("journal.jsonl")).unwrap();
    assert!(!journal.contains(PRIVATE_WORDS));
    let stored = serde_json::to_string(&e.repo.check_records(&tip).unwrap()).unwrap();
    assert!(!stored.contains(PRIVATE_WORDS));
}

/// `sc audits`, `--only` included, stores no record; rules with only
/// audits still refuse direct commits and merges without a record.
#[test]
fn rt_va15_on_demand_runs_store_nothing() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    let rep = e.repo.run_audits(&tip, "main", Some("leak"), None).unwrap();
    assert_eq!(rep.blocking, 1);
    assert!(!checks_file(&e, &tip).exists());
    let err = e.repo.merge("feat", &agent(), None).unwrap_err();
    assert!(matches!(err, RepoError::Checks(_)), "{err}");
    put(&e.root, "src/direct.rs", "fn d() {}\n");
    let err = commit(&e, "direct", person("alice")).unwrap_err();
    assert!(matches!(err, RepoError::Checks(_)), "{err}");
}

/// A record made under older rules (checks only, no audits) is refused
/// once the rules name an audit, unsigned as well as signed.
#[test]
fn rt_va16_a_record_from_before_the_audit_is_refused() {
    let (e, tip) = setup(&format!(
        "check ok exit 0\naudit leak {}\n",
        emit(&high(), 1)
    ));
    let mut rec = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap()
        .record;
    fs::remove_file(checks_file(&e, &tip)).unwrap();
    rec.format = 1;
    rec.audits.clear();
    append_record(&e, &tip, &rec);
    let err = e.repo.merge("feat", &agent(), None).unwrap_err();
    assert!(matches!(err, RepoError::Checks(_)), "{err}");
    assert!(err.to_string().contains("different audits"), "{err}");
}

/// RT VA-17: an approval is for the commit, not for what the audits
/// found. One given before `sc verify` ran (say, for a protected path, or
/// "looks fine" on the diff) also covers blocking findings nobody had seen.
/// Fix: an approval covers audit items only when it is newer than the
/// accepted record (or signs the record's findings hash), and `sc approve`
/// shows the audit counts it is approving.
#[test]
fn rt_va17_an_approval_given_before_the_audits_ran_covers_them() {
    let (e, tip) = setup(&format!("audit leak {}\n", emit(&high(), 1)));
    approve(&e, &tip);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let res = e
        .repo
        .verify(&tip, "main", None, &person("ci"), None)
        .unwrap();
    assert_eq!(res.audits.as_ref().unwrap().blocking, 1);
    assert!(
        e.repo.merge("feat", &agent(), None).is_err(),
        "an approval older than the findings let them land"
    );
}
