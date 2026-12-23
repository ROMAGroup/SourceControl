//! Guards of the rules themselves (T7, T46 to T48, T65, T128, T140): what a
//! rules file may say, how two files combine, and what a signature covers.
//! No other test noticed when these were taken out.

use sc::audit::Severity;
use sc::crypto::Key;
use sc::gov::{self, Approval, AuditSummary, CheckRecord, CheckRun, Governance};
use sc::policy::{Class, Policy};

fn pk(k: &Key) -> String {
    gov::public_key_hex(k).unwrap()
}

fn rules(text: &str) -> Governance {
    Governance::parse(text).unwrap()
}

/// `v` with each of its fields changed in turn, as a hand-edited copy.
fn edited<T>(v: &T) -> Vec<(String, T)>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    use serde_json::{Value, json};
    let whole = serde_json::to_value(v).unwrap();
    let mut out = Vec::new();
    for (name, old) in whole.as_object().unwrap() {
        let mut new = match old {
            Value::Bool(b) => json!(!b),
            Value::Number(n) => json!(n.as_u64().unwrap() + 1),
            Value::String(s) => json!(format!("{s}x")),
            Value::Null => json!("x"),
            other => other.clone(),
        };
        if let Value::Array(a) = &mut new {
            let removed = a.pop();
            assert!(removed.is_some(), "{name} is empty: nothing to edit");
        }
        let mut copy = whole.clone();
        copy[name] = new;
        out.push((name.clone(), serde_json::from_value(copy).unwrap()));
    }
    out
}

/// T7: every kind of file on the built-in list, whatever the rules say.
#[test]
fn t7_every_listed_credential_file_is_never_stored() {
    let p = Policy::parse("public **").unwrap();
    for path in [
        ".env",
        ".env.local",
        "prod.env",
        ".envrc",
        ".netrc",
        "_netrc",
        ".git-credentials",
        ".aws/credentials",
        ".docker/config.json",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".htpasswd",
        "a.ppk",
        "a.pem",
        "a.key",
        "a.p12",
        "a.pfx",
        "id_rsa",
        "id_ecdsa",
        "id_ed25519_work",
        "a.keystore",
        "a.jks",
    ] {
        assert_eq!(p.classify(path), Class::Never, "{path}");
        assert_eq!(p.classify(&format!("deep/er/{path}")), Class::Never);
    }
}

/// T46, T47: every field of an approval is signed. An edited time would let
/// one given before the findings count after them, an edited branch would
/// carry it to another branch.
#[test]
fn t47_every_field_of_an_approval_is_signed() {
    let k = Key::generate().unwrap();
    let g = rules(&format!("approver ann {0}\napprover annx {0}\n", pk(&k)));
    let a = Approval::sign(&k, "repo", "c1", "main", "ann", 5, false, "ok").unwrap();
    let whole = |a: &Approval| a.verify(&g, &a.repository, &a.commit, &a.branch);
    assert_eq!(whole(&a), Ok(()));
    let tries = edited(&a);
    assert_eq!(tries.len(), 10);
    for (field, a) in tries {
        assert!(whole(&a).is_err(), "{field}");
    }
}

fn run(name: &str, command: &str, ok: bool) -> CheckRun {
    CheckRun {
        name: name.into(),
        command: command.into(),
        ok,
        exit: Some(0),
        ms: 1,
        output_hash: String::new(),
        tail: String::new(),
    }
}

/// A passing record for [`RECORD_RULES`], every field filled in.
fn record() -> CheckRecord {
    CheckRecord {
        format: 2,
        repository: "repo".into(),
        commit: "c1".into(),
        into: "main".into(),
        base: Some("b0".into()),
        checks: vec![run("t", "sh t.sh", true)],
        replay: "passed".into(),
        restored: vec!["tests/a.rs".into()],
        held_out: 1,
        replay_checks: vec![run("t", "sh t.sh", true)],
        audits: vec![AuditSummary {
            name: "s".into(),
            command: "builtin:secrets".into(),
            completed: true,
            counts: [0; 5],
        }],
        time: 5,
        runner: None,
        key: None,
        sig: None,
    }
}

const RECORD_RULES: &str = "check t sh t.sh\naudit s builtin:secrets\n";

/// T65, T140: every field of a check record is signed: `failed` cannot
/// become `passed`, nor an old record a new one.
#[test]
fn t65_every_field_of_a_check_record_is_signed() {
    let k = Key::generate().unwrap();
    let mut r = record();
    r.sign(&k, "ci").unwrap();
    let tries = edited(&r);
    assert_eq!(tries.len(), 15);
    for (field, r) in [("nothing".to_string(), r)].into_iter().chain(tries) {
        // Rules that ask for exactly what the edited record holds, so only
        // the signature can refuse it.
        let mut text = format!("runner ci {0}\nrunner cix {0}\n", pk(&k));
        for c in &r.checks {
            text.push_str(&format!("check {} {}\n", c.name, c.command));
        }
        for a in &r.audits {
            text.push_str(&format!("audit {} {}\n", a.name, a.command));
        }
        let v = r.verify(&rules(&text), &r.repository, &r.commit, &r.into);
        assert_eq!(v.is_ok(), field == "nothing", "{field}: {v:?}");
    }
}

/// T63, T140: a record counts only for the checks the rules name now, with
/// the commands they have now, and an audit's counts must be possible.
#[test]
fn t63_a_record_of_other_checks_does_not_count() {
    let verify = |r: &CheckRecord, text: &str| r.verify(&rules(text), "repo", "c1", "main");
    let r = record();
    assert_eq!(verify(&r, RECORD_RULES), Ok(()));
    for other in [
        "check t sh t.sh\ncheck u sh u.sh\naudit s builtin:secrets\n",
        "check t sh stricter.sh\naudit s builtin:secrets\n",
        "check u sh t.sh\naudit s builtin:secrets\n",
        "audit s builtin:secrets\n",
        "check t sh t.sh\n",
    ] {
        assert!(verify(&r, other).is_err(), "{other}");
    }
    let mut r = record();
    r.audits[0].counts[0] = gov::MAX_AUDIT_COUNT;
    assert_eq!(verify(&r, RECORD_RULES), Ok(()));
    r.audits[0].counts[0] += 1;
    assert!(verify(&r, RECORD_RULES).is_err());
}

/// T133: a record in which nothing ran did not pass.
#[test]
fn a_record_of_nothing_has_not_passed() {
    let mut r = record();
    assert!(r.passed());
    r.checks.clear();
    r.audits.clear();
    assert!(!r.passed());
}

/// T49: the files that hold the rules are protected in any case, since
/// Windows and macOS open the same file for each.
#[test]
fn t49_the_rules_files_are_protected_in_any_case() {
    let g = rules("branch main\n");
    for p in [".sc-governance", ".SC-Governance", ".Sc-Visibility"] {
        assert!(g.protection(p).is_some(), "{p}");
    }
    assert!(g.protection("docs/.sc-governance").is_none());
}

/// T128: two files that name one audit block at the lower of their levels,
/// whichever file has it.
#[test]
fn t128_the_lower_blocking_level_wins() {
    let level = |main: &str, own: &str| {
        let audit = |l: &str| rules(&format!("audit s block={l} builtin:secrets\n"));
        let g = Governance::merge(audit(main), audit(own), "rel", 20_000);
        g.audits.iter().map(|a| a.block).collect::<Vec<_>>()
    };
    assert_eq!(level("low", "critical"), [Some(Severity::Low)]);
    assert_eq!(level("critical", "low"), [Some(Severity::Low)]);
}

/// A line that says two things, or nothing sensible, is an error with its
/// number: a second `approver ann` must not quietly replace the first.
#[test]
fn contradictory_and_senseless_lines_are_errors() {
    let (a, b) = ("11".repeat(32), "22".repeat(32));
    for bad in [
        format!("approver ann {b}"),
        format!("runner ci {b}"),
        format!("approver an/n {b}"),
        "owner src/** an/n".into(),
        "approvals 0".into(),
        "approvals 21".into(),
        "check t false".into(),
        "check u/v true".into(),
        "audit s builtin:risky-code".into(),
        "freeze main 2026-12-20 2026-12-19".into(),
        "freeze main 2026-13-01 2027-01-01".into(),
        "branch ../main".into(),
    ] {
        let text = format!(
            "approver ann {a}\nrunner ci {a}\ncheck t true\naudit s builtin:secrets\n{bad}\n"
        );
        let e = Governance::parse(&text).err();
        assert_eq!(e.map(|e| e.line), Some(5), "{bad}");
    }
}

/// A choice in braces can be empty, `?` is a letter with an accent too, and
/// neither leaves a path without its rule.
#[test]
fn braces_and_letters_leave_no_path_out() {
    let g = rules(
        "branch main\nprotect {,old-}secret/**\nprotect draft?\nowner {,x/}net/** bob\nagent-deny claude{,-*} {.github,ci{,/}}/**\ntests spec{,s}/**\n",
    );
    for p in [
        "secret/k",
        "old-secret/k",
        "Secret/k",
        "draft\u{e9}",
        "net/a",
        "x/net/a",
    ] {
        assert!(g.protection(p).is_some() || g.owners_of(p).is_some(), "{p}");
    }
    assert!(g.protection("new-secret/k").is_none());
    assert!(g.agent_denied("claude", ".github/x").is_some());
    assert!(g.agent_denied("claude-2", "ci/x").is_some());
    assert!(g.is_listed_test("spec/a") && g.is_listed_test("specs/a"));
}

/// A pattern that an older `sc` took and this one cannot read is in some
/// branch already. It does not lock that, and it covers everything rather
/// than nothing.
#[test]
fn a_pattern_that_is_too_much_covers_everything() {
    let many = "{a,b}".repeat(12);
    let g = rules(&format!(
        "branch main\nprotect {many}\nagent-deny {many} ci/**\n"
    ));
    assert!(g.protection("anything").is_some());
    assert!(g.agent_denied("claude", "ci/x").is_some());
    // New ones are refused.
    let e = Governance::check_new(&format!("branch main\nprotect {many}\n"));
    assert!(e.unwrap_err().to_string().contains("line 2"));
}
