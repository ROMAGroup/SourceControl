//! Red team of who may put a branch in line (docs/queue.md, "Who may put a
//! branch in line"): someone who can write to the shared repository, and
//! whom its rules do not name, wants the lander to run their code.
mod queue_common;

use queue_common::*;
use sc::crypto::Key;
use sc::gov::{Queueing, Vouch};
use sc::repo::{Lander, LanderOpts, QueueEntry, QueueEvent, QueueState, Repo, RepoError};
use serde_json::{Value, json};
use std::fs;
use std::time::{Duration, Instant};

/// A key and the rules' line for it.
fn key(q: &Q, name: &str) -> (Key, String) {
    let at = q.d.path().join(format!("{name}.key"));
    let k = sc::config::write_new_key_kind(&at, sc::config::KeyKind::Queuer).unwrap();
    let line = format!("queuer {name} {}\n", sc::gov::public_key_hex(&k).unwrap());
    (k, line)
}

/// A repository, a folder where every check run notes the files it saw
/// (`evil`: one of eve's), ann's key, which the rules name, and eve's.
struct W {
    q: Q,
    notes: tempfile::TempDir,
    ann: Key,
    eve: Key,
    named: String,
}

impl W {
    fn new() -> W {
        let notes = signals();
        let at = notes.path().join("evil");
        let check = format!("check tests ! test -e evil || : > '{}'\n", at.display());
        let mut q = Q::new(&check);
        let ((ann, line), (eve, _)) = (key(&q, "ann"), key(&q, "eve"));
        let named = format!("{check}{line}");
        set_rules(&mut q, &named);
        W {
            q,
            notes,
            ann,
            eve,
            named,
        }
    }

    fn evil_ran(&self) -> bool {
        self.notes.path().join("evil").exists()
    }

    /// A branch of eve's in the shared repository, and its commit.
    fn evil(&mut self, name: &str) -> String {
        let eve = person("eve");
        let c = self.q.branch(name, &[("evil", name)], &eve);
        self.q.w.push(&self.q.hub, name, &eve, None, None).unwrap();
        c
    }

    /// A signature for `commit` of `branch` onto `main`.
    fn sign(&self, k: &Key, branch: &str, commit: &str) -> Value {
        let hub = self.q.hub();
        let what = Queueing {
            repository: hub.id(),
            commit,
            branch,
            onto: "main",
        };
        serde_json::to_value(Vouch::sign(k, &what).unwrap()).unwrap()
    }

    fn put_signed(&mut self, name: &str) -> QueueEntry {
        let me = agent("claude");
        self.q.branch(name, &[(name, "x")], &me);
        self.add(name, Some(&self.ann)).unwrap()
    }

    fn add(&self, name: &str, k: Option<&Key>) -> Result<QueueEntry, RepoError> {
        let me = agent("claude");
        (self.q.w).queue_add_as(name, "main", "", &me, k, None, None)
    }

    /// Whether the lander's own copy has a commit.
    fn bench_has(&self, commit: &str) -> bool {
        let bench = Repo::open(&self.q.d.path().join("bench").join("tree")).unwrap();
        assert!(bench.read_commit(&self.q.tip()).is_ok(), "it is the bench");
        bench.read_commit(commit).is_ok()
    }
}

/// New rules on `main`, which is not protected here.
fn set_rules(q: &mut Q, rules: &str) {
    let ann = person("ann");
    q.w.switch("main", None, false, &ann).unwrap();
    q.w.pull(&q.hub, "main", false, &ann, None, None).unwrap();
    q.more("main", &[(".sc-governance", rules)], &ann);
    q.w.push(&q.hub, "main", &ann, None, None).unwrap();
}

/// An entry as someone who can write to the shared folder makes it up.
fn made_up(id: u64, branch: &str, commit: &str, state: &str) -> Value {
    json!({
        "id": id, "branch": branch, "commit": commit, "onto": "main",
        "by": {"person": "ann"}, "signed_by": "ann", "added": 1, "turn": id,
        "state": state,
    })
}

/// Writes the table by hand; the log stays as it is.
fn write_table(q: &Q, waiting: &[Value], done: &[Value]) {
    let at = q.hub.join(".sc/queue/state.json");
    let mut t: Value = fs::read(&at).map_or_else(
        |_| {
            json!({"format": 1, "last": "", "next": 1, "turns": 1, "waiting": {},
                "done": [], "paused": {}, "broken": {}, "failures": {}})
        },
        |raw| serde_json::from_slice(&raw).unwrap(),
    );
    for e in waiting {
        t["waiting"][e["id"].to_string()] = e.clone();
    }
    for e in done {
        t["done"].as_array_mut().unwrap().insert(0, e.clone());
    }
    (t["next"], t["turns"]) = (50.into(), 50.into());
    fs::create_dir_all(at.parent().unwrap()).unwrap();
    fs::write(&at, serde_json::to_vec(&t).unwrap()).unwrap();
}

fn kind(e: &QueueEntry) -> &str {
    e.why.as_ref().map_or("", |w| &w.kind)
}

fn step_by_step(q: &Q, batch: usize) -> Lander {
    let opts = LanderOpts { batch, ..opts() };
    q.lander_with(opts, None).unwrap()
}

#[test]
fn t600_only_who_the_rules_name_puts_a_branch_in_line() {
    let mut w = W::new();
    w.q.branch("a", &[("a", "x")], &agent("claude"));
    for k in [None, Some(&w.eve)] {
        let said = w.add("a", k).unwrap_err();
        assert_eq!(said.exit_code(), 1);
        assert!(said.to_string().contains("queuer"), "{said}");
    }
    let s = w.q.w.queue_status("main").unwrap();
    assert!(s.queuers_named && s.waiting.is_empty(), "{s:?}");
    assert!(!w.q.hub().branches().unwrap().contains_key("a"), "no push");
    let e = w.add("a", Some(&w.ann)).unwrap();
    let s = w.q.w.queue_status("main").unwrap();
    assert_eq!(s.waiting[0].signed_by.as_deref(), Some("ann"));
    assert_eq!(w.q.entry(e.id).signed_by.as_deref(), Some("ann"));
    drain(&mut w.q.lander());
    assert_eq!(w.q.state(e.id), QueueState::Landed);
    // A line `*` leaves it to who can write there, as no line does.
    let rules = w.named.replace("queuer ann", "queuer *\nqueuer ann");
    set_rules(&mut w.q, &rules);
    w.q.branch("b", &[("b", "x")], &agent("claude"));
    let b = w.add("b", None).unwrap();
    assert_eq!(w.q.entry(b.id).signed_by, None);
    drain(&mut w.q.lander());
    assert_eq!(w.q.state(b.id), QueueState::Landed);
}

/// Without a `queuer` line all is as it was: nobody needs a key, and a name
/// that nobody checked is shown as no more than that.
#[test]
fn t600_without_a_line_anyone_who_can_write_there_may() {
    let mut q = Q::new(&format!("{}\n", check()));
    let (k, _) = key(&q, "ann");
    q.put("a", &[("a", "x")]);
    let me = agent("claude");
    q.branch("b", &[("b", "x")], &me);
    q.w.queue_add_as("b", "main", "", &me, Some(&k), None, None)
        .unwrap();
    let s = q.w.queue_status("main").unwrap();
    assert!(!s.queuers_named);
    assert!(s.waiting.iter().all(|e| e.signed_by.is_none()));
    drain(&mut q.lander());
    assert!(q.has("a") && q.has("b"));
}

/// Entries written into the record by hand, alone and between good ones:
/// nothing of them comes to the lander's copy, and none of their code runs.
#[test]
fn t600_an_entry_made_up_in_the_record_is_not_taken_in_or_run() {
    for batch in [1, 8] {
        let mut w = W::new();
        let good = w.put_signed("good");
        let other = w.put_signed("other");
        let bad = ["e1", "e2", "e3", "e4", "e5", "e6"];
        let commits = bad.map(|b| w.evil(b));
        let ids: Vec<u64> = (10..16).collect();
        let mut all: Vec<Value> = (ids.iter().zip(bad).zip(&commits))
            .map(|((id, b), c)| made_up(*id, b, c, "waiting"))
            .collect();
        // Nothing; eve's own; ann's for another commit; hers with eve's key
        // on it; ann's for this commit under another branch's name; and
        // what is no signature, which nobody is shown.
        all[1]["vouch"] = w.sign(&w.eve, bad[1], &commits[1]);
        all[2]["vouch"] = serde_json::to_value(good.vouch.as_ref().unwrap()).unwrap();
        all[3]["vouch"] = w.sign(&w.eve, bad[3], &commits[3]);
        all[3]["vouch"]["key"] = all[2]["vouch"]["key"].clone();
        all[4]["vouch"] = w.sign(&w.ann, "else", &commits[4]);
        all[5]["vouch"] = json!({"key": "\u{1b}[2J", "sig": "x".repeat(4000)});
        // At the front, in the middle and at the end.
        (all[0]["first"], all[1]["turn"]) = (true.into(), json!(1));
        write_table(&w.q, &all, &[]);
        let s = w.q.w.queue_status("main").unwrap();
        let signed: Vec<u64> = (s.waiting.iter())
            .filter(|e| e.signed_by.is_some())
            .map(|e| e.id)
            .collect();
        assert_eq!(signed, [good.id, other.id], "{s:?}");
        drain(&mut step_by_step(&w.q, batch));
        for (id, c) in ids.iter().zip(&commits) {
            let e = w.q.entry(*id);
            assert_eq!((e.state, kind(&e)), (QueueState::SentBack, "not-allowed"));
            assert!(!w.bench_has(c), "#{id} was taken in");
        }
        assert_eq!(w.q.entry(15).vouch, None);
        assert!(!w.evil_ran() && !w.q.has("evil"));
        for e in [good, other] {
            assert_eq!(w.q.state(e.id), QueueState::Landed);
        }
    }
}

/// The rules are `main`'s: a branch that names its own author changes
/// nothing, also when it is for another branch than `main`.
#[test]
fn t600_a_branch_does_not_name_who_may_queue_it() {
    let mut w = W::new();
    let eve = person("eve");
    let line = format!("queuer eve {}\n", sc::gov::public_key_hex(&w.eve).unwrap());
    let own = format!("{}{line}", w.named);
    let c =
        w.q.branch("e", &[("evil", "x"), (".sc-governance", &own)], &eve);
    assert!(w.add("e", Some(&w.eve)).is_err());
    w.q.w.push(&w.q.hub, "e", &eve, None, None).unwrap();
    let mut e = made_up(9, "e", &c, "waiting");
    e["vouch"] = w.sign(&w.eve, "e", &c);
    write_table(&w.q, &[e], &[]);
    drain(&mut w.q.lander());
    assert_eq!(kind(&w.q.entry(9)), "not-allowed");
    assert!(!w.evil_ran());
    // `rel` has rules of its own, with eve in them.
    w.q.w.push(&w.q.hub, "e", &eve, None, None).unwrap();
    w.q.w.switch("e", None, false, &eve).unwrap();
    w.q.w.switch("rel", None, true, &eve).unwrap();
    w.q.w.push(&w.q.hub, "rel", &eve, None, None).unwrap();
    w.q.branch("f", &[("evil", "y")], &eve);
    let r = (w.q.w).queue_add_as("f", "rel", "", &eve, Some(&w.eve), None, None);
    assert!(matches!(r, Err(RepoError::Governance(_))), "{r:?}");
}

/// What a change that was sent back clashes with is looked for by running it
/// again: not for one that nobody who may signed, and not on top of commits
/// that the branch never had. (The lander's copy can have both, from before
/// the rules named anyone.)
#[test]
fn t600_the_clash_search_runs_nothing_of_eves() {
    let mut w = W::new();
    let (eve, me) = (person("eve"), agent("claude"));
    let open = w.named.lines().next().unwrap().to_string();
    set_rules(&mut w.q, &open);
    w.evil("e");
    let c = w.q.more("e", &[("evil", "more")], &eve);
    let a = w.q.branch("hers", &[("hers", "x")], &me);
    let both = [w.q.add("e", &eve), w.q.add("hers", &me)];
    let files = ["evil".into(), "hers".into()];
    w.q.w.lock_files(&files, "", &person("zoe")).unwrap();
    drain(&mut w.q.lander());
    for e in &both {
        w.q.w.queue_remove(e.id, &person("zoe")).unwrap();
    }
    assert!(w.bench_has(&c) && w.bench_has(&a) && !w.evil_ran());
    let rules = w.named.clone();
    set_rules(&mut w.q, &rules);

    let mut back = made_up(8, "e", &c, "sent-back");
    back["why"] = json!({"kind": "check-failed", "summary": "x", "failed_on": w.q.tip()});
    // Ann's own change, said to have failed on top of eve's two commits.
    let mut anns = made_up(9, "hers", &a, "sent-back");
    anns["vouch"] = w.sign(&w.ann, "hers", &a);
    anns["why"] = json!({"kind": "check-failed", "summary": "x", "failed_on": c});
    write_table(&w.q, &[], &[back, anns]);
    drain(&mut w.q.lander());
    assert!(!w.evil_ran());
    for id in [8, 9] {
        assert_eq!(w.q.entry(id).why.unwrap().clash, None);
    }
}

/// The rules drop a key between two tests of the search for what its entry
/// clashes with: nothing more of it is run.
#[test]
fn t600_a_key_taken_out_ends_the_clash_search() {
    let runs = signals();
    let note = runs.path().join("runs");
    let check = format!(
        "check tests ! test -e a || {{ echo x >> '{}'; ! test -e with4; }}\n",
        note.display()
    );
    let mut q = Q::new(&check);
    let ((ann, line), (bobs, bob)) = (key(&q, "ann"), key(&q, "bob"));
    set_rules(&mut q, &format!("{check}{line}{bob}"));
    let me = agent("claude");
    q.branch("a", &[("a", "x")], &me);
    let mut l = step_by_step(&q, 1);
    for i in 0..6 {
        let name = format!("with{i}");
        q.branch(&name, &[(&name, "x")], &me);
        (q.w)
            .queue_add_as(&name, "main", "", &me, Some(&bobs), None, None)
            .unwrap();
        drain(&mut l);
    }
    let e = (q.w).queue_add_as("a", "main", "", &me, Some(&ann), None, None);
    let e = e.unwrap();
    let ran = || fs::read_to_string(&note).map_or(0, |t| t.lines().count());
    // Until the search is under way, with more to test.
    loop {
        let did = l.step().unwrap();
        if format!("{did:?}").contains("looking for what") {
            break;
        }
    }
    assert_eq!(kind(&q.entry(e.id)), "check-failed");
    set_rules(&mut q, &format!("{check}{bob}"));
    let before = ran();
    drain(&mut l);
    assert_eq!(ran(), before);
    assert_eq!(q.entry(e.id).why.unwrap().clash, None);
}

/// `failed_on` names a commit, like the fields beside it.
#[test]
fn t600_what_a_change_failed_on_is_a_commit() {
    let mut w = W::new();
    let c = w.evil("e");
    let mut back = made_up(8, "e", &c, "sent-back");
    back["why"] = json!({"kind": "check-failed", "summary": "x", "failed_on": "../../x"});
    write_table(&w.q, &[], &[back]);
    let r = w.q.w.queue_status("main");
    assert!(matches!(&r, Err(RepoError::Corrupt(w)) if w.contains("commit id")));
}

/// A lock on a file in it, or anything else to wait for, does not keep an
/// unsigned entry in line, and whoever may queue takes over the same commit.
#[test]
fn t600_an_unsigned_entry_holds_up_nobody() {
    let mut w = W::new();
    let me = agent("claude");
    let c = w.q.branch("a", &[("start", "x")], &me);
    w.q.w.push(&w.q.hub, "a", &me, None, None).unwrap();
    write_table(&w.q, &[made_up(1, "a", &c, "waiting")], &[]);
    let e = w.add("a", Some(&w.ann)).unwrap();
    assert_eq!((e.id, e.by.agent.as_deref()), (1, Some("claude")));
    assert_eq!(w.q.entry(1).signed_by.as_deref(), Some("ann"));
    // Signed already: nothing is written for the same again.
    let n = w.q.w.queue_events().unwrap().len();
    w.add("a", Some(&w.ann)).unwrap();
    assert_eq!(w.q.w.queue_events().unwrap().len(), n);

    let c = w.q.branch("b", &[("start", "y")], &me);
    w.q.w.push(&w.q.hub, "b", &me, None, None).unwrap();
    write_table(&w.q, &[made_up(2, "b", &c, "waiting")], &[]);
    w.q.w
        .lock_files(&["start".into()], "", &person("zoe"))
        .unwrap();
    drain(&mut w.q.lander());
    let (a, b) = (w.q.entry(1), w.q.entry(2));
    assert_eq!(a.blocked.map(|b| b.kind).as_deref(), Some("locked"));
    assert_eq!((b.state, kind(&b)), (QueueState::SentBack, "not-allowed"));
    // That says nothing against the branch: an agent who may puts it there.
    w.add("b", Some(&w.ann)).unwrap();
}

/// The rules drop a key while its change is tested.
#[test]
fn t600_a_key_taken_out_during_the_test_lands_nothing() {
    let mut q = Q::new("check tests true\n");
    let (s, (ann, line), (_, bob)) = (signals(), key(&q, "ann"), key(&q, "bob"));
    let on = s.path().join("on");
    let with = |l: &str| {
        format!(
            "check tests if test -e a; then echo x > '{}'; sleep 3; fi\n{l}",
            on.display()
        )
    };
    set_rules(&mut q, &with(&line));
    let me = agent("claude");
    q.branch("a", &[("a", "x")], &me);
    let e = (q.w).queue_add_as("a", "main", "", &me, Some(&ann), None, None);
    let e = e.unwrap();
    let mut l = q.lander();
    std::thread::scope(|t| {
        t.spawn(|| drain(&mut l));
        let from = Instant::now();
        while !on.exists() {
            assert!(from.elapsed() < Duration::from_secs(40), "never tested");
            std::thread::sleep(Duration::from_millis(30));
        }
        set_rules(&mut q, &with(&bob));
    });
    assert_eq!(kind(&q.entry(e.id)), "not-allowed");
    assert!(!q.has("a"));
}

/// A lander elsewhere says how its work went, not who put something there.
#[test]
fn t600_a_lander_elsewhere_changes_no_signature() {
    let mut w = W::new();
    let e = w.put_signed("a");
    let hub = w.q.hub();
    for vouch in [None, Some(w.sign(&w.eve, "a", &e.commit))] {
        let mut said = e.clone();
        said.vouch = vouch.map(|v| serde_json::from_value(v).unwrap());
        said.signed_by = Some("eve".into());
        let ev: QueueEvent = serde_json::from_value(json!({
            "time": 1, "action": "trying", "by": {"person": "ci"}, "onto": "main",
            "entry": said,
        }))
        .unwrap();
        let (last, _) = hub.queue_table().unwrap();
        let took = hub.queue_from_lander(&person("ci"), "main", &last, vec![ev]);
        assert!(took.unwrap());
        assert_eq!(w.q.entry(e.id).vouch, e.vouch);
        // Nor does the record say who it was: only the signature does.
        let logged = w.q.w.queue_events().unwrap().pop().unwrap();
        assert_eq!(logged.entry.unwrap().signed_by, None);
        assert_eq!(w.q.entry(e.id).signed_by.as_deref(), Some("ann"));
    }
}

/// The program: makes a key, signs with it, and says who signed.
#[test]
fn t600_the_program_says_who_signed() {
    let mut w = W::new();
    let d = w.q.d.path().to_path_buf();
    let home = d.join("home");
    let root = w.q.w.root().to_path_buf();
    let sc = |args: &[&str], key: Option<&str>| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sc"));
        c.args(args).current_dir(&root).env("HOME", &home);
        c.env("USERPROFILE", &home).env("SC_PERSON", "zoe");
        c.env_remove("SC_AGENT").env_remove("SC_QUEUER_KEY_FILE");
        key.map(|k| c.env("SC_QUEUER_KEY_FILE", d.join(k)));
        let o = c.output().unwrap();
        let said = [o.stdout, o.stderr].concat();
        (o.status.code(), String::from_utf8(said).unwrap())
    };
    let at = w.q.d.path().join("new.key").display().to_string();
    let (code, said) = sc(&["queue", "keygen", &at, "--as", "bot", "--json"], None);
    assert_eq!(code, Some(0), "{said}");
    let line = serde_json::from_str::<Value>(&said).unwrap()["line"].clone();
    let line = line.as_str().unwrap().to_string();
    let rules = format!("{}{line}\n", w.named);
    let me = agent("claude");
    set_rules(&mut w.q, &rules);
    w.q.branch("a", &[("a", "x")], &me);
    w.q.branch("b", &[("b", "x")], &me);
    let (code, said) = sc(&["queue", "add", "a"], None);
    assert!(code == Some(1) && said.contains("--key"), "{said}");
    assert_eq!(sc(&["queue", "add", "a", "--key", &at], None).0, Some(0));
    assert_eq!(sc(&["queue", "add", "b"], Some("ann.key")).0, Some(0));
    let c = w.evil("e");
    write_table(&w.q, &[made_up(9, "e", &c, "waiting")], &[]);
    let (_, said) = sc(&["queue"], None);
    for want in [
        "#1 a  by bot (signed)",
        "#2 b  by ann (signed)",
        "#9 e  by ann (not signed)",
    ] {
        assert!(said.contains(want), "{want}: {said}");
    }
    assert!(sc(&["queue", "show", "1"], None).1.contains("key of bot"));
    let s: Value = serde_json::from_str(&sc(&["queue", "--json"], None).1).unwrap();
    assert_eq!(s["queuers_named"], true);
    assert_eq!(s["waiting"][0]["signed_by"], "bot");
    assert_eq!(s["waiting"][2]["signed_by"], Value::Null);
}

/// A person's key for the queue is not there for the tests of what waits,
/// also where the folder that holds it was opened to them to read.
#[cfg(unix)]
#[test]
fn t600_the_tests_of_a_branch_do_not_see_the_key() {
    if !boxed() {
        return;
    }
    let mut w = W::new();
    let notes = w.notes.path().to_path_buf();
    let keys = tempfile::tempdir().unwrap();
    let (at, seen) = (keys.path().join("key"), notes.join("seen"));
    fs::write(&at, "a key").unwrap();
    let other = keys.path().join("other");
    fs::write(&other, "no key").unwrap();
    let check = format!(
        "check tests ! test -e a || {{ ! grep -q key '{other}' || : > '{seen}-ran'; ! grep -q key '{at}' || : > '{seen}'; }}\n",
        seen = seen.display(),
        other = other.display(),
        at = at.display()
    );
    set_rules(&mut w.q, &check);
    w.q.put("a", &[("a", "x")]);
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sc"));
    c.args(["queue", "run", "--once", "--at"]).arg(&w.q.hub);
    c.arg("--bench").arg(w.q.d.path().join("bench"));
    c.args(run_args()).arg("--see").arg(keys.path());
    c.current_dir(w.q.d.path());
    c.env("HOME", w.q.d.path().join("home"))
        .env("SC_PERSON", "ops");
    c.env_remove("SC_AGENT").env("SC_QUEUER_KEY_FILE", &at);
    let o = c.output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        notes.join("seen-ran").exists(),
        "{:?}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(!seen.exists());
}
