//! File locks between people's computers, kept by the host.

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use programs::*;
use sc::host::{Client, HostError};
use sc::sync::{Ask, Changed, FaultKind};
use serde_json::Value;
use std::path::Path;

/// ada and bob with a clone each of a repository with two pictures.
fn two() -> (World, Computer, Computer) {
    let w = studio();
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.sc(&["remote", "sc://studio/game"]);
    ada.write("art/hero.txt", "a hero");
    ada.work("art/tree.txt");
    w.host(&["account", "add", "bob"]);
    w.host(&["grant", "bob", "game", "push"]);
    let bob = w.computer("bob-pc");
    bob.joined(&w.invite("bob"));
    bob.sc(&["clone", "sc://studio/game", "game"]);
    (w, ada, bob)
}

fn locks(c: &Computer) -> Vec<Value> {
    serde_json::from_str(&c.sc(&["locks", "--json"])).unwrap()
}

/// Exit code 1, and what was said.
fn refused(c: &Computer, args: &[&str]) -> String {
    let o = c.attempt(args);
    assert_eq!(o.status.code(), Some(1), "{args:?}: {}", text(&o));
    text(&o)
}

#[test]
fn t362_a_lock_taken_on_one_computer_holds_on_every_other() {
    let (_w, ada, bob) = two();
    // Not known at bob's yet: the host refuses his push.
    ada.sc(&["lock", "art/hero.txt", "--note", "new hair"]);
    bob.write("art/hero.txt", "bob's hero");
    bob.sc(&["commit", "-m", "mine"]);
    let said = refused(&bob, &["push"]);
    assert!(
        said.contains("art/hero.txt") && said.contains("ada"),
        "{said}"
    );
    // That told him: now his commit stops, and status warns.
    bob.write("art/hero.txt", "bob's other hero");
    let said = refused(&bob, &["commit", "-m", "again"]);
    assert!(said.contains("locked by ada"), "{said}");
    assert!(bob.sc(&["status"]).contains("is locked by ada"));
    let all = locks(&bob);
    assert!(all.len() == 1 && all[0]["note"] == "new hair", "{all:?}");
    // He cannot take it, in any spelling, nor let go of it for her.
    assert!(refused(&bob, &["lock", "art/tree.txt", "art/HERO.txt"]).contains("ada"));
    refused(&bob, &["unlock", "art/hero.txt"]);
    assert_eq!(locks(&ada).len(), 1, "all or nothing");

    // Hers goes through.
    ada.work("art/hero.txt");
    assert_eq!(
        ada.sc(&["unlock", "art/hero.txt"]).trim(),
        "unlocked art/hero.txt"
    );
    assert_eq!(
        ada.sc(&["unlock", "art/hero.txt"]).trim(),
        "nothing was locked"
    );
    // A pull is enough to hear of it.
    bob.sc(&["undo"]);
    bob.write("art/hero.txt", "a hero");
    bob.sc(&["pull"]);
    bob.write("art/hero.txt", "bob's turn");
    bob.sc(&["commit", "-m", "now"]);
    bob.sc(&["push"]);
}

#[test]
fn t122_a_lock_is_the_token_holders_whatever_the_client_says() {
    let (w, ada, bob) = two();
    ada.sc(&["lock", "art/hero.txt"]);
    let as_ada = Computer {
        home: bob.home.clone(),
        person: "ada".into(),
    };
    refused(&as_ada, &["unlock", "art/hero.txt"]);
    as_ada.sc(&["lock", "art/tree.txt"]);
    let who = |c: &Computer, path: &str| {
        let l = locks(c).into_iter().find(|l| l["path"] == path).unwrap();
        l["by"]["person"].as_str().unwrap().to_string()
    };
    assert_eq!(who(&ada, "art/tree.txt"), "bob");
    // A person breaks a lock with a reason, and it is written down.
    bob.sc(&[
        "unlock",
        "art/hero.txt",
        "--break",
        "--reason",
        "ada is away",
    ]);
    let log = ada.sc(&["locks", "--log"]);
    assert!(
        log.contains("break  art/hero.txt by bob (held by ada; ada is away)"),
        "{log}"
    );

    // An agent may lock, but break nothing, and not hold back the rules.
    w.host(&[
        "account",
        "add",
        "helper",
        "--agent-of",
        "bob",
        "--model",
        "m-1",
    ]);
    w.host(&["grant", "helper", "game", "push"]);
    let agent = w.computer("helper-box");
    agent.joined(&w.invite("helper"));
    agent.sc(&["clone", "sc://studio/game", "game"]);
    let said = refused(
        &agent,
        &["unlock", "art/tree.txt", "--break", "--reason", "x"],
    );
    assert!(said.contains("an agent cannot break"), "{said}");
    let o = agent.attempt(&["lock", ".sc-visibility"]);
    assert!(text(&o).contains("changed by people"), "{}", text(&o));
    agent.sc(&["lock", "art/new.txt"]);
    // Its person is someone else to a lock.
    refused(&bob, &["unlock", "art/new.txt"]);

    // Who may only read sees them, no more.
    w.host(&["grant", "bob", "game", "read"]);
    assert_eq!(locks(&bob).len(), 2);
    assert!(!bob.attempt(&["lock", "art/b.txt"]).status.success());
    assert!(!bob.attempt(&["unlock", "art/tree.txt"]).status.success());
    w.host(&["grant", "bob", "game", "nothing"]);
    assert!(!bob.attempt(&["locks"]).status.success());
    assert_eq!(locks(&ada).len(), 2);
}

/// Whether any file under `dir` holds `what`.
fn holds(dir: &Path, what: &str) -> bool {
    std::fs::read_dir(dir).unwrap().flatten().any(|e| {
        let p = e.path();
        if p.is_dir() {
            holds(&p, what)
        } else {
            let raw = std::fs::read(p).unwrap();
            raw.windows(what.len()).any(|w| w == what.as_bytes())
        }
    })
}

#[test]
fn t118_a_private_name_never_reaches_the_host() {
    let (mut w, ada, _bob) = two();
    ada.write("design/secret-boss.txt", "x");
    for args in [
        &["lock", "design/secret-boss.txt"][..],
        &["lock", "art/hero.txt", "design/secret-boss.txt"],
        &["unlock", "design/secret-boss.txt"],
        &[
            "unlock",
            "design/secret-boss.txt",
            "--break",
            "--reason",
            "x",
        ],
    ] {
        ada.attempt(args);
    }
    assert!(locks(&ada).is_empty());
    // Windows lets nobody read what a running host has locked.
    w.stop();
    assert!(!holds(&w.root.join("data"), "secret-boss"));
    w.run();
    // One that was locked before it became private can still be let go.
    ada.sc(&["lock", "art/hero.txt"]);
    ada.write(
        ".sc-visibility",
        "public **\nprivate design/**\nprivate art/**\n",
    );
    assert!(ada.sc(&["unlock", "art/hero.txt"]).contains("unlocked"));
}

/// Asks the host as `c`, but without the checks that `sc` makes first.
fn raw(c: &Computer, ask: &Ask) -> Result<Vec<String>, HostError> {
    let known: sc::hosts::Known = serde_json::from_value(c.known()["studio"].clone()).unwrap();
    let way = known.way().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut c = Client::through(&way, Some(known.token.clone())).await?;
        Ok(c.ask::<Changed>(ask).await?.paths)
    })
}

/// A client of one's own does not ask the rules before it names a file. The
/// host does, by those of its main line.
#[test]
fn t118_the_host_itself_takes_no_lock_on_a_private_path() {
    let (mut w, ada, _bob) = two();
    let lock = |paths: &[&str]| Ask::Lock {
        repository: "game".into(),
        paths: paths.iter().map(ToString::to_string).collect(),
        note: String::new(),
    };
    for paths in [
        &["design/secret-boss.txt"][..],
        &["art/hero.txt", "design/secret-boss.txt"],
        &["design"],
    ] {
        match raw(&ada, &lock(paths)) {
            Err(HostError::Fault(f)) => {
                assert_eq!(f.kind, FaultKind::Refused, "{f:?}");
                assert!(f.message.contains("not public"), "{f:?}");
            }
            r => panic!("{paths:?}: {r:?}"),
        }
    }
    assert!(locks(&ada).is_empty(), "all or nothing");
    // The same way in works for what is public.
    assert_eq!(
        raw(&ada, &lock(&["art/hero.txt"])).unwrap(),
        ["art/hero.txt"]
    );
    w.stop();
    assert!(!holds(&w.root.join("data"), "secret-boss"));
    w.run();
}

/// Somebody without the private files opens the rules, so the host's say
/// nothing against the name any more. The file is still private in the commit
/// that ada has, and only she can see that: her `sc` does not send the name.
#[test]
fn t118_a_file_that_is_still_private_is_not_named_after_the_rules_were_opened() {
    let (mut w, ada, bob) = two();
    ada.sc(&["private", "setup", "--no-recovery"]);
    ada.write("design/secret-boss.txt", "x");
    ada.work("b.txt");
    bob.sc(&["pull"]);
    bob.write(".sc-visibility", "public **\n");
    bob.sc(&["commit", "-m", "open", "--skip-private", "--allow-exposure"]);
    bob.sc(&["push"]);
    ada.sc(&["pull"]);
    assert_eq!(ada.read(".sc-visibility"), "public **\n");
    for args in [
        &["lock", "design/secret-boss.txt"][..],
        &["lock", "art/hero.txt", "design/secret-boss.txt"],
    ] {
        let said = text(&ada.attempt(args));
        assert!(said.contains("private in the current commit"), "{said}");
    }
    assert_eq!(
        ada.sc(&["unlock", "design/secret-boss.txt"]).trim(),
        "nothing was locked"
    );
    assert!(locks(&ada).is_empty());
    w.stop();
    assert!(!holds(&w.root.join("data"), "secret-boss"));
    w.run();
}

#[test]
fn t362_very_many_locks_come_in_parts_and_a_bad_list_is_asked_for_anew() {
    let (_w, ada, bob) = two();
    let note = "n".repeat(500);
    for k in 0..2 {
        let paths: Vec<String> = (0..900).map(|i| format!("art/{k}/{i:03}.txt")).collect();
        let mut args = vec!["lock", "--note", &note];
        args.extend(paths.iter().map(String::as_str));
        ada.sc(&args);
    }
    let all = locks(&bob);
    assert_eq!(all.len(), 1800);
    assert!(
        all.windows(2)
            .all(|w| w[0]["path"].as_str() < w[1]["path"].as_str())
    );
    let log = bob.sc(&["locks", "--log"]);
    assert_eq!(log.lines().count(), 1800);

    // What this copy knows of them is damaged: it says how to go on.
    let known = bob.home.join("game/.sc/local/host-locks.json");
    std::fs::write(&known, "{").unwrap();
    bob.write("b.txt", "b");
    let said = text(&bob.attempt(&["commit", "-m", "b"]));
    assert!(said.contains("sc locks"), "{said}");
    bob.sc(&["locks"]);
    bob.sc(&["commit", "-m", "b"]);
    std::fs::write(&known, "{").unwrap();
    bob.sc(&["push"]);
    assert!(std::fs::metadata(&known).unwrap().len() > 1000);
}
