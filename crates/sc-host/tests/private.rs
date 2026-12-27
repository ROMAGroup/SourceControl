//! Private files between people's computers, over a host that cannot read them.

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use programs::*;
use sc_host::limits::Rate;
use serde_json::Value;
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;

/// Whether any file under `dir` holds `what`.
fn holds(dir: &Path, what: &[u8]) -> bool {
    std::fs::read_dir(dir).unwrap().any(|e| {
        let e = e.unwrap();
        match e.file_type().unwrap().is_dir() {
            true => holds(&e.path(), what),
            false => std::fs::read(e.path())
                .unwrap()
                .windows(what.len())
                .any(|w| w == what),
        }
    })
}

const PLAN: &str = "the secret plan of the last level";

/// ada at her desk, with a repository on the host that has a private file.
fn started(w: &World) -> Computer {
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    ada.sc(&["private", "setup", "--no-recovery"]);
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.sc(&["remote", "sc://studio/game"]);
    ada.write("design/plan.txt", PLAN);
    ada.work("a.txt");
    ada
}

fn bob(w: &World, computer: &str) -> Computer {
    w.try_host(&["account", "add", "bob"]);
    w.host(&["grant", "bob", "game", "push"]);
    let bob = w.computer(computer);
    bob.joined(&w.invite("bob"));
    bob
}

fn key(c: &Computer) -> String {
    c.sc(&["private", "key"]).trim().into()
}

#[test]
fn t355_private_files_reach_who_may_read_them_and_nobody_else() {
    let mut w = studio();
    let ada = started(&w);
    // Her other computer has another key: to the files it is another person.
    let bob = bob(&w, "bob-pc");
    // Without a vault everything public works, and he is told of nothing else.
    bob.sc(&["clone", "sc://studio/game", "game"]);
    assert!(bob.has("a.txt") && !bob.has("design/plan.txt"));
    assert_eq!(bob.sc(&["status"]), bob.sc(&["status"]));
    bob.write("bob.txt", "bob");
    let said = text(&bob.attempt(&["commit", "-m", "mine"]));
    assert!(said.contains("sc private setup"), "{said}");
    bob.sc(&["commit", "-m", "mine", "--skip-private"]);
    bob.sc(&["push"]);
    ada.sc(&["pull"]);
    assert!(ada.has("bob.txt") && ada.has("design/plan.txt"));

    // With one, he is told what to do.
    bob.sc(&["private", "setup", "--no-recovery"]);
    let said = bob.sc(&["pull"]);
    let his = key(&bob);
    assert!(said.contains(&his), "{said}");
    bob.write("design/bob.txt", "his idea");
    let said = text(&bob.attempt(&["commit", "-m", "mine"]));
    assert!(said.contains("sc private share"), "{said}");
    std::fs::remove_dir_all(bob.home.join("game/design")).unwrap();

    let said = ada.sc(&["private", "share", "bob", &his]);
    let hers = key(&ada);
    assert!(said.contains(&hers), "{said}");
    // It waits, but he does not take a ring from someone he does not know.
    let said = bob.sc(&["pull"]);
    assert!(said.contains("accept") && said.contains(&hers), "{said}");
    assert!(!bob.has("design/plan.txt"));
    bob.sc(&["private", "accept", &hers, "--name", "ada"]);
    assert_eq!(bob.read("design/plan.txt"), PLAN);
    assert_eq!(bob.sc(&["status", "--json"]).matches("path").count(), 0);

    // From then on it goes both ways, by itself.
    bob.write("design/bob.txt", "his idea");
    bob.write("design/plan.txt", "a better plan");
    bob.work("c.txt");
    ada.sc(&["pull"]);
    assert_eq!(ada.read("design/plan.txt"), "a better plan");
    assert_eq!(ada.read("design/bob.txt"), "his idea");
    let members = ada.sc(&["private", "members"]);
    assert!(
        members.contains("ada") && members.contains("bob"),
        "{members}"
    );

    // The host has none of it: not the text, not the names of the files.
    // (Windows lets nobody read what a running host has locked.)
    w.stop();
    for what in [
        PLAN,
        "a better plan",
        "his idea",
        "plan.txt",
        "bob.txt\":\"p",
    ] {
        assert!(!holds(&w.root.join("data"), what.as_bytes()), "{what}");
    }
    assert!(holds(&w.root.join("data"), b"b.txt") || holds(&w.root.join("data"), b"c.txt"));
    w.run();
    // A new clone has all of it at once.
    std::fs::rename(bob.home.join("game"), bob.home.join("old")).unwrap();
    bob.sc(&["clone", "sc://studio/game", "game"]);
    assert_eq!(bob.read("design/plan.txt"), "a better plan");
    assert_eq!(bob.sc(&["status", "--json"]).matches("path").count(), 0);
}

#[test]
fn t355_who_is_taken_out_reads_nothing_new() {
    let w = studio();
    let ada = started(&w);
    let bob = bob(&w, "bob-pc");
    bob.sc(&["private", "setup", "--no-recovery"]);
    bob.sc(&["clone", "sc://studio/game", "game"]);
    ada.sc(&["private", "share", "bob", &key(&bob)]);
    bob.sc(&["private", "accept", &key(&ada)]);
    assert_eq!(bob.read("design/plan.txt"), PLAN);
    ada.sc(&["private", "remove", "bob"]);
    ada.write("design/plan.txt", "not for bob");
    ada.work("b.txt");
    let said = bob.sc(&["pull"]);
    assert!(
        said.contains("locked") && said.contains("ada took you out"),
        "{said}"
    );
    // He puts nothing older in the place of what he cannot read.
    let said = refused(&bob, &["private", "restore"]);
    assert!(said.contains("ask ada"), "{said}");
    assert_ne!(
        std::fs::read_to_string(bob.home.join("game/design/plan.txt")).unwrap_or_default(),
        "not for bob"
    );
    // What he has stays, and he can go on with what is public.
    assert_eq!(bob.sc(&["status", "--json"]).matches("path").count(), 0);
    bob.write("free.txt", "public");
    bob.sc(&["commit", "-m", "free", "--skip-private"]);
    bob.sc(&["push"]);
    // He lets someone in himself. Nobody takes that from him.
    let eve = w.computer("eve-pc");
    eve.sc(&["private", "setup", "--no-recovery"]);
    bob.sc(&["private", "share", "eve", &key(&eve)]);
    assert_eq!(members(&ada), ["ada"]);
    ada.sc(&["pull"]);
    assert!(ada.has("free.txt") && ada.has("design/plan.txt"));
    assert_eq!(members(&ada), ["ada"]);
    ada.write("design/plan.txt", "still not for bob");
    ada.work("d.txt");
    assert!(bob.sc(&["pull"]).contains("locked"));
    // Nor does it get at the person's own vault, which nobody gave it.
    ada.write("design/new.txt", "x");
    let o = ada.attempt(&["--agent", "x", "--model", "m", "commit", "-m", "x"]);
    assert!(
        !o.status.success() && text(&o).contains("vault"),
        "{}",
        text(&o)
    );
    // An agent does not decide who can read.
    let o = ada.attempt(&[
        "--agent",
        "x",
        "--model",
        "m",
        "private",
        "share",
        "bob",
        &key(&bob),
    ]);
    assert!(
        !o.status.success() && text(&o).contains("person"),
        "{}",
        text(&o)
    );
}

/// Two people send private files at the same moment, and both of them arrive.
#[test]
fn t357_private_files_of_two_people_at_once_all_arrive() {
    let w = studio();
    let ada = started(&w);
    let bob = bob(&w, "bob-pc");
    bob.sc(&["private", "setup", "--no-recovery"]);
    bob.sc(&["clone", "sc://studio/game", "game"]);
    ada.sc(&["private", "share", "bob", &key(&bob)]);
    bob.sc(&["private", "accept", &key(&ada)]);
    for (c, name) in [(&ada, "ada"), (&bob, "bob")] {
        c.sc(&["switch", "-c", name]);
        for n in 0..3 {
            c.write(&format!("design/{name}{n}.txt"), &format!("{name}'s {n}"));
            c.sc(&["commit", "-m", "x"]);
        }
    }
    std::thread::scope(|s| {
        for c in [&ada, &bob] {
            s.spawn(move || c.sc(&["push"]));
        }
    });
    for (c, other) in [(&ada, "bob"), (&bob, "ada")] {
        c.sc(&["pull", other]);
        c.sc(&["merge", other]);
        for n in 0..3 {
            assert_eq!(
                c.read(&format!("design/{other}{n}.txt")),
                format!("{other}'s {n}")
            );
        }
    }
    // A merge made by one is whole for the other.
    ada.sc(&["push"]);
    bob.sc(&["pull", "ada"]);
    bob.sc(&["switch", "ada"]);
    assert_eq!(bob.read("design/bob2.txt"), "bob's 2");
}

/// Somebody whom nobody let in yet sees what merging each branch would do, can
/// merge the public files, and gets back out of it.
#[test]
fn t355_somebody_not_let_in_yet_can_see_merges_coming_and_drop_one() {
    let w = studio();
    let ada = started(&w);
    ada.sc(&["switch", "-c", "side"]);
    ada.work("b.txt");
    let bob = bob(&w, "bob-pc");
    bob.sc(&["clone", "sc://studio/game", "game"]);
    bob.write("c.txt", "his");
    bob.sc(&["commit", "-m", "mine", "--skip-private"]);
    let sees = || {
        let said = bob.sc(&["overlap"]);
        assert_eq!(said.lines().count(), 1, "{said}");
        assert!(said.contains("merges cleanly"), "{said}");
    };
    sees();
    let said = text(&bob.attempt(&["merge", "side"]));
    for way in ["`sc merge --abort`", "`sc commit --skip-private`"] {
        assert!(said.contains(way), "{said}");
    }
    assert!(bob.has("b.txt"));
    bob.sc(&["merge", "--abort"]);
    assert!(!bob.has("b.txt") && bob.has("c.txt"));
    // A vault that opens none of them yet changes nothing.
    bob.sc(&["private", "setup", "--no-recovery"]);
    sees();
    text(&bob.attempt(&["merge", "side"]));
    bob.sc(&["commit", "-m", "merged", "--skip-private"]);
    assert!(bob.sc(&["overlap"]).contains("already merged here"));
    // The private files are still there for those who can read them.
    let_in(&bob, &ada);
    assert_eq!(bob.read("design/plan.txt"), PLAN);
}

/// Files that were here before the key are never written over.
#[test]
fn t355_a_file_in_the_way_of_a_private_one_is_kept() {
    let w = studio();
    let ada = started(&w);
    let bob = bob(&w, "bob-pc");
    bob.sc(&["private", "setup", "--no-recovery"]);
    bob.sc(&["clone", "sc://studio/game", "game"]);
    bob.write("design/plan.txt", "bob's own plan");
    ada.sc(&["private", "share", "bob", &key(&bob)]);
    let o = bob.attempt(&["private", "accept", &key(&ada)]);
    assert!(text(&o).contains("design/plan.txt"), "{}", text(&o));
    assert_eq!(bob.read("design/plan.txt"), "bob's own plan");
    // Looking at them does not change that, and a commit does not take the
    // files that never came for deleted.
    bob.sc(&["diff", "HEAD"]);
    assert_eq!(bob.sc(&["status", "--json"]).matches("deleted").count(), 0);
    let o = bob.attempt(&["commit", "-m", "x"]);
    assert!(
        !o.status.success() && text(&o).contains("design/plan.txt"),
        "{}",
        text(&o)
    );
    // Put aside, everything goes on.
    bob.move_away("design/plan.txt");
    bob.sc(&["pull"]);
    assert_eq!(bob.read("design/plan.txt"), PLAN);
    assert_eq!(bob.sc(&["status", "--json"]).matches("path").count(), 0);
}

/// Someone with a vault of their own, a clone, and the right to push.
fn member(w: &World, name: &str) -> Computer {
    w.host(&["account", "add", name]);
    w.host(&["grant", name, "game", "push"]);
    let c = w.computer(&format!("{name}-pc"));
    c.joined(&w.invite(name));
    c.sc(&["private", "setup", "--no-recovery"]);
    c.sc(&["clone", "sc://studio/game", "game"]);
    c
}

fn let_in(who: &Computer, by: &Computer) {
    by.sc(&["private", "share", &who.person, &key(who)]);
    who.sc(&["private", "accept", &key(by), "--name", &by.person]);
}

fn members(c: &Computer) -> Vec<String> {
    let v = c.sc(&["private", "members", "--json"]);
    let v: std::collections::BTreeMap<String, String> = serde_json::from_str(&v).unwrap();
    v.into_keys().collect()
}

fn refused(c: &Computer, args: &[&str]) -> String {
    let o = c.attempt(args);
    assert!(!o.status.success(), "{args:?}: {}", text(&o));
    text(&o)
}

/// P1: cy has not pulled since bob was taken out. Bob can still push, and
/// makes the newest ring there is.
#[test]
fn t370_who_was_taken_out_gets_nothing_from_someone_who_was_away() {
    let w = studio();
    let ada = started(&w);
    let (bob, cy) = (member(&w, "bob"), member(&w, "cy"));
    let_in(&bob, &ada);
    let_in(&cy, &ada);
    bob.sc(&["pull"]);
    ada.sc(&["private", "remove", "bob"]);
    let eve = member(&w, "eve");
    bob.sc(&["private", "share", "eve", &key(&eve)]);
    cy.sc(&["pull"]);
    assert_eq!(members(&cy), ["ada", "cy"]);
    cy.write("design/cy.txt", "not for bob or eve");
    cy.work("cy.txt");
    ada.sc(&["pull"]);
    assert_eq!(ada.read("design/cy.txt"), "not for bob or eve");
    eve.sc(&["private", "accept", &key(&bob)]);
    for c in [&bob, &eve] {
        assert!(c.sc(&["pull"]).contains("locked"));
        assert!(!c.has("design/cy.txt"));
    }
}

/// P4: people came and went, so the ring is far from the first. The host is
/// put back to an earlier day, or the team goes to a new repository.
#[test]
fn t372_a_team_goes_on_after_an_older_backup_and_in_a_new_repository() {
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let to = to.join(e.file_name());
            match e.file_type().unwrap().is_dir() {
                true => copy(&e.path(), &to),
                false => drop(std::fs::copy(e.path(), to).unwrap()),
            }
        }
    }
    let mut w = studio();
    let ada = started(&w);
    let (bob, cy) = (member(&w, "bob"), member(&w, "cy"));
    let_in(&bob, &ada);
    // The day of the backup.
    let repository = w.root.join("data/repositories/1");
    w.stop();
    copy(&repository, &w.root.join("older"));
    w.run();
    let_in(&cy, &ada);
    ada.sc(&["private", "remove", "cy"]);
    ada.write("design/late.txt", "after the backup");
    ada.work("late.txt");
    w.stop();
    std::fs::rename(&repository, w.root.join("lost")).unwrap();
    copy(&w.root.join("older"), &repository);
    w.run();

    // Bob knows only the ring of then, and gets to the number ada is at.
    for n in ["dan", "eve"] {
        bob.sc(&["private", "share", n, &key(&member(&w, n))]);
    }
    ada.write("design/new.txt", "after the restore");
    ada.work("new.txt");
    bob.sc(&["pull"]);
    assert_eq!(members(&bob), ["ada", "bob"]);
    assert_eq!(bob.read("design/late.txt"), "after the backup");
    assert_eq!(bob.read("design/new.txt"), "after the restore");
    assert!(cy.sc(&["pull"]).contains("locked") && !cy.has("design/new.txt"));

    // A repository nothing was sent to yet.
    w.host(&["repository", "add", "again"]);
    for (c, may) in [(&ada, "admin"), (&bob, "push")] {
        w.host(&["grant", &c.person, "again", may]);
        c.sc(&["remote", "sc://studio/again"]);
    }
    ada.sc(&["push"]);
    // The ring goes there with the first private file, or at once.
    assert!(
        ada.sc(&["private", "accept", &key(&ada)])
            .contains("sent: ada, bob")
    );
    bob.write("design/bob.txt", "bob's, there");
    bob.work("b.txt");
    ada.sc(&["pull"]);
    assert_eq!(ada.read("design/bob.txt"), "bob's, there");
    ada.sc(&["private", "share", "cy", &key(&cy)]);
    bob.sc(&["pull"]);
    assert_eq!(members(&bob), ["ada", "bob", "cy"]);
    // A name is one that people can type and tell from others.
    let new = w.computer("x-new");
    new.sc(&["private", "setup", "--no-recovery"]);
    for name in ["x\u{1b}[2J\ny", "b0b", "bob\u{200b}", "Ada"] {
        let said = refused(&ada, &["private", "share", name, &key(&new)]);
        assert!(!said.contains('\u{1b}'), "{said}");
    }
    assert_eq!(members(&ada), ["ada", "bob", "cy"]);
}

/// A host cannot know who typed a flag: nothing is sent, and `sc` says what
/// does count.
#[test]
fn t45_no_flag_lets_anything_through_to_a_host() {
    let w = studio();
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.sc(&["remote", "sc://studio/game"]);
    ada.work("a.txt");
    ada.write(".sc-visibility", "public **\n");
    refused(&ada, &["commit", "-m", "open"]);
    ada.sc(&["commit", "-m", "open", "--allow-exposure"]);
    for flag in [
        &["--allow-exposure"][..],
        &["--allow-secret", "0123456789ab:a.txt:1:1"],
    ] {
        let said = refused(&ada, &[&["push"], flag].concat());
        assert!(said.contains("nothing was sent"), "{said}");
        assert!(said.contains("commit --allow-exposure"), "{said}");
    }
    ada.sc(&["push"]);
}

/// P8: somebody was there first, and nobody works with them.
#[test]
fn t371_somebody_who_was_first_keeps_nobody_from_starting() {
    let w = studio();
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    ada.sc(&["private", "setup", "--no-recovery"]);
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.sc(&["remote", "sc://studio/game"]);
    ada.work("a.txt");
    let bob = member(&w, "bob");
    bob.sc(&["switch", "-c", "bob"]);
    bob.write("design/bob.txt", "bob's idea");
    bob.work("b.txt");
    ada.write("design/plan.txt", PLAN);
    ada.sc(&["commit", "-m", "plan"]);
    let said = refused(&ada, &["push"]);
    let hers = key(&ada);
    assert!(
        said.contains(&format!("sc private accept {hers}")),
        "{said}"
    );
    ada.sc(&["private", "accept", &hers]);
    assert_eq!(members(&ada), ["ada"]);
    ada.sc(&["push"]);
    assert!(bob.sc(&["pull", "main"]).contains("locked"));
    // He may come in after all, and brings what he had alone.
    let_in(&bob, &ada);
    bob.sc(&["pull", "main"]);
    bob.sc(&["merge", "main"]);
    assert_eq!(bob.read("design/plan.txt"), PLAN);
    bob.write("design/more.txt", "more");
    bob.work("c.txt");
    ada.sc(&["pull", "bob"]);
    ada.sc(&["merge", "bob"]);
    assert_eq!(ada.read("design/bob.txt"), "bob's idea");
    assert_eq!(ada.read("design/more.txt"), "more");
}

/// P11.
#[test]
fn t355_sharing_can_come_before_the_first_private_file() {
    let w = studio();
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    ada.sc(&["private", "setup", "--no-recovery"]);
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.sc(&["remote", "sc://studio/game"]);
    ada.work("a.txt");
    let bob = member(&w, "bob");
    let_in(&bob, &ada);
    ada.write("design/plan.txt", PLAN);
    ada.work("b.txt");
    bob.sc(&["pull"]);
    assert_eq!(bob.read("design/plan.txt"), PLAN);
}

/// P9: an agent that does not say it is one, with a vault it was given.
#[test]
fn t374_an_agents_token_changes_nothing_about_who_can_read() {
    let w = studio();
    let ada = started(&w);
    let bob = member(&w, "bob");
    w.host(&[
        "account",
        "add",
        "bot",
        "--agent-of",
        "ada",
        "--model",
        "m-1",
    ]);
    w.host(&["grant", "bot", "game", "push"]);
    let bot = w.computer("bot-box");
    bot.joined(&w.invite("bot"));
    let hers = ada.home.join("settings");
    let (vault, its_key) = (hers.join("vault"), hers.join("vault.key"));
    let env = [
        ("SC_VAULT_DIR", vault.to_str().unwrap()),
        ("SC_VAULT_KEY_FILE", its_key.to_str().unwrap()),
    ];
    let as_ada = ["--person", "ada"];
    let as_bot = ["--person", "ada", "--agent", "bot", "--model", "m-1"];
    let run = |who: &[&str], args: &[&str]| {
        let mut bot = Computer {
            home: bot.home.clone(),
            person: "ada".into(),
        };
        if who.len() == 2 {
            bot.person = who[1].into();
        }
        let all: Vec<&str> = who[2..].iter().chain(args).copied().collect();
        bot.try_with(&env, "", &all)
    };
    let o = run(&as_bot, &["clone", "sc://studio/game", "game"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(bot.read("design/plan.txt"), PLAN);
    let his = key(&bob);
    for args in [
        &["private", "share", "bob", &his][..],
        &["private", "accept", &key(&ada)],
    ] {
        for who in [&as_ada[..], &as_bot] {
            let o = run(who, args);
            let said = text(&o);
            let who = ["a person", "you are signed in as bot"];
            assert!(
                !o.status.success() && who.iter().any(|w| said.contains(w)),
                "{said}"
            );
        }
    }
    let o = ada.sc(&["private", "members"]);
    assert!(!o.contains("bob"), "{o}");
    bob.sc(&["pull"]);
    assert!(!bob.has("design/plan.txt"));
    // It works with private files as before.
    bot.write("design/bot.txt", "from the agent");
    for args in [&["commit", "-m", "x"][..], &["push"]] {
        let o = run(&as_bot, args);
        assert!(o.status.success(), "{}", text(&o));
    }
    ada.sc(&["pull"]);
    assert_eq!(ada.read("design/bot.txt"), "from the agent");
    // Where the list is not there, it does not send it either.
    w.host(&["repository", "add", "again"]);
    w.host(&["grant", "ada", "again", "admin"]);
    w.host(&["grant", "bot", "again", "push"]);
    for args in [&["remote", "sc://studio/again"][..], &["push"]] {
        let o = run(&as_bot, args);
        let said = text(&o);
        assert_eq!(o.status.success(), args[0] == "remote", "{said}");
        assert!(
            args[0] == "remote" || said.contains("only a person sends it"),
            "{said}"
        );
    }
}

/// The host lost private files that everybody there has: whoever comes later
/// gets them from the person who lets them in.
#[test]
fn t384_whoever_is_let_in_can_open_all_there_is() {
    let mut w = studio();
    let ada = started(&w);
    let bob = member(&w, "bob");
    let_in(&bob, &ada);
    let refs = w.root.join("data/repositories/1/.sc/refs.json");
    let read = || -> Value { serde_json::from_slice(&std::fs::read(&refs).unwrap()).unwrap() };
    let old = read()["branches"][sc::repo::SEALED].clone();
    for n in ["one", "two"] {
        ada.write(&format!("design/{n}.txt"), n);
        ada.work(&format!("{n}.txt"));
    }
    w.stop();
    let mut now = read();
    now["branches"][sc::repo::SEALED] = old;
    std::fs::write(&refs, now.to_string()).unwrap();
    w.run();
    let cy = member(&w, "cy");
    let_in(&cy, &ada);
    for f in ["one", "two"] {
        assert_eq!(cy.read(&format!("design/{f}.txt")), f);
    }
    assert_eq!(cy.read("design/plan.txt"), PLAN);
}

/// P6: whoever has the host puts the last number there is on a ring.
#[test]
fn t372_what_did_not_happen_is_not_reported_as_done() {
    let mut w = studio();
    let ada = started(&w);
    let bob = member(&w, "bob");
    let_in(&bob, &ada);
    // Made as an ordinary branch, and given the other name on the host.
    std::fs::rename(ada.home.join("game"), ada.home.join("aside")).unwrap();
    ada.sc(&["clone", "sc://studio/game", "game"]);
    ada.sc(&["switch", "-c", "trap"]);
    ada.write(&format!("r/{}/all", u64::MAX), "sc-ring-1\n");
    ada.work("t.txt");
    std::fs::rename(ada.home.join("game"), ada.home.join("trap")).unwrap();
    std::fs::rename(ada.home.join("aside"), ada.home.join("game")).unwrap();
    w.stop();
    let refs = w.root.join("data/repositories/1/.sc/refs.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&refs).unwrap()).unwrap();
    let tip = v["branches"]["trap"].clone();
    assert!(tip.is_string(), "{v}");
    v["branches"]["sc/private-files"] = tip;
    std::fs::write(&refs, v.to_string()).unwrap();
    w.run();
    let said = refused(&ada, &["private", "remove", "bob"]);
    assert!(said.contains("nothing was changed"), "{said}");
    assert_eq!(members(&ada), ["ada", "bob"]);
}

/// P5: what a private test is called, and what a check printed of it.
#[test]
fn t373_check_results_tell_the_host_no_name_and_no_hash() {
    let mut w = studio();
    let ada = started(&w);
    const NAME: &str = "ghost-boss";
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.write(
        ".sc-governance",
        "check tests cat design/tests/*.txt && test ! -f fails\n",
    );
    let file = format!("design/tests/{NAME}.txt");
    ada.write(&file, "the boss is a ghost");
    ada.write("tests/open.txt", "open");
    ada.work("rules.txt");
    ada.sc(&["switch", "-c", "feat"]);
    ada.write(&file, "the boss is no ghost");
    ada.write("tests/open.txt", "opened");
    ada.sc(&["commit", "-m", "x"]);
    // Whoever runs it sees the name.
    let said = ada.sc(&["verify", "feat", "--into", "main", "--json"]);
    assert!(said.contains(&file), "{said}");
    let checks = ada.home.join("game/.sc/checks");
    let record = std::fs::read_dir(&checks).unwrap().next().unwrap().unwrap();
    let line = std::fs::read_to_string(record.path()).unwrap();
    let hash = blake3::hash(b"the boss is no ghost").to_hex().to_string();
    let mut v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(
        v["restored"],
        serde_json::json!(["tests/open.txt", "(private file)"])
    );
    assert!(!line.contains(NAME) && !line.contains(&hash), "{line}");
    // `sc` of before wrote both. Signed or not, that does not leave.
    v["restored"] = serde_json::json!([file, "tests/open.txt"]);
    v["checks"][0]["output_hash"] = hash.clone().into();
    v["time"] = 7.into();
    let unsigned = v.to_string();
    v["sig"] = "00".into();
    v["runner"] = "ci".into();
    std::fs::write(record.path(), format!("{line}{unsigned}\n{v}\n")).unwrap();
    ada.sc(&["push"]);
    // Or it tidies up while this looks.
    w.stop();
    let data = w.root.join("data");
    assert!(!holds(&data, hash.as_bytes()));
    let there = std::fs::read_to_string(
        data.join("repositories/1/.sc/checks")
            .join(record.file_name()),
    )
    .unwrap();
    assert!(
        !there.contains(NAME) && !there.contains("\"ci\""),
        "{there}"
    );
    assert_eq!(there.lines().count(), 2, "{there}");
}

/// What a person's vault holds of the repository's ring, for a member who
/// does not use it as `sc` does.
struct Hand {
    v: sc::vault::Vault,
    entry: String,
    kept: Value,
}

impl Hand {
    fn of(c: &Computer) -> Hand {
        let at = c.home.join("settings");
        let key = sc::config::load_key(&at.join("vault.key")).unwrap();
        let v = sc::vault::Vault::open(&at.join("vault"), &key).unwrap();
        let r = sc::repo::Repo::open(&c.home.join("game")).unwrap();
        let entry = format!("sc-ring/{}", r.id());
        let mut raw = Vec::new();
        v.get(&entry, &mut raw).unwrap();
        let kept = serde_json::from_slice(&raw).unwrap();
        Hand { v, entry, kept }
    }

    fn members(&mut self) -> &mut serde_json::Map<String, Value> {
        self.kept["ring"]["members"].as_object_mut().unwrap()
    }

    /// Puts it there. `private accept` with one's own key then sends it.
    fn put(&self) {
        let raw = self.kept.to_string();
        self.v.put(&self.entry, raw.as_bytes()).unwrap();
    }
}

fn somebodys_key() -> String {
    let d = tempfile::tempdir().unwrap();
    let key = sc::crypto::Key::generate().unwrap();
    let v = sc::vault::Vault::init(&d.path().join("v"), &key).unwrap();
    let who = sc::ring::Me::in_vault(&v).unwrap().public;
    who.to_string()
}

/// ada, and three she let in.
fn four(w: &World) -> [Computer; 4] {
    let ada = started(w);
    let [bob, cy, mal] = ["bob", "cy", "mal"].map(|n| {
        let c = member(w, n);
        let_in(&c, &ada);
        c
    });
    for c in [&bob, &cy, &mal] {
        c.sc(&["pull"]);
        assert_eq!(members(c), ["ada", "bob", "cy", "mal"]);
    }
    [ada, bob, cy, mal]
}

/// `who` makes a new private file, which `readers` get and the others don't.
fn writes_for(who: &Computer, file: &str, readers: &[&Computer], not: &[&Computer]) {
    let private = &format!("design/{file}.txt");
    who.write(private, "after that");
    who.work(&format!("{file}.txt"));
    for c in readers {
        c.sc(&["pull"]);
        assert_eq!(c.read(private), "after that", "{}", c.person);
    }
    for c in not {
        assert!(c.sc(&["pull"]).contains("locked"), "{}", c.person);
        assert!(!c.has(private), "{}", c.person);
    }
}

/// H1: before he is taken out, mal makes the ring as large as it can be. Those
/// after it can still be read, and it ends for him.
#[test]
fn t380_a_member_who_filled_the_ring_is_taken_out_for_everybody() {
    let w = studio();
    let [ada, bob, cy, mal] = four(&w);
    let mut h = Hand::of(&mal);
    let his = key(&mal);
    let mut n = 0u32;
    let mut more = || {
        n += 1;
        let k = blake3::hash(&n.to_be_bytes()).to_hex().to_string();
        serde_json::json!({ "key": k, "by": his })
    };
    let have = h.kept["all"].as_array().unwrap().len();
    let new: Vec<Value> = (have..sc::ring::MAX_KEYS).map(|_| more()).collect();
    for at in ["/all", "/ring/keys"] {
        let all = h.kept.pointer_mut(at).unwrap().as_array_mut().unwrap();
        all.splice(0..0, new.iter().cloned());
    }
    h.put();
    mal.sc(&["private", "accept", &his]);
    ada.sc(&["pull"]);
    let kept = Hand::of(&ada).kept;
    let keys = kept["ring"]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), sc::ring::MAX_KEYS);
    let said = ada.sc(&["private", "remove", "mal"]);
    assert!(said.contains("for ada, bob, cy alone"), "{said}");
    let said = bob.sc(&["pull"]);
    assert!(said.contains("ada took mal out"), "{said}");
    assert_eq!(members(&bob), ["ada", "bob", "cy"]);
    writes_for(&bob, "bob", &[&ada, &cy], &[&mal]);
    // One more than there may be, and he cannot even send it.
    let all = h.kept.pointer_mut("/ring/keys").unwrap();
    all.as_array_mut().unwrap().insert(0, more());
    h.put();
    refused(&mal, &["private", "accept", &his]);
}

/// H2: before he is taken out, mal lets himself in once more, under other
/// names, and says that ada did it.
#[test]
fn t381_who_is_taken_out_goes_with_every_key_they_let_in() {
    let w = studio();
    let [ada, bob, cy, mal] = four(&w);
    let hers = key(&ada);
    let mut h = Hand::of(&mal);
    for name in ["zoe", "dan"] {
        let m = serde_json::json!({ "key": somebodys_key(), "by": [hers] });
        h.members().insert(name.into(), m);
    }
    h.put();
    mal.sc(&["private", "accept", &key(&mal)]);
    let said = bob.sc(&["pull"]);
    assert!(said.contains("mal let dan, zoe in"), "{said}");
    let said = ada.sc(&["private", "members"]);
    assert!(!said.contains("zoe"), "{said}");
    // She is told, and nothing happens before she has said what she wants.
    let said = refused(&ada, &["private", "remove", "mal"]);
    for what in [
        "mal let dan, zoe in",
        "zoe is there on the word of",
        "--keep",
        "--with-theirs",
    ] {
        assert!(said.contains(what), "{what}: {said}");
    }
    let said = ada.sc(&["private", "members"]);
    assert!(said.contains("mal let dan, zoe in"), "{said}");
    let line = said.lines().find(|l| l.starts_with("zoe")).unwrap();
    assert!(line.contains("mal"), "{said}");
    let said = refused(&ada, &["private", "remove", "mal", "--keep", "zoe"]);
    assert!(
        said.contains("dan is there") && !said.contains("zoe is there"),
        "{said}"
    );
    let said = ada.sc(&["private", "remove", "mal", "--with-theirs"]);
    assert!(said.contains("out: mal, dan, zoe"), "{said}");
    bob.sc(&["pull"]);
    assert_eq!(members(&bob), ["ada", "bob", "cy"]);
    writes_for(&bob, "bob", &[&ada, &cy], &[&mal]);

    // The first one can go, and the team stays, on bob's word.
    refused(&bob, &["private", "remove", "ada"]);
    bob.sc(&["private", "remove", "ada", "--keep", "cy"]);
    cy.sc(&["pull"]);
    let said = cy.sc(&["private", "members"]);
    assert_eq!(said.matches("on the word of bob").count(), 1, "{said}");
    assert_eq!(said.matches("on their own word").count(), 1, "{said}");
    writes_for(&cy, "cy", &[&bob], &[&ada, &mal]);
    let said = refused(&cy, &["private", "remove", "cy"]);
    assert!(said.contains("someone else has to take you out"), "{said}");
}

/// Mal takes ada out for bob alone, and she cannot read that. She is told that
/// it may be so, and what bob does.
#[test]
fn t382_a_list_for_one_member_alone_is_not_passed_over_in_silence() {
    let w = studio();
    let [ada, bob, cy, mal] = four(&w);
    let mut h = Hand::of(&mal);
    let mals = Value::from(key(&mal));
    h.members().retain(|n, _| n == "bob" || n == "mal");
    for m in h.members().values_mut() {
        m["by"] = serde_json::json!([mals]);
    }
    h.put();
    mal.sc(&["private", "accept", &key(&mal)]);
    let said = bob.sc(&["pull"]);
    assert!(said.contains("mal took ada, cy out"), "{said}");
    let hers = key(&ada);
    let o = ada.attempt(&["private", "remove", "mal"]);
    let said = text(&o);
    assert_eq!(o.status.code(), Some(1), "{said}");
    let todo = format!("sc private accept --name ada {hers}");
    assert!(
        said.contains("bob: there is a list from mal") && said.contains(&todo),
        "{said}"
    );
    assert!(!said.contains("cy: there"), "{said}");
    // He goes on for mal until he does it.
    let accept = ["private", "accept", "--name", "ada", &hers];
    let said = refused(&bob, &accept);
    assert!(
        said.contains("mal took ada out") && said.contains("--again"),
        "{said}"
    );
    assert_eq!(members(&bob), ["bob", "mal"]);
    let said = bob.sc(&[&accept[..], &["--again"]].concat());
    assert!(said.contains("accepted: ada, bob, cy can read"), "{said}");
    writes_for(&bob, "bob", &[&ada, &cy], &[&mal]);
    // The others know of it with that: the next one is not about it any more.
    ada.sc(&["private", "remove", "cy"]);
    bob.sc(&["pull"]);
    assert_eq!(members(&bob), ["ada", "bob"]);
}

/// Mal's list for bob and himself, far ahead of the others', which bob takes.
fn a_list_for_bob(w: &World) -> [Computer; 4] {
    let [ada, bob, cy, mal] = four(w);
    let mut h = Hand::of(&mal);
    let mals = Value::from(key(&mal));
    h.members().retain(|n, _| n == "bob" || n == "mal");
    for m in h.members().values_mut() {
        m["by"] = serde_json::json!([mals]);
    }
    let n = h.kept["ring"]["number"].as_u64().unwrap();
    h.kept["ring"]["number"] = (n + 50).into();
    h.put();
    mal.sc(&["private", "accept", &key(&mal)]);
    bob.sc(&["pull"]);
    assert_eq!(members(&bob), ["bob", "mal"]);
    [ada, bob, cy, mal]
}

const BOBS: &str = "bob: there is a list from mal";

/// `who` takes mal out, and is told of bob; until bob has done what it says,
/// every such change ends so.
fn is_told_of_bob(who: &Computer, bob: &Computer, mal: &Computer) {
    let o = who.attempt(&["private", "remove", "mal"]);
    let said = text(&o);
    assert_eq!(o.status.code(), Some(1), "{said}");
    assert!(said.contains(BOBS), "{said}");
    who.sc(&["pull"]);
    assert!(who.sc(&["private", "members"]).contains(BOBS));
    let o = who.attempt(&["private", "remove", "cy"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let hers = key(who);
    let name = &who.person;
    bob.sc(&["private", "accept", "--again", "--name", name, &hers]);
    who.sc(&["pull"]);
    assert!(!who.sc(&["private", "members"]).contains(BOBS));
    writes_for(bob, "bob", &[who], &[mal]);
}

/// R1: she let somebody else in meanwhile, and was told then.
#[test]
fn t382_a_list_for_some_is_said_again_after_another_change() {
    let w = studio();
    let [ada, bob, _, mal] = a_list_for_bob(&w);
    let zoe = member(&w, "zoe");
    let said = ada.sc(&["private", "share", "zoe", &key(&zoe)]);
    assert!(said.contains(BOBS), "{said}");
    is_told_of_bob(&ada, &bob, &mal);
}

/// R1: she accepted her own key meanwhile, which said nothing.
#[test]
fn t382_a_list_for_some_is_said_after_accepting_ones_own_key() {
    let w = studio();
    let [ada, bob, _, mal] = a_list_for_bob(&w);
    let said = ada.sc(&["private", "accept", "--name", "ada", &key(&ada)]);
    assert!(said.contains(BOBS), "{said}");
    is_told_of_bob(&ada, &bob, &mal);
}

/// R1: zoe came after it was made, and she is the one who takes mal out.
#[test]
fn t382_a_list_for_some_is_said_to_who_came_later() {
    let w = studio();
    let [ada, bob, _, mal] = a_list_for_bob(&w);
    let zoe = member(&w, "zoe");
    let_in(&zoe, &ada);
    is_told_of_bob(&zoe, &bob, &mal);
}

/// Mal has a list with dan alone before ada lets dan in.
#[test]
fn t382_a_list_for_somebody_who_comes_in_later_is_said() {
    let w = studio();
    let [ada, _, _, mal] = four(&w);
    let dan = member(&w, "dan");
    let mut h = Hand::of(&mal);
    let mals = Value::from(key(&mal));
    h.members().retain(|n, _| n == "mal");
    h.members()["mal"]["by"] = serde_json::json!([mals]);
    h.put();
    mal.sc(&["private", "share", "dan", &key(&dan)]);
    ada.sc(&["pull"]);
    let said = ada.sc(&["private", "share", "dan", &key(&dan)]);
    assert!(said.contains("dan: there is a list from mal"), "{said}");
}

/// While a member has made another list that bob did not settle, his `sc push`
/// sends no private file. Both answers are his to give, and each ends it.
#[test]
fn t382_nothing_private_is_sent_while_two_lists_differ() {
    for hers_is_right in [true, false] {
        let w = studio();
        let [ada, bob, _, mal] = four(&w);
        let hers = Hand::of(&ada);
        let mut far = Hand::of(&mal);
        far.kept["ring"]["number"] = 60.into();
        far.put();
        mal.sc(&["private", "accept", &key(&mal)]);
        for c in [&ada, &bob] {
            c.sc(&["pull"]);
        }
        // As if she had not been able to read it.
        let mut h = Hand::of(&ada);
        h.kept["ring"] = hers.kept["ring"].clone();
        h.put();
        ada.sc(&["private", "remove", "mal"]);

        bob.work("public.txt");
        bob.write("design/bob.txt", "is it for mal?");
        bob.sc(&["commit", "-m", "b"]);
        let (adas, bobs) = (key(&ada), key(&bob));
        let said = refused(&bob, &["push"]);
        for what in ["nothing was sent: ada made another list", &adas, &bobs] {
            assert!(said.contains(what), "{said}");
        }
        mal.sc(&["pull"]);
        assert!(mal.has("public.txt") && !mal.has("design/bob.txt"));
        match hers_is_right {
            true => bob.sc(&["private", "accept", "--name", "ada", &adas]),
            false => bob.sc(&["private", "accept", &bobs]),
        };
        bob.sc(&["push"]);
        ada.sc(&["pull"]);
        assert_eq!(ada.read("design/bob.txt"), "is it for mal?");
        mal.sc(&["pull"]);
        assert_eq!(mal.has("design/bob.txt"), !hers_is_right);
    }
}

static JUNK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Puts a file into a stored directory, and says what that is called then.
fn with(
    read: &dyn Fn(&str) -> Value,
    write: &dyn Fn(&str, &[u8]) -> String,
    dir: Option<&str>,
    path: &[&str],
    blob: &str,
) -> String {
    let mut tree = dir.map_or_else(|| serde_json::json!({}), read);
    for part in ["files", "dirs"] {
        if tree.get(part).is_none() {
            tree[part] = serde_json::json!({});
        }
    }
    if let [file] = path {
        tree["files"][file] = blob.into();
    } else {
        let under = tree["dirs"][path[0]].as_str().map(String::from);
        let new = with(read, write, under.as_deref(), &path[1..], blob);
        tree["dirs"][path[0]] = new.into();
    }
    write("tree", tree.to_string().as_bytes())
}

/// A commit on `branch` at the host by someone who may push and has no key: it
/// brings a public file, and private ones that are none.
fn junk_commit(w: &mut World, branch: &str) -> String {
    w.stop();
    let dir = w.root.join("data/repositories/1/.sc");
    let at = |id: &str| dir.join("objects").join(&id[..2]).join(&id[2..]);
    let read = |id: &str| -> Value {
        let raw = std::fs::read(at(id)).unwrap();
        let from = raw.iter().position(|b| *b == b'\n').unwrap() + 1;
        serde_json::from_slice(&raw[from..]).unwrap()
    };
    let write = |kind: &str, data: &[u8]| {
        let full = [format!("sc-{kind}\n").as_bytes(), data].concat();
        let id = blake3::hash(&full).to_hex().to_string();
        std::fs::create_dir_all(at(&id).parent().unwrap()).unwrap();
        std::fs::write(at(&id), full).unwrap();
        id
    };
    let refs = dir.join("refs.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&refs).unwrap()).unwrap();
    // What stands for its private files came first, as the host wants it.
    let token = format!("ABCDEF{:026X}", JUNK.fetch_add(1, Relaxed));
    let private = sc::repo::SEALED;
    let sealed = v["branches"][private].as_str().unwrap().to_string();
    let mut line = read(&sealed);
    let blob = write("blob", &[&b"sc-pack-1\n"[..], &[7; 99]].concat());
    let root = line["tree"].as_str().unwrap().to_string();
    let place = ["p", &token[..2], &token, "0", "0"];
    line["tree"] = with(&read, &write, Some(&root), &place, &blob).into();
    line["parents"] = serde_json::json!([sealed]);
    v["branches"][private] = write("commit", line.to_string().as_bytes()).into();

    let tip = v["branches"][branch].as_str().unwrap().to_string();
    let mut commit = read(&tip);
    let eve = write("blob", token.as_bytes());
    let root = commit["tree"].as_str().unwrap().to_string();
    commit["tree"] = with(&read, &write, Some(&root), &["eve.txt"], &eve).into();
    commit["parents"] = serde_json::json!([tip]);
    commit["private"] = token.into();
    commit["by"] = serde_json::json!({ "person": "eve" });
    commit["message"] = "junk".into();
    let id = write("commit", commit.to_string().as_bytes());
    v["branches"][branch] = id.clone().into();
    std::fs::write(&refs, v.to_string()).unwrap();
    w.run();
    id
}

const RESTORE: &str = "sc private restore";

/// Commits here, the newest first.
fn line(c: &Computer) -> Vec<String> {
    let all = c.sc(&["log"]);
    let ids = all.lines().filter(|l| !l.starts_with(' '));
    ids.filter_map(|l| Some(l.split_whitespace().next()?.to_string()))
        .collect()
}

fn newest_backup(c: &Computer) -> String {
    let all = c.sc(&["branch"]);
    let all = all.split_whitespace().filter(|b| b.starts_with("backup/"));
    all.max().unwrap().into()
}

/// M3: anybody who can read private files mends main, from wherever they
/// stand, and nobody loses one.
#[test]
fn t385_a_main_whose_private_files_nobody_can_open_is_mended() {
    let mut w = studio();
    let [ada, bob, cy, mal] = four(&w);
    // Bob has a branch from before, cy a commit of her own on main.
    bob.sc(&["switch", "-c", "keep"]);
    bob.write("design/bob.txt", "bob's");
    bob.work("b.txt");
    bob.sc(&["switch", "main"]);
    cy.write("design/cy.txt", "cy's");
    cy.sc(&["commit", "-m", "cy"]);
    let good = line(&ada).remove(0);
    let junk = junk_commit(&mut w, "main");

    // A pull says so, and what to do. A commit does not go over it.
    let said = ada.sc(&["pull"]);
    assert!(said.contains(RESTORE), "{said}");
    assert!(!said.contains("SC_VAULT_DIR"), "{said}");
    assert!(!ada.has("design/plan.txt") && ada.has("eve.txt"));
    ada.write("design/new.txt", "ada's");
    let said = refused(&ada, &["commit", "-m", "x"]);
    assert!(said.contains(RESTORE) && said.contains("share"), "{said}");
    // One without private files can be made on top.
    ada.write("free.txt", "free");
    ada.sc(&["commit", "-m", "free", "--skip-private"]);
    // Someone's own file is not written over.
    ada.write("design/plan.txt", "ada's own plan");
    let said = refused(&ada, &["private", "restore"]);
    assert!(said.contains("design/plan.txt"), "{said}");
    assert_eq!(ada.read("design/plan.txt"), "ada's own plan");
    ada.move_away("design/plan.txt");
    let said = ada.sc(&["private", "restore"]);
    assert!(said.contains(&good) && said.contains("by ada"), "{said}");
    assert!(
        said.contains(&junk[..12]) && said.contains("by eve"),
        "{said}"
    );
    assert_eq!(ada.read("design/plan.txt"), PLAN);
    let said = ada.sc(&["status", "--json"]);
    assert!(
        said.contains("design/new.txt") && said.matches("path").count() == 1,
        "{said}"
    );
    let said = refused(&ada, &["private", "restore"]);
    assert!(said.contains("nothing to restore"), "{said}");

    // Bob, at the same time. Merging it would have taken his files away.
    bob.sc(&["pull"]);
    bob.sc(&["switch", "keep"]);
    let said = refused(&bob, &["merge", "main"]);
    assert!(
        said.contains(RESTORE) && said.contains("sc switch main"),
        "{said}"
    );
    assert_eq!(bob.read("design/plan.txt"), PLAN);
    assert_eq!(bob.read("design/bob.txt"), "bob's");
    assert_eq!(bob.sc(&["status", "--json"]).matches("path").count(), 0);
    // Cy, who has to take the host's side first.
    let o = cy.attempt(&["pull"]);
    let said = text(&o);
    assert!(said.contains("moved both here and on the remote"), "{said}");
    cy.sc(&["pull", "--take-remote"]);
    assert!(!cy.has("design/plan.txt"));
    let hers = newest_backup(&cy);
    let said = refused(&cy, &["merge", &hers]);
    assert!(said.contains(RESTORE), "{said}");
    cy.sc(&["private", "restore"]);
    cy.sc(&["merge", &hers]);
    assert_eq!(cy.read("design/cy.txt"), "cy's");
    assert_eq!(cy.read("design/plan.txt"), PLAN);

    // The first to push is taken; the others merge, as ever.
    ada.sc(&["push"]);
    bob.sc(&["switch", "main"]);
    bob.sc(&["pull"]);
    assert_eq!(bob.read("design/plan.txt"), PLAN);
    bob.sc(&["merge", "keep"]);
    assert_eq!(bob.read("design/plan.txt"), PLAN);
    assert_eq!(bob.read("design/bob.txt"), "bob's");
    bob.sc(&["push"]);
    refused(&cy, &["push"]);
    cy.sc(&["pull", "--take-remote"]);
    cy.sc(&["merge", &newest_backup(&cy)]);
    cy.sc(&["push"]);
    // Someone who had only the junk goes on as if nothing had been.
    ada.move_away("design/new.txt");
    for c in [&ada, &bob, &mal] {
        c.sc(&["pull"]);
        for (f, is) in [("plan", PLAN), ("bob", "bob's"), ("cy", "cy's")] {
            assert_eq!(c.read(&format!("design/{f}.txt")), is, "{}", c.person);
        }
        assert_eq!(c.sc(&["status", "--json"]).matches("path").count(), 0);
    }
}

/// Whoever comes to it with a new clone, or takes it back.
#[test]
fn t385_a_clone_of_such_a_main_and_an_undo_lose_nothing() {
    let mut w = studio();
    let ada = started(&w);
    let bob = member(&w, "bob");
    let_in(&bob, &ada);
    let first = line(&ada).remove(0);
    ada.write("design/two.txt", "two");
    ada.work("two.txt");
    junk_commit(&mut w, "main");
    std::fs::rename(bob.home.join("game"), bob.home.join("old")).unwrap();
    let said = bob.sc(&["clone", "sc://studio/game", "game"]);
    assert!(
        said.contains(RESTORE) && !bob.has("design/plan.txt"),
        "{said}"
    );
    // On a branch, which is merged into main then.
    bob.sc(&["switch", "-c", "mend"]);
    bob.sc(&["private", "restore"]);
    assert_eq!(bob.read("design/two.txt"), "two");
    // An older one, when that is what is wanted.
    let said = bob.sc(&["private", "restore", &first]);
    assert!(said.contains(&first) && said.contains("left out"), "{said}");
    assert!(bob.has("design/plan.txt") && !bob.has("design/two.txt"));
    bob.sc(&["undo"]);
    bob.write("design/two.txt", "two");
    assert_eq!(bob.sc(&["status", "--json"]).matches("path").count(), 0);
    bob.sc(&["push"]);
    let said = refused(&bob, &["land", "mend", "--onto", "main"]);
    assert!(said.contains("Merge on your side"), "{said}");
    bob.sc(&["switch", "main"]);
    assert!(!bob.has("design/plan.txt"));
    bob.sc(&["merge", "mend"]);
    bob.sc(&["push"]);

    ada.sc(&["pull"]);
    assert_eq!(ada.read("design/plan.txt"), PLAN);
    // Ada pulls the next, takes the pull back, and commits: what is not in her
    // folder was not deleted by her.
    junk_commit(&mut w, "main");
    ada.sc(&["pull"]);
    assert!(!ada.has("design/plan.txt"));
    ada.sc(&["undo"]);
    ada.write("design/three.txt", "three");
    ada.sc(&["commit", "-m", "three"]);
    let tip = line(&ada).remove(0);
    for (f, is) in [("plan", PLAN), ("two", "two"), ("three", "three")] {
        let f = format!("design/{f}.txt");
        assert_eq!(ada.read(&f), is);
        assert_eq!(ada.sc(&["cat", &tip, &f]), is);
    }
}

/// Passes connections on to the host of `w`, after `first` for each: what
/// comes in between, at whatever moment. Returns where.
fn between(w: &World, first: impl Fn() + Send + 'static) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (here, host) = (l.local_addr().unwrap().port(), w.port);
    std::thread::spawn(move || {
        for a in l.incoming() {
            let a = a.unwrap();
            first();
            let b = std::net::TcpStream::connect(("127.0.0.1", host)).unwrap();
            // As `sc` and the host do: a small message goes at once.
            a.set_nodelay(true).unwrap();
            b.set_nodelay(true).unwrap();
            for (mut from, mut to) in [(a.try_clone().unwrap(), b.try_clone().unwrap()), (b, a)] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    here
}

/// mal sends lists without a pause, so that ada, who takes him out, is never
/// first. That takes her a while, not many commands; and while it did not
/// work, she is not told that it did.
#[test]
fn t416_whoever_sends_lists_without_a_pause_is_taken_out_all_the_same() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    let mut w = studio();
    // Nothing slows him down: how many changes one sign-in may send is T335's.
    w.stop();
    let _here = w.run_here(|s| {
        s.rates.heavy = [Rate {
            burst: 1e9,
            each_second: 1e9,
        }; 4];
    });
    let ada = started(&w);
    let mal = member(&w, "mal");
    let_in(&mal, &ada);
    // Each try of hers makes five connections. His lists come before the third
    // and fourth: she has seen what is there and is about to send hers.
    let (made, until) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (n, end, his) = (made.clone(), until.clone(), key(&mal));
    let port = between(&w, move || {
        let k = n.fetch_add(1, Relaxed);
        if k < end.load(Relaxed) && matches!(k % 5, 2 | 3) {
            mal.sc(&["private", "accept", &his]);
        }
    });
    ada.sc(&["host", "at", "studio", &format!("127.0.0.1:{port}")]);
    let remove = |tries: usize| {
        made.store(0, Relaxed);
        until.store(tries.saturating_mul(5), Relaxed);
        ada.attempt(&["private", "remove", "mal"])
    };
    // He never stops.
    let o = remove(usize::MAX);
    let said = text(&o);
    assert_eq!(o.status.code(), Some(3), "{said}");
    assert!(said.contains("NOT done"), "{said}");
    assert!(!said.contains("out: mal"), "{said}");
    assert_eq!(members(&ada), ["ada", "mal"]);
    // He is first seven times.
    let o = remove(7);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("out: mal"), "{}", text(&o));
    assert_eq!(made.load(Relaxed), 8 * 5 - 1, "as said above");
    assert_eq!(members(&ada), ["ada"]);
}

/// mal is nobody in `game`. In a copy of it, on the same host or another one,
/// he lets bob in and bob accepts him. The two have the same id, so bob goes by
/// mal's list in `game` as well: what he pushes there next would be for mal, and
/// not for ada.
#[test]
fn t415_who_was_accepted_in_a_copy_gets_nothing_of_the_real_repository() {
    let w = studio();
    let ada = started(&w);
    let (bob, mal) = (member(&w, "bob"), member(&w, "mal"));
    let_in(&bob, &ada);
    w.host(&["repository", "add", "copy"]);
    w.host(&["grant", "mal", "copy", "admin"]);
    w.host(&["grant", "bob", "copy", "push"]);
    mal.sc(&["remote", "sc://studio/copy"]);
    mal.sc(&["push"]);
    mal.sc(&["private", "accept", &key(&mal)]);
    mal.sc(&["private", "share", "bob", &key(&bob)]);
    bob.sc(&["remote", "sc://studio/copy"]);
    bob.sc(&["private", "accept", &key(&mal), "--name", "mal"]);
    bob.sc(&["remote", "sc://studio/game"]);
    bob.write("design/bob.txt", "for ada");
    bob.sc(&["commit", "-m", "x"]);
    let said = refused(&bob, &["push"]);
    assert!(said.contains("nothing was sent"), "{said}");
    assert!(said.contains("lets mal read"), "{said}");
    assert!(said.contains("share` for ada"), "{said}");
    mal.sc(&["remote", "sc://studio/game"]);
    mal.sc(&["pull"]);
    assert!(!mal.has("design/bob.txt"));
    // Nor does letting ada in hand mal the keys of what is there.
    let said = refused(&bob, &["private", "share", "ada", &key(&ada)]);
    assert!(said.contains("lets mal read"), "{said}");
    // What it tells him to do puts it right.
    bob.sc(&["private", "remove", "mal"]);
    bob.sc(&["private", "share", "ada", &key(&ada)]);
    bob.sc(&["push"]);
    ada.sc(&["pull"]);
    assert_eq!(ada.read("design/bob.txt"), "for ada");
    assert_eq!(members(&ada), ["ada", "bob"]);
    mal.sc(&["pull"]);
    assert!(!mal.has("design/bob.txt"));
}

/// The key to all that others share with a person, and the keys of each
/// repository, are entries of the vault too. No command writes them out.
#[test]
fn t387_nobody_reads_a_persons_key_out_of_a_vault_by_hand() {
    let w = studio();
    let ada = started(&w);
    let (vault, its_key) = (
        ada.home.join("settings/vault"),
        ada.home.join("settings/vault.key"),
    );
    let key = sc::config::load_key(&its_key).unwrap();
    let v = sc::vault::Vault::open(&vault, &key).unwrap();
    let names: Vec<String> = v.list().unwrap().into_iter().map(|e| e.name).collect();
    for kind in ["sc-person/key", "sc-ring/", "sc-repo/"] {
        assert!(names.iter().any(|n| n.starts_with(kind)), "{names:?}");
    }
    let env = [
        ("SC_VAULT_DIR", vault.to_str().unwrap()),
        ("SC_VAULT_KEY_FILE", its_key.to_str().unwrap()),
    ];
    let out = ada.home.join("out");
    for name in &names {
        for who in [&[][..], &["--agent", "bot"]] {
            for to in [&[][..], &["--out", out.to_str().unwrap()]] {
                let args = [who, &["vault", "get", name], to].concat();
                let o = ada.try_with(&env, "", &args);
                assert!(!o.status.success(), "{name}");
                assert!(text(&o).contains("begin with sc-"), "{name}");
                assert!(o.stdout.is_empty() && !out.exists(), "{name}");
            }
        }
    }
    // Nor does a command that lists or checks them say more than names.
    for args in [&["vault", "list", "--json"][..], &["vault", "verify"]] {
        let o = ada.try_with(&env, "", args);
        assert!(o.status.success(), "{}", text(&o));
        for name in &names {
            let mut what = Vec::new();
            v.get(name, &mut what).unwrap();
            assert!(!o.stdout.windows(what.len()).any(|x| x == what), "{name}");
        }
    }
}

/// What `sc` keeps in a vault is not written by hand, by an agent with a
/// person's vault for example.
#[test]
fn t387_nobody_writes_who_can_read_into_a_vault_by_hand() {
    let w = studio();
    let ada = started(&w);
    let entry = Hand::of(&ada).entry;
    ada.write("x", "{}");
    let env = [
        ("SC_VAULT_DIR", ada.home.join("settings/vault")),
        ("SC_VAULT_KEY_FILE", ada.home.join("settings/vault.key")),
    ];
    let env = env.each_ref().map(|(k, v)| (*k, v.to_str().unwrap()));
    for args in [
        &["vault", "put", &entry, "x"][..],
        &["vault", "put", "sc-person/key", "x"],
        &["vault", "rm", &entry],
    ] {
        let o = ada.try_with(&env, "", args);
        let said = text(&o);
        assert!(
            !o.status.success() && said.contains("begin with sc-"),
            "{said}"
        );
    }
    assert_eq!(members(&ada), ["ada"]);
    for args in [
        &["vault", "put", "mine", "x"][..],
        &["vault", "get", "mine"],
        &["vault", "rm", "mine"],
    ] {
        let o = ada.try_with(&env, "", args);
        assert!(o.status.success(), "{}", text(&o));
    }
}

/// Ada's repository on the host: `early` has nothing private, main after it
/// has her plan and notes.
fn since_early(w: &World) -> Computer {
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    ada.sc(&["private", "setup", "--no-recovery"]);
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.sc(&["remote", "sc://studio/game"]);
    ada.work("a.txt");
    ada.sc(&["switch", "-c", "early"]);
    ada.sc(&["push"]);
    ada.sc(&["switch", "main"]);
    ada.write("design/plan.txt", PLAN);
    ada.write("design/notes.txt", "notes");
    ada.work("b.txt");
    ada
}

/// The commit of a branch in somebody's copy, and what it says.
fn at(c: &Computer, branch: &str) -> (String, Value) {
    let dir = c.home.join("game/.sc");
    let v: Value = serde_json::from_slice(&std::fs::read(dir.join("refs.json")).unwrap()).unwrap();
    let id = v["branches"][branch].as_str().unwrap().to_string();
    let raw = std::fs::read(dir.join("objects").join(&id[..2]).join(&id[2..])).unwrap();
    let from = raw.iter().position(|b| *b == b'\n').unwrap() + 1;
    (id, serde_json::from_slice(&raw[from..]).unwrap())
}

/// Puts a branch in somebody's copy at a commit after `parents`, with the
/// public files of the first and these private ones, as an `sc` makes it that
/// is older than T430. Returns it.
fn by_hand(c: &Computer, branch: &str, parents: &[&str], private: &Value) -> String {
    let dir = c.home.join("game/.sc");
    let sides: Vec<(String, Value)> = parents.iter().map(|b| at(c, b)).collect();
    let mut commit = sides[0].1.clone();
    commit["parents"] = sides.iter().map(|s| s.0.clone()).collect();
    commit["by"] = serde_json::json!({ "person": c.person });
    commit["message"] = "by an older one".into();
    let all = commit.as_object_mut().unwrap();
    all.remove("replaces_private");
    all.remove("private");
    if !private.is_null() {
        commit["private"] = private.clone();
    }
    let full = [&b"sc-commit\n"[..], commit.to_string().as_bytes()].concat();
    let id = blake3::hash(&full).to_hex().to_string();
    let to = dir.join("objects").join(&id[..2]);
    std::fs::create_dir_all(&to).unwrap();
    std::fs::write(to.join(&id[2..]), full).unwrap();
    put_at(c, branch, &id);
    id
}

fn put_at(c: &Computer, branch: &str, id: &str) {
    let refs = c.home.join("game/.sc/refs.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&refs).unwrap()).unwrap();
    v["branches"][branch] = id.into();
    std::fs::write(&refs, v.to_string()).unwrap();
}

/// T430: somebody who cannot read the shared private files sends a commit that
/// names none, or only their own. The host says no before anything is there.
#[test]
fn t430_who_cannot_read_private_files_takes_none_away() {
    let w = studio();
    let ada = since_early(&w);
    let there = w.root.join("data/repositories/1/.sc/objects");
    let no = |c: &Computer, id: &str| {
        let said = refused(c, &["push", "main"]);
        for what in [&id[..12], "take away private files", "`sc private share`"] {
            assert!(said.contains(what), "{said}");
        }
        assert!(!there.join(&id[..2]).join(&id[2..]).exists());
        ada.sc(&["pull"]);
        assert_eq!(ada.read("design/plan.txt"), PLAN);
        assert_eq!(ada.read("design/notes.txt"), "notes");
    };
    // Without a vault: a commit, and a merge with work from before there were
    // private files, on whichever side.
    let bob = bob(&w, "bob-pc");
    bob.sc(&["clone", "sc://studio/game", "game"]);
    bob.sc(&["switch", "early"]);
    bob.work("bob.txt");
    bob.sc(&["switch", "main"]);
    let (main, _) = at(&bob, "main");
    for sides in [&["main"][..], &["main", "early"], &["early", "main"]] {
        let id = by_hand(&bob, "main", sides, &Value::Null);
        no(&bob, &id);
        put_at(&bob, "main", &main);
    }

    // With one that nobody let in, whose owner began a ring of their own.
    let cy = member(&w, "cy");
    cy.sc(&["private", "accept", &key(&cy)]);
    cy.sc(&["switch", "-c", "cy"]);
    put_at(&cy, "cy", &at(&cy, "early").0);
    std::fs::rename(cy.home.join("game/b.txt"), cy.home.join("b.txt")).unwrap();
    cy.write("design/cy.txt", "cy's own");
    cy.sc(&["commit", "-m", "mine"]);
    // Hers takes nothing from anybody: there was nothing on that branch.
    cy.sc(&["push"]);
    let own = at(&cy, "cy").1["private"].clone();
    assert!(own.is_string());
    for sides in [&["main"][..], &["main", "cy"], &["cy", "main"]] {
        let id = by_hand(&cy, "main", sides, &own);
        no(&cy, &id);
        put_at(&cy, "main", &main);
    }

    // The way on that it names: she is let in, and merges.
    let_in(&cy, &ada);
    cy.sc(&["pull", "main"]);
    cy.sc(&["merge", "main"]);
    assert_eq!(cy.read("design/plan.txt"), PLAN);
    cy.sc(&["push"]);
    ada.sc(&["pull", "cy"]);
    ada.sc(&["merge", "cy"]);
    ada.sc(&["push"]);
    assert_eq!(ada.read("design/cy.txt"), "cy's own");
    assert_eq!(ada.read("design/plan.txt"), PLAN);
}

/// T430: what the refusal says to do about several commits of an older `sc`,
/// done to the letter: nothing of one's own is lost, or of what others did.
#[test]
fn t430_several_commits_of_an_older_sc_are_made_again() {
    let w = studio();
    let ada = since_early(&w);
    let bob = member(&w, "bob");
    let_in(&bob, &ada);
    bob.sc(&["pull"]);
    let (main, _) = at(&bob, "main");
    bob.write("design/plan.txt", "bob's plan");
    bob.sc(&["commit", "-m", "plan"]);
    let plan = at(&bob, "main").1["private"].clone();
    bob.move_away("design/notes.txt");
    bob.sc(&["commit", "-m", "no notes"]);
    let none = at(&bob, "main").1["private"].clone();
    // The same two, as an older one makes them.
    put_at(&bob, "main", &main);
    let first = by_hand(&bob, "main", &["main"], &plan);
    // An undo helps with the last one.
    let said = refused(&bob, &["push"]);
    assert!(said.contains("make it again: `sc undo`"), "{said}");
    by_hand(&bob, "main", &["main"], &none);
    let said = refused(&bob, &["push"]);
    assert!(said.contains(&first[..12]), "{said}");
    assert!(said.contains("in a new clone, because `sc undo`"), "{said}");

    ada.write("design/more.txt", "more");
    ada.work("c.txt");
    refused(&bob, &["pull"]);
    // (Reads the private files of the commit that was put there by hand.)
    assert_eq!(bob.sc(&["cat", "main", "design/plan.txt"]), "bob's plan");
    bob.sc(&["pull", "--take-remote"]);
    bob.sc(&["merge", &newest_backup(&bob)]);
    let said = refused(&bob, &["push"]);
    assert!(said.contains("in a new clone, because `sc undo`"), "{said}");
    bob.sc(&["clone", "sc://studio/game", "../new"]);
    let (old, new) = (bob.home.join("game"), bob.home.join("new"));
    for (from, to) in [(&new, bob.home.join("not")), (&old, new.clone())] {
        std::fs::create_dir_all(&to).unwrap();
        for f in std::fs::read_dir(from).unwrap() {
            let name = f.unwrap().file_name();
            if name != ".sc" {
                std::fs::rename(from.join(&name), to.join(&name)).unwrap();
            }
        }
    }
    std::fs::rename(&old, bob.home.join("old")).unwrap();
    std::fs::rename(&new, &old).unwrap();
    bob.sc(&["commit", "-m", "again"]);
    bob.sc(&["push"]);
    ada.sc(&["pull"]);
    assert_eq!(ada.read("design/plan.txt"), "bob's plan");
    assert_eq!(ada.read("design/more.txt"), "more");
    assert!(ada.has("c.txt") && !ada.has("design/notes.txt"));
}

/// T430: nobody who can read them is kept from changing them, and nobody who
/// cannot from working next to them.
#[test]
fn t430_who_can_read_them_changes_and_deletes_private_files() {
    let mut w = studio();
    let ada = since_early(&w);
    let bob = member(&w, "bob");
    let_in(&bob, &ada);
    let says = |c: &Computer, branch: &str| {
        let commit = at(c, branch).1;
        (commit["replaces_private"] == true, commit)
    };
    // One changed, one deleted, by two people at once.
    bob.move_away("design/notes.txt");
    bob.sc(&["commit", "-m", "no notes"]);
    ada.write("design/plan.txt", "a better plan");
    ada.work("c.txt");
    assert!(says(&ada, "main").0);
    refused(&bob, &["push"]);
    bob.sc(&["pull", "--take-remote"]);
    bob.sc(&["merge", &newest_backup(&bob)]);
    bob.sc(&["push"]);
    ada.sc(&["pull"]);
    assert!(!ada.has("design/notes.txt"));
    assert_eq!(ada.read("design/plan.txt"), "a better plan");

    // Without a vault, a person's commit, an agent's, and a merge: each keeps
    // what is there.
    w.try_host(&["account", "add", "cy"]);
    w.host(&["grant", "cy", "game", "push"]);
    let cy = w.computer("cy-pc");
    cy.joined(&w.invite("cy"));
    cy.sc(&["clone", "sc://studio/game", "game"]);
    cy.sc(&["switch", "-c", "hers"]);
    cy.write("cy.txt", "cy's");
    cy.sc(&["commit", "-m", "x", "--skip-private"]);
    cy.write("agent.txt", "an agent's");
    let agent = ["--agent", "x", "--model", "m", "commit", "-m", "x"];
    cy.sc(&[&agent[..], &["--skip-private"]].concat());
    ada.write("design/plan.txt", "the best plan");
    ada.work("d.txt");
    cy.sc(&["pull", "main"]);
    let o = cy.attempt(&["merge", "main"]);
    if !o.status.success() {
        cy.sc(&["commit", "-m", "merged", "--skip-private"]);
    }
    let (said, commit) = says(&cy, "hers");
    assert!(!said && commit["parents"].as_array().unwrap().len() == 2);
    assert_eq!(commit["private"], at(&ada, "main").1["private"]);
    cy.sc(&["push"]);
    ada.sc(&["pull", "hers"]);
    ada.sc(&["merge", "hers"]);
    ada.sc(&["push"]);
    assert_eq!(ada.read("design/plan.txt"), "the best plan");
    assert!(ada.has("agent.txt"));

    // The last one, and then what somebody put in its place by hand.
    bob.sc(&["pull"]);
    bob.move_away("design/plan.txt");
    bob.sc(&["commit", "-m", "none"]);
    bob.sc(&["push"]);
    let (said, commit) = says(&bob, "main");
    assert!(said && commit["private"].is_null());
    ada.sc(&["pull"]);
    assert!(!ada.has("design/plan.txt"));
    ada.write("design/plan.txt", PLAN);
    ada.work("e.txt");
    assert!(!says(&ada, "main").0);
    junk_commit(&mut w, "main");
    ada.sc(&["pull"]);
    ada.sc(&["private", "restore"]);
    assert!(says(&ada, "main").0);
    ada.sc(&["push"]);
    assert_eq!(ada.read("design/plan.txt"), PLAN);
}
