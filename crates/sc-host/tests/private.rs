//! Private files between people's computers, over a host that cannot read them.

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use programs::*;
use std::path::Path;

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
    let w = studio();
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
    assert!(said.contains("locked"), "{said}");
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
    let said = ada.sc(&["private", "members"]);
    assert!(!said.contains("eve") && !said.contains("bob"), "{said}");
    ada.sc(&["pull"]);
    assert!(ada.has("free.txt") && ada.has("design/plan.txt"));
    let said = ada.sc(&["private", "members"]);
    assert!(!said.contains("eve") && !said.contains("bob"), "{said}");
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
    // A name is another member's choice, and stands on one line.
    let name = "x\u{1b}[2J\ny";
    let new = w.computer("x-new");
    new.sc(&["private", "setup", "--no-recovery"]);
    ada.sc(&["private", "share", name, &key(&new)]);
    let said = ada.sc(&["private", "members"]);
    assert!(
        said.lines().count() == 4 && !said.contains('\u{1b}'),
        "{said}"
    );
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
    ada.write(&format!("r/{}/0123456789abcdef", u64::MAX), "sc-ring-1\n");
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
