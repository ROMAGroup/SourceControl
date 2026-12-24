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
fn t255_private_files_reach_who_may_read_them_and_nobody_else() {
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
fn t255_who_is_taken_out_reads_nothing_new() {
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
fn t257_private_files_of_two_people_at_once_all_arrive() {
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
fn t255_a_file_in_the_way_of_a_private_one_is_kept() {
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

/// P5: what a private test is called, and what a check printed of it.
#[test]
fn t273_check_results_tell_the_host_no_name_and_no_hash() {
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
