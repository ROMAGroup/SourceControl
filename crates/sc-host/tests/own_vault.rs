//! A person's own vault and key, and who can read, as the app asks for them:
//! `sc private` with `--json` (docs/private-files.md, "Keys and backups").

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use programs::*;
use serde_json::Value;
use std::path::{Path, PathBuf};

const PLAN: &str = "the secret plan of the last level";

/// Everything `sc` said, to look through for keys.
#[derive(Default)]
struct Heard(String);

impl Heard {
    fn json(&mut self, c: &Computer, args: &[&str]) -> Value {
        let o = c.attempt(&[&["private"], args, &["--json"]].concat());
        self.0 += &text(&o);
        assert!(o.status.success(), "{args:?}: {}", text(&o));
        serde_json::from_slice(&o.stdout).unwrap()
    }

    fn refused(&mut self, c: &Computer, args: &[&str]) -> String {
        let o = c.attempt(&[&["private"], args].concat());
        self.0 += &text(&o);
        assert!(!o.status.success(), "{args:?}: {}", text(&o));
        assert!(o.stdout.is_empty(), "{args:?}: {}", text(&o));
        text(&o)
    }
}

/// Every key file under `dir`, whatever it is called now.
fn secrets(dir: &Path, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            secrets(&p, out);
        } else if let Ok(t) = std::fs::read_to_string(&p)
            && let Some((_, hex)) = t.trim().split_once("-key-v1:")
        {
            out.push(hex.to_string());
        }
    }
}

fn stick(c: &Computer, name: &str) -> String {
    let dir = c.home.join("stick");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name).to_str().unwrap().to_string()
}

fn vault_of(c: &Computer) -> (PathBuf, PathBuf) {
    let s = c.home.join("settings");
    (s.join("vault"), s.join("vault.key"))
}

/// ada with a private file on the host, and bob without any.
fn two(w: &World, h: &mut Heard) -> (Computer, Computer) {
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    let none = h.json(&ada, &["status"]);
    assert_eq!(none["vault"]["state"], "none");
    assert_eq!(none["repository"], Value::Null);
    let rk = stick(&ada, "recovery.key");
    let made = h.json(&ada, &["setup", "--recovery-out", &rk]);
    assert_eq!(made["did"]["recovery"]["same_disk"], true);
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\nprivate design/**\n");
    ada.sc(&["remote", "sc://studio/game"]);
    ada.write("design/plan.txt", PLAN);
    ada.work("a.txt");
    w.host(&["account", "add", "bob"]);
    w.host(&["grant", "bob", "game", "push"]);
    let bob = w.computer("bob-pc");
    bob.joined(&w.invite("bob"));
    bob.sc(&["clone", "sc://studio/game", "game"]);
    (ada, bob)
}

fn names(v: &Value) -> Vec<&str> {
    let all = v["repository"]["members"].as_array().unwrap();
    all.iter().map(|m| m["name"].as_str().unwrap()).collect()
}

#[test]
fn t450_t452_a_person_is_let_in_and_taken_out_and_no_key_is_ever_said() {
    let w = studio();
    let mut h = Heard::default();
    let (ada, bob) = two(&w, &mut h);

    // bob sees that there is something he cannot read, and that it stays.
    let his = h.json(&bob, &["status"]);
    assert_eq!(his["vault"]["state"], "none");
    assert_eq!(his["repository"]["missing"], true, "{his}");
    let made = h.json(&bob, &["setup", "--no-recovery"]);
    let his = made["key"].as_str().unwrap().to_string();
    let s = h.json(&bob, &["status", "--fetch"]);
    assert_eq!(s["key"], his.as_str());
    assert_eq!(s["vault"]["recovery"], false);
    assert_eq!(s["repository"]["others_have_some"], true, "{s}");
    assert_eq!(s["asked"]["someone_waits"], false);

    // ada looks first, and nothing happens by that.
    let look = h.json(&ada, &["share", "bob", &his, "--look"]);
    assert_eq!(look["had"], Value::Null);
    assert_eq!(names(&h.json(&ada, &["status"])), ["ada"]);
    // What she agrees to is about a name that nobody has.
    let done = h.json(&ada, &["share", "bob", &his, "--instead-of", "nobody"]);
    assert_eq!(done["did"]["in"], "bob");
    let hers = done["key"].as_str().unwrap().to_string();
    // The host cannot say whose list it is that waits for him.
    let s = h.json(&bob, &["status", "--fetch"]);
    assert_eq!(s["asked"]["someone_waits"], true);
    assert!(!s.to_string().contains(&hers), "{s}");
    let came = h.json(&bob, &["accept", &hers, "--name", "ada"]);
    assert_eq!(came["did"]["came"], "accepted");
    assert_eq!(bob.read("design/plan.txt"), PLAN);
    assert_eq!(h.json(&bob, &["status"])["repository"]["missing"], false);

    // bob lets zoe in. She goes with him, by name, unless ada keeps her.
    let zoe = w.computer("zoe-pc");
    let zoes = h.json(&zoe, &["setup", "--no-recovery"])["key"].clone();
    let zoes = zoes.as_str().unwrap();
    h.json(&bob, &["share", "zoe", zoes]);
    let look = h.json(&ada, &["remove", "bob", "--look"]);
    assert_eq!(look["had"], his.as_str());
    assert_eq!(look["along"][0]["name"], "zoe");
    assert_eq!(look["along"][0]["key"], zoes);
    assert_eq!(look["along"][0]["word"][0], "bob");
    let kept = h.json(&ada, &["remove", "bob", "--look", "--keep", "zoe"]);
    assert_eq!(kept["along"].as_array().unwrap().len(), 0);
    let said = h.refused(&ada, &["remove", "bob", "--instead-of", &his]);
    assert!(said.contains("--with-theirs"), "{said}");

    // Meanwhile bob's name got another key: what she looked at is not so now.
    let new = w.computer("bob-new");
    let bobs2 = h.json(&new, &["setup", "--no-recovery"])["key"].clone();
    let bobs2 = bobs2.as_str().unwrap();
    let ada2 = Computer {
        home: ada.home.clone(),
        person: "ada".into(),
    };
    h.json(&ada2, &["share", "bob", bobs2, "--keep", "zoe"]);
    let args = ["remove", "bob", "--with-theirs", "--instead-of", &his];
    let said = h.refused(&ada, &args);
    assert!(
        said.contains("another list by now") && said.contains(bobs2),
        "{said}"
    );
    let args = ["share", "bob", &his, "--instead-of", "nobody"];
    assert!(h.refused(&ada, &args).contains("nothing was changed"));
    assert_eq!(names(&h.json(&ada, &["status"])), ["ada", "bob", "zoe"]);
    let args = ["remove", "bob", "--with-theirs", "--instead-of", bobs2];
    let done = h.json(&ada, &args);
    assert_eq!(done["did"]["out"], serde_json::json!(["bob"]));
    assert_eq!(names(&h.json(&ada, &["status"])), ["ada", "zoe"]);

    // Every step on the vault itself, and what goes wrong with it.
    let (rk, second) = (stick(&ada, "recovery.key"), stick(&ada, "second.key"));
    h.json(&ada, &["recovery", "--check", &rk]);
    h.json(&ada, &["recovery", "--out", &second]);
    h.refused(&ada, &["recovery", "--check", &rk]);
    let copy = h.json(&ada, &["backup", "--to", &stick(&ada, "")]);
    let copy = copy["folder"].as_str().unwrap().to_string();
    h.refused(&ada, &["setup", "--no-recovery"]);
    std::fs::remove_file(vault_of(&ada).1).unwrap();
    assert_eq!(h.json(&ada, &["status"])["vault"]["state"], "key-gone");
    h.refused(&ada, &["recover", "--recovery-key", &rk]);
    h.json(&ada, &["recover", "--recovery-key", &second]);
    assert_eq!(names(&h.json(&ada, &["status"])), ["ada", "zoe"]);
    std::fs::rename(vault_of(&ada).0, ada.home.join("gone")).unwrap();
    assert_eq!(h.json(&ada, &["status"])["vault"]["state"], "vault-gone");
    h.refused(&ada, &["recover", "--recovery-key", &second]);
    let args = ["recover", "--recovery-key", &second, "--from", &copy];
    assert_eq!(h.json(&ada, &args)["key"], hers.as_str(), "the same person");
    ada.write("design/plan.txt", "a better plan");
    ada.work("b.txt");
    // A secret key typed where a person's belongs is not said again.
    let secret = std::fs::read_to_string(vault_of(&ada).1).unwrap();
    h.refused(&ada, &["share", "mal", secret.trim()]);
    h.refused(&ada, &["accept", secret.trim()]);

    let mut all = Vec::new();
    secrets(&w.root, &mut all);
    assert!(all.len() >= 7, "{}", all.len());
    for prefix in ["sc-vault-key-v1:", "sc-recovery-key-v1:"] {
        all.push(prefix.into());
    }
    for s in all {
        assert!(!h.0.contains(&s), "a secret was printed");
    }
}

#[test]
fn t451_an_agent_changes_no_key_and_nobody_who_can_read() {
    let w = studio();
    let mut h = Heard::default();
    let (ada, bob) = two(&w, &mut h);
    let his = h.json(&bob, &["setup", "--no-recovery"])["key"].clone();
    let his = his.as_str().unwrap();
    let (rk, new) = (stick(&ada, "recovery.key"), stick(&ada, "new.key"));
    let to = stick(&ada, "");
    let before = h.json(&ada, &["status"]);
    let marks: [&[(&str, &str)]; 2] =
        [&[("SC_AGENT", "bot")], &[("SOURCECONTROL_STARTED_FOR", "")]];
    for mark in marks {
        for args in [
            &["setup", "--no-recovery", "--put-aside"][..],
            &["recovery", "--out", &new],
            &["recovery", "--check", &rk],
            &["recover", "--recovery-key", &rk],
            &["backup", "--to", &to],
            &["close-key"],
            &["share", "bob", his],
            &["share", "bob", his, "--look"],
            &["remove", "ada"],
            &["accept", his],
        ] {
            let o = ada.try_with(mark, "", &[&["private"], args].concat());
            let said = text(&o);
            assert!(
                !o.status.success() && said.contains("a person decides"),
                "{said}"
            );
        }
        // It hears nothing of the person's own vault either.
        let o = ada.try_with(mark, "", &["private", "status", "--json"]);
        let s: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(s["for_agent"], true);
        assert_eq!(s["vault"]["state"], "none");
        assert_eq!(s["vault"]["folder"], Value::Null);
        assert_eq!(s["key"], Value::Null);
    }
    assert_eq!(h.json(&ada, &["status"]), before);
}

/// A backup has the list of its day. What is private is sealed for the others
/// only by a push, which takes the newest list from the host before that and
/// does nothing without its answer.
#[test]
fn t455_an_old_backup_does_not_bring_back_who_was_taken_out() {
    let w = studio();
    let mut h = Heard::default();
    let (ada, bob) = two(&w, &mut h);
    let his = h.json(&bob, &["setup", "--no-recovery"])["key"].clone();
    let his = his.as_str().unwrap();
    let hers = h.json(&ada, &["share", "bob", his])["key"].clone();
    h.json(&bob, &["accept", hers.as_str().unwrap(), "--name", "ada"]);
    let copy = h.json(&ada, &["backup", "--to", &stick(&ada, "")]);
    h.json(&ada, &["remove", "bob"]);

    // Her computer is lost, and the copy still has bob on the list.
    std::fs::rename(vault_of(&ada).0, ada.home.join("gone")).unwrap();
    std::fs::remove_file(vault_of(&ada).1).unwrap();
    let rk = stick(&ada, "recovery.key");
    let from = copy["folder"].as_str().unwrap();
    h.json(&ada, &["recover", "--recovery-key", &rk, "--from", from]);
    assert_eq!(names(&h.json(&ada, &["status"])), ["ada", "bob"]);

    // Without the host she can commit, and nothing is sealed for anybody.
    let sealed = |c: &Computer| {
        let r = sc::repo::Repo::open(&c.home.join("game")).unwrap();
        r.sealed_parent().unwrap()
    };
    let before = sealed(&ada);
    assert!(before.is_some());
    ada.write("design/more.txt", "nothing for bob");
    ada.sc(&["commit", "-m", "more"]);
    // (Off, the host answers at once. One that is away is waited for longer.)
    w.host(&["account", "off", "ada"]);
    let o = ada.attempt(&["push"]);
    assert!(!o.status.success(), "{}", text(&o));
    assert_eq!(sealed(&ada), before);
    assert_eq!(names(&h.json(&ada, &["status"])), ["ada", "bob"]);
    w.host(&["account", "on", "ada"]);
    ada.sc(&["push"]);
    assert_eq!(names(&h.json(&ada, &["status"])), ["ada"]);
    // bob's `sc` tries every key he ever had.
    assert!(bob.has("design/plan.txt"));
    let o = bob.attempt(&["pull"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(!bob.has("design/more.txt"), "{}", text(&o));
}

#[test]
fn a_vault_that_the_environment_names_is_shown_and_not_changed() {
    let w = studio();
    let mut h = Heard::default();
    let (ada, _) = two(&w, &mut h);
    let (v, k) = vault_of(&ada);
    let env = [
        ("SC_VAULT_DIR", v.to_str().unwrap()),
        ("SC_VAULT_KEY_FILE", k.to_str().unwrap()),
    ];
    let o = ada.try_with(&env, "", &["private", "status", "--json"]);
    let s: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(s["vault"]["named_by_environment"], true);
    assert_eq!(s["vault"]["state"], "ready");
    let o = ada.try_with(
        &env,
        "",
        &["private", "setup", "--no-recovery", "--put-aside"],
    );
    assert!(!o.status.success() && text(&o).contains("SC_VAULT_DIR"));
}

/// Nothing is lost then, so nothing is said of a recovery key or of beginning
/// anew: the reason says what to do.
#[cfg(unix)]
#[test]
fn a_key_file_that_is_only_a_link_is_not_said_to_be_lost() {
    let w = studio();
    let ada = w.computer("ada-desk");
    let mut h = Heard::default();
    h.json(&ada, &["setup", "--no-recovery"]);
    let (v, k) = vault_of(&ada);
    let real = ada.home.join("real.key");
    std::fs::rename(&k, &real).unwrap();
    std::os::unix::fs::symlink(&real, &k).unwrap();
    let env = [
        ("SC_VAULT_DIR", v.to_str().unwrap()),
        ("SC_VAULT_KEY_FILE", k.to_str().unwrap()),
    ];
    for env in [&[][..], &env[..]] {
        let o = ada.try_with(env, "", &["private", "status", "--json"]);
        let s: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(s["vault"]["state"], "closed");
        assert_eq!(s["vault"]["key_is_link"], true);
        let said = text(&ada.try_with(env, "", &["private", "status"]));
        assert!(
            said.contains("Put the key file here instead of the link"),
            "{said}"
        );
        assert!(!said.contains("recover"), "{said}");
        assert!(!said.contains("put-aside"), "{said}");
    }
    // Another key is another matter.
    std::fs::remove_file(&k).unwrap();
    std::fs::copy(&real, &k).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&k)
        .unwrap()
        .set_len(3)
        .unwrap();
    assert_eq!(h.json(&ada, &["status"])["vault"]["key_is_link"], false);
    let said = text(&ada.attempt(&["private", "status"]));
    assert!(said.contains("private recover"), "{said}");
}
