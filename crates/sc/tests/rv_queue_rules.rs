//! What waits in line opens a rule, and nobody was asked: it does not land.
//! Where the rules are private, the queue, which everyone can read, does not
//! quote them either.
mod queue_common;
use queue_common::*;
use sc::crypto::Key;
use sc::repo::{ImportOpts, Lander, LanderOpts, QueueState, Repo};
use sc::vault::Vault;
use std::path::Path;
use std::{fs, process::Command};

#[test]
fn the_queue_lands_no_opened_rules_and_quotes_no_private_ones() {
    for private in [false, true] {
        let mine = if private {
            "private .sc-visibility\n"
        } else {
            ""
        };
        let open = format!("public **\n{mine}");
        let shut = format!("{open}private buyout/**\n");
        let d = tempfile::tempdir().unwrap();
        let (g, root, hub) = (d.path().join("g"), d.path().join("w"), d.path().join("hub"));
        fs::create_dir_all(&g).unwrap();
        fs::create_dir_all(&root).unwrap();
        let key = Key::generate().unwrap();
        let vault = |n: &str| Vault::open(&d.path().join(n), &key).unwrap();
        for n in ["v", "hv", "bv"] {
            Vault::init(&d.path().join(n), &key).unwrap();
        }
        let (v, hv) = (vault("v"), vault("hv"));
        let git = |a: &[&str]| {
            let o = Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@studio.example"])
                .args(a)
                .current_dir(&g)
                .output()
                .unwrap();
            assert!(o.status.success(), "{o:?}");
        };
        let save = |at: &Path, rules: &str| fs::write(at.join(".sc-visibility"), rules).unwrap();
        git(&["init", "-q", "-b", "main"]);
        save(&g, &shut);
        fs::write(g.join(".sc-governance"), format!("{}\n", check())).unwrap();
        git(&["add", "."]);
        git(&["commit", "-qm", "shut"]);
        let w = Repo::init(&root).unwrap();
        save(&root, &shut);
        let (ann, bot, opts) = (person("ann"), agent("bot"), ImportOpts::default());
        w.import_git(&g, &opts, &ann, Some(&v)).unwrap();
        Repo::init_bare(&hub, None).unwrap();
        w.push(&hub, "main", &ann, Some(&v), Some(&hv)).unwrap();
        w.set_remote(&hub).unwrap();
        git(&["checkout", "-qb", "side"]);
        save(&g, &open);
        git(&["commit", "-qam", "open"]);
        // (A Git commit's rules are never more open than those here.)
        save(&root, &open);
        w.import_git(&g, &opts, &bot, Some(&v)).unwrap();
        save(&root, &shut);
        let id = w
            .queue_add("side", "main", "", &bot, Some(&v), Some(&hv))
            .unwrap()
            .id;
        let tip = || Repo::open(&hub).unwrap().branches().unwrap()["main"].clone();
        let before = tip();
        let (o, bench) = (LanderOpts::default(), d.path().join("bench"));
        let (bv, hv) = (Some(vault("bv")), Some(vault("hv")));
        drain(&mut Lander::start(&hub, &bench, o, &person("ops"), None, bv, hv).unwrap());
        assert_eq!(tip(), before, "main got open rules, and nobody was asked");
        assert_eq!(w.queue_entry(id).unwrap().state, QueueState::SentBack);
        let written: String = ["state.json", "log.jsonl"]
            .iter()
            .map(|f| fs::read_to_string(hub.join(".sc/queue").join(f)).unwrap())
            .collect();
        assert_eq!(written.contains("buyout"), !private, "{written}");
    }
}
