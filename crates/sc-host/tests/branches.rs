//! Branches on a host, removed and brought back over the network.

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use hosted::LONG;
use programs::*;
use sc::host::{Client, HostError};
use sc::hosts::Known;
use sc::repo::Repo;
use sc::sync::{Ask, BranchAt, Fault, FaultKind, Refs};
use sc_host::accounts::{self, Token};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Instant;

const GAME: &str = "game";

/// ada, who may do everything there, and bob, who may push. Each has a clone,
/// and a branch of their own on the host that the other has not seen.
fn two() -> (World, Computer, Computer) {
    let w = studio();
    let ada = w.computer("ada-desk");
    ada.joined(&w.invite("ada"));
    std::fs::create_dir(ada.home.join("game")).unwrap();
    ada.sc(&["init", "game"]);
    ada.write(".sc-visibility", "public **\n");
    ada.sc(&["remote", "sc://studio/game"]);
    ada.work("a.txt");
    w.host(&["account", "add", "bob"]);
    w.host(&["grant", "bob", "game", "push"]);
    let bob = w.computer("bob-pc");
    bob.joined(&w.invite("bob"));
    bob.sc(&["clone", "sc://studio/game", "game"]);
    for c in [&ada, &bob] {
        let own = format!("{}-work", c.person);
        c.sc(&["switch", "-c", &own]);
        c.work("b.txt");
        c.sc(&["switch", "main"]);
    }
    (w, ada, bob)
}

fn hosted(w: &World) -> Repo {
    Repo::open(&w.root.join("data/repositories/1")).unwrap()
}

fn refused(c: &Computer, args: &[&str]) -> String {
    let o = c.attempt(args);
    assert!(!o.status.success(), "{args:?}: {}", text(&o));
    text(&o)
}

/// Asks as another client could, with `token`.
fn ask<T: sc::heard::Answer>(c: &Computer, token: &str, ask: &Ask) -> Result<T, Fault> {
    let known: Known = serde_json::from_value(c.known()["studio"].clone()).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let way = known.way().unwrap();
        let mut c = Client::through(&way, Some(token.into())).await.unwrap();
        match c.ask(ask).await {
            Ok(t) => Ok(t),
            Err(HostError::Fault(f)) => Err(f),
            Err(e) => panic!("{e:?}"),
        }
    })
}

fn remove(branch: &str, tip: &str) -> Ask {
    Ask::RemoveBranch {
        repository: GAME.into(),
        branch: branch.into(),
        tip: tip.into(),
    }
}

fn token_of(c: &Computer) -> String {
    let known: Known = serde_json::from_value(c.known()["studio"].clone()).unwrap();
    known.token
}

#[test]
fn t420_a_branch_on_a_host_is_removed_and_comes_back() {
    let (w, ada, bob) = two();
    let tip = hosted(&w).branches().unwrap()["bob-work"].clone();
    let go = ["branch", "--remove", "--remote", "bob-work"];
    // She has not seen his commit.
    let said = refused(&ada, &go);
    assert!(
        said.contains("not here") && said.contains(&tip[..12]),
        "{said}"
    );
    let said = refused(&ada, &[&go[..], &["--at", &"0".repeat(12)]].concat());
    assert!(said.contains("Nothing was removed"), "{said}");
    let said = ada.sc(&[&go[..], &["--at", &tip[..12]]].concat());
    assert!(
        said.contains("removed bob-work there") && said.contains("1 commit(s)"),
        "{said}"
    );
    assert!(!hosted(&w).branches().unwrap().contains_key("bob-work"));
    assert!(refused(&ada, &go).contains("no branch named"));
    // His own copy stays as it is, and he brings it back for all.
    let said = bob.sc(&["branch", "--restore", "--remote", "bob-work", "--json"]);
    assert!(
        said.contains(&tip) && said.contains("\"only_there\":1"),
        "{said}"
    );
    ada.sc(&["pull", "bob-work"]);
    assert_eq!(hosted(&w).branches().unwrap()["bob-work"], tip);
    // The journal and the record say who it was.
    let j = hosted(&w).journal_entries().unwrap();
    let e = j.iter().find(|e| e.action == "remove").unwrap();
    assert_eq!(
        (e.by.display(), e.old.as_deref()),
        ("ada".into(), Some(&*tip))
    );
    assert!(hosted(&w).audit().unwrap().ok);
    let log = w.host(&["log", "show"]);
    for what in ["branch.remove", "branch.restore"] {
        assert!(
            log.lines().any(|l| l.contains(what) && l.contains("done")),
            "{log}"
        );
    }
    w.host(&["log", "verify"]);
    // In a copy it is only the copy's.
    bob.sc(&["branch", "--remove", "bob-work"]);
    assert!(hosted(&w).branches().unwrap().contains_key("bob-work"));
    bob.sc(&["branch", "--restore", "bob-work"]);
}

/// Whoever removes another branch of the same name leaves the first one for who
/// names its commit: only the last could be brought back.
#[test]
fn t420_an_earlier_branch_of_a_name_comes_back_from_a_host_by_its_commit() {
    let (w, ada, bob) = two();
    let first = hosted(&w).branches().unwrap()["bob-work"].clone();
    bob.sc(&["branch", "--remove", "--remote", "bob-work"]);
    bob.sc(&["branch", "--remove", "bob-work"]);
    bob.sc(&["switch", "-c", "bob-work"]);
    bob.work("other.txt");
    bob.sc(&["switch", "main"]);
    let last = hosted(&w).branches().unwrap()["bob-work"].clone();
    bob.sc(&["branch", "--remove", "--remote", "bob-work"]);
    let back = ["branch", "--restore", "--remote", "bob-work"];
    let said = ada.sc(&back);
    assert!(said.contains(&format!("at {}", &last[..12])), "{said}");
    let line = said.lines().find(|l| l.contains(&first[..12])).unwrap();
    assert!(line.contains("by bob"), "{said}");
    // Nothing is overwritten, and an end that never was is none.
    let at = [&back[..], &["--at", &first[..12]]].concat();
    assert!(refused(&ada, &at).contains("there is a branch"));
    ada.sc(&["branch", "--remove", "--remote", "bob-work", "--at", &last]);
    let no = refused(&ada, &[&back[..], &["--at", &"0".repeat(12)]].concat());
    assert!(
        no.contains(&first[..12]) && no.contains(&last[..12]),
        "{no}"
    );
    let said = ada.sc(&at);
    assert!(said.contains(&first[..12]) && !said.contains(&last[..12]));
    assert_eq!(hosted(&w).branches().unwrap()["bob-work"], first);
    ada.sc(&["pull", "bob-work"]);
    assert!(hosted(&w).audit().unwrap().ok && hosted(&w).fsck().unwrap().is_empty());
}

/// The host decides, whatever the client is: by the token, and by the commit
/// the branch is at.
#[test]
fn t420_who_may_not_push_or_asks_for_what_is_not_so_removes_nothing() {
    let (w, ada, bob) = two();
    let (hers, his, main) = {
        let b = hosted(&w).branches().unwrap();
        (
            b["ada-work"].clone(),
            b["bob-work"].clone(),
            b["main"].clone(),
        )
    };
    let [cy, bot, limited] = w.db(|tx| {
        accounts::add_account(tx, "cy", None, false, 1 << 30)?;
        accounts::set_grant(tx, "cy", GAME, Some(accounts::Permission::Read))?;
        accounts::add_repository(tx, "other", 1 << 30)?;
        accounts::set_grant(tx, "ada", "other", Some(accounts::Permission::Admin))?;
        accounts::add_account(tx, "bot", Some(("ada", "m-1")), false, 1 << 30)?;
        accounts::set_grant(tx, "bot", GAME, Some(accounts::Permission::Admin))?;
        let mut all = Vec::new();
        for (who, only) in [("cy", None), ("bot", None), ("ada", Some("other"))] {
            let t = Token::random()?;
            let only: Vec<_> = only
                .map(|o: &str| (o.to_string(), accounts::Permission::Admin))
                .into_iter()
                .collect();
            accounts::make_token(tx, &t, who, "", None, &only)?;
            all.push(t.reveal().to_string());
        }
        Ok(<[String; 3]>::try_from(all).unwrap())
    });
    let was = hosted(&w).journal_entries().unwrap().len();
    let no = |token: &str, what: Ask, kind: FaultKind, why: &str| {
        let f = ask::<BranchAt>(&ada, token, &what).unwrap_err();
        assert!(f.kind == kind && f.message.contains(why), "{what:?}: {f:?}");
        assert_eq!(hosted(&w).journal_entries().unwrap().len(), was, "{why}");
    };
    let (ada_, bob_) = (token_of(&ada), token_of(&bob));
    use FaultKind::*;
    no(&cy, remove("bob-work", &his), NotAllowed, "may not");
    no(
        &limited,
        remove("bob-work", &his),
        Unknown,
        "no such repository",
    );
    // Others' work: not with push rights, nor an agent with all rights.
    no(&bob_, remove("ada-work", &hers), Refused, "admin rights");
    no(&bot, remove("ada-work", &hers), Refused, "admin rights");
    // Made up, stale, or never to go.
    no(&ada_, remove("bob-work", &hers), Refused, "moved meanwhile");
    no(&ada_, remove("nope", &hers), Refused, "no branch named");
    no(&ada_, remove("main", &main), Refused, "main stays");
    no(
        &ada_,
        remove("bob-work", "x"),
        BadRequest,
        "no branch or commit id",
    );
    no(
        &ada_,
        remove("../bob-work", &his),
        BadRequest,
        "no branch or commit id",
    );
    let back = Ask::RestoreBranch {
        repository: GAME.into(),
        branch: "never".into(),
        at: None,
    };
    no(&ada_, back, Refused, "was removed here");
    // Too short to name a commit, none, or one that branch never ended at.
    for (at, kind, why) in [
        (&main[..11], BadRequest, "no branch or commit id"),
        ("../../../../x", BadRequest, "no branch or commit id"),
        (&main[..12], Refused, "was removed here"),
    ] {
        let back = Ask::RestoreBranch {
            repository: GAME.into(),
            branch: "never".into(),
            at: Some(at.into()),
        };
        no(&ada_, back, kind, why);
    }
    // The same twice, as after a lost answer, is one removal.
    let one: BranchAt = ask(&bob, &bob_, &remove("bob-work", &his)).unwrap();
    assert_eq!(one, ask(&bob, &bob_, &remove("bob-work", &his)).unwrap());
    assert_eq!(hosted(&w).journal_entries().unwrap().len(), was + 1);
}

/// Pushes to a branch go on while somebody removes it whenever it is there.
#[test]
fn t420_pushes_and_removals_at_once_over_the_network_lose_nothing() {
    let (w, ada, bob) = two();
    bob.sc(&["switch", "bob-work"]);
    let token = token_of(&ada);
    let (over, removed) = (AtomicBool::new(false), AtomicBool::new(false));
    let until = Instant::now() + 4 * LONG;
    std::thread::scope(|s| {
        s.spawn(|| {
            while !over.load(SeqCst) {
                let at = Ask::Refs {
                    repository: GAME.into(),
                };
                let Ok(refs) = ask::<Refs>(&ada, &token, &at) else {
                    continue;
                };
                let Some(tip) = refs.branches.get("bob-work") else {
                    continue;
                };
                if ask::<BranchAt>(&ada, &token, &remove("bob-work", tip)).is_ok() {
                    removed.store(true, SeqCst);
                }
            }
        });
        let mut n = 0;
        while n < 5 || !removed.load(SeqCst) && Instant::now() < until {
            bob.work(&format!("{n}.txt"));
            n += 1;
        }
        over.store(true, SeqCst);
    });
    assert!(removed.load(SeqCst));
    let there = hosted(&w);
    if !there.branches().unwrap().contains_key("bob-work") {
        bob.sc(&["branch", "--restore", "--remote", "bob-work"]);
    }
    let here = Repo::open(&bob.home.join("game")).unwrap();
    let tip = here.head().unwrap().unwrap();
    assert_eq!(there.branches().unwrap()["bob-work"], tip);
    assert!(there.fsck().unwrap().is_empty() && there.audit().unwrap().ok);
}

/// A backup has what was removed too: it comes back on the next machine.
#[test]
fn t420_a_removed_branch_comes_back_from_a_backup() {
    let (mut w, ada, _bob) = two();
    let to = w.root.join("disk").to_string_lossy().into_owned();
    ada.sc(&["branch", "--remove", "--remote", "ada-work"]);
    w.host(&["backup", "--to", &to]);
    w.stop();
    std::fs::rename(w.root.join("data"), w.root.join("lost")).unwrap();
    w.host(&["restore", "--from", &to, "--keep-tokens"]);
    let said = w.host(&["restore", "--from", &to, "--check"]);
    assert!(said.contains("can be restored"), "{said}");
    w.run();
    ada.sc(&["branch", "--restore", "--remote", "ada-work"]);
    let home = w.computer("ada-home");
    home.joined(&w.invite("ada"));
    home.sc(&["clone", "sc://studio/game", "game"]);
    home.sc(&["switch", "ada-work"]);
    assert!(home.has("b.txt"));
    assert!(hosted(&w).fsck().unwrap().is_empty());
}
