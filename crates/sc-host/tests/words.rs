//! What a hostile host says to `sc`, and what of it people get to see.

mod hosted;
#[path = "hosted/programs.rs"]
mod programs;

use hosted::ca;
use programs::*;
use sc::hosts::Invite;
use sc::packet::{self, Frame, Kind};
use sc::transport;
use sc_host::accounts::Token;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Clears the screen, colours it, turns text around, hides some, and makes up a
/// line of its own.
const BAD: &str = "\u{1b}[2J\u{1b}[31mX\u{202e}\u{200b}\u{9b}1m\r\nforged line\u{2028}\u{e0041}";

/// What the host answers: by request, `Err` for a refusal in these words.
type Says = Arc<Mutex<HashMap<&'static str, Result<Value, String>>>>;

/// A host that answers just that, and an invite to it.
fn evil(dir: &Path) -> (Says, String) {
    let ca = ca();
    std::fs::create_dir(dir).unwrap();
    hosted::certificate(&ca, dir);
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let invite = Invite {
        name: "studio".into(),
        at: vec![l.local_addr().unwrap().to_string()],
        tls_name: "localhost".into(),
        ca: ca.as_ref().pem(),
        code: Token::random().unwrap().reveal().into(),
    };
    let tls = transport::server_config(
        transport::load_certs(&dir.join("cert.pem")).unwrap(),
        transport::load_key(&dir.join("key.pem")).unwrap(),
        None,
    )
    .unwrap();
    let says = Says::default();
    let all = says.clone();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            l.set_nonblocking(true).unwrap();
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            while let Ok((tcp, _)) = l.accept().await {
                let Ok(mut c) = transport::accept(tcp, tls.clone()).await else {
                    continue;
                };
                while let Ok(Some(f)) = c.recv().await {
                    let f = answer(&all.lock().unwrap(), &f);
                    if c.send(&f).await.is_err() {
                        break;
                    }
                }
            }
        });
    });
    (says, invite.text())
}

fn answer(all: &HashMap<&'static str, Result<Value, String>>, f: &Frame) -> Frame {
    let (what, kind) = match f.kind {
        Kind::Hello => ("hello".to_string(), Kind::Hello),
        Kind::Ask => {
            let v: Value = serde_json::from_slice(&f.payload).unwrap();
            (v["ask"].as_str().unwrap().to_string(), Kind::Answer)
        }
        // Offers: it has everything already.
        _ => {
            let none = packet::want_list(&[]).unwrap();
            return Frame::new(Kind::Want, f.stream, none).unwrap();
        }
    };
    let no = Err(BAD.to_string());
    match all.get(&what[..]).unwrap_or(&no) {
        Ok(v) => sc::sync::frame(kind, f.stream, v).unwrap(),
        Err(why) => {
            let v = json!({ "kind": "refused", "message": why });
            sc::sync::frame(Kind::Error, f.stream, &v).unwrap()
        }
    }
}

/// Nothing in it acts on a terminal, is hidden, or stands on a line that `sc`
/// did not begin. Also not written as `\u001b` in JSON, to come out later.
fn plain(what: &str, said: &str) {
    let odd = |c: char| c != '\n' && sc::text::is_hidden(c);
    assert!(!said.contains(odd), "{what}: {said:?}");
    // A backslash itself, as in a path on Windows, is written as two in JSON.
    let json = said.replace(r"\\", "/");
    assert!(
        !json.contains("\\u") && !json.contains("\\r"),
        "{what}: {said:?}"
    );
    let own = |l: &str| !l.trim_start().starts_with("forged");
    assert!(said.lines().all(own), "{what}: {said:?}");
    assert!(!said.contains("panicked"), "{what}: {said:?}");
}

#[test]
fn t410_whatever_a_host_says_comes_out_as_plain_text() {
    let w = World::new();
    let (says, invite) = evil(&w.root.join("evil"));
    let set = |what: &'static str, v: Value| {
        says.lock().unwrap().insert(what, Ok(v));
    };
    let refuse = |what: &'static str| {
        says.lock().unwrap().insert(what, Err(BAD.into()));
    };
    let (id, tip) = ("a".repeat(64), "b".repeat(64));
    set(
        "hello",
        json!({ "protocol": 1, "who": BAD, "expires": i64::MAX }),
    );
    set("join", json!({ "who": BAD, "expires": 1 }));
    let pc = w.computer("ada-pc");
    let o = pc.join(&invite);
    assert!(o.status.success(), "{}", text(&o));
    plain("join", &text(&o));
    std::fs::create_dir(pc.home.join("game")).unwrap();
    pc.sc(&["init", "game"]);
    pc.sc(&["remote", "sc://studio/game"]);
    pc.write(".sc-visibility", "public **\n");
    pc.write("a", "a");
    pc.sc(&["commit", "-m", "a"]);
    pc.sc(&["branch", "feat"]);
    let repo: Value = serde_json::from_str(&pc.read(".sc/config.json")).unwrap();
    let repo = repo["id"].as_str().unwrap();

    // The exit code: 0, 1 for a refusal, 2 for an answer that makes no sense.
    let one = |code: i32, args: &[&str]| {
        let o = pc.attempt(args);
        let said = text(&o);
        assert_eq!(o.status.code(), Some(code), "{args:?}: {said:?}");
        plain(&format!("{args:?}"), &said);
        said
    };
    // In words and as JSON.
    let go = |code: i32, args: &[&str]| {
        one(code, args);
        one(code, &[args, &["--json"]].concat());
    };
    let by = json!({ "person": BAD, "agent": BAD, "model": BAD });
    let refs = |id: &str, head: &str, branch: &str, tip: &str, locks: &str| json!({ "id": id, "head": head, "branches": { branch: tip }, "locks": locks });
    let lock = |path: &str| {
        let l = json!({ "path": path, "by": by, "since": 1, "note": BAD });
        json!({ "tip": id, "locks": [l], "more": false })
    };

    // Words are cleaned, and the command does what it is for.
    set(
        "refs",
        json!({ "id": repo, "head": "main", "branches": {}, "locks": id }),
    );
    set("locks", lock("a"));
    set("lock", json!({ "paths": ["a"] }));
    set("unlock", json!({ "paths": ["a"] }));
    let event = json!({ "time": 1, "action": BAD, "path": BAD, "by": by, "holder": by,
        "reason": BAD, "note": BAD, "prev": BAD });
    set("lock-log", json!({ "events": [event], "more": false }));
    go(0, &["locks"]);
    go(0, &["locks", "--log"]);
    go(0, &["lock", "a"]);
    go(0, &["unlock", "a"]);
    let said = pc.sc(&["locks"]);
    assert!(
        said.contains("forged line"),
        "what it says is there: {said:?}"
    );
    // Also what `sc` kept of it, and says without asking again.
    pc.write("a", "b");
    go(0, &["status"]);
    pc.write("a", "a");

    let pushed = |tip: &str| json!({ "outcome": BAD, "tip": tip, "commits": 1, "objects": 1 });
    set("locks", json!({ "tip": id, "locks": [], "more": false }));
    set("push", json!({ "upload": 1 }));
    set("finish", pushed(&tip));
    set("land", pushed(&tip));
    go(0, &["push", "feat"]);
    go(0, &["land", "feat"]);

    let entry = json!({ "id": 1, "branch": "feat", "commit": id, "onto": "main", "by": by,
        "added": 1, "title": BAD, "note": BAD, "turn": 1, "state": "waiting", "needs": [BAD],
        "flaky": [BAD], "blocked": { "kind": BAD, "why": BAD } });
    let pause = json!({ "why": BAD, "by": by, "since": 1 });
    let mut queue = json!({ "schema": BAD, "onto": "main", "tip": tip, "health": BAD,
        "running": true, "whole_computer": false, "stopped": BAD, "trying": [],
        "waiting": [entry], "recent": [], "paused": pause,
        "broken": { "commit": BAD, "check": BAD, "since": 1 } });
    for what in ["queue-add", "queue-entry", "queue-remove", "queue-first"] {
        set(what, entry.clone());
    }
    let event = json!({ "time": 1, "action": BAD, "by": by, "onto": BAD, "entry": entry,
        "pause": pause });
    set("queue-log", json!({ "events": [event], "more": false }));
    set("queue", queue.clone());
    go(0, &["queue", "add", "feat"]);
    go(0, &["queue", "show", "1"]);
    go(0, &["queue", "first", "1"]);
    go(0, &["queue", "remove", "1"]);
    go(0, &["queue", "log"]);
    for paused in [true, false] {
        if !paused {
            queue.as_object_mut().unwrap().remove("paused");
        }
        set("queue", queue.clone());
        set("queue-pause", queue.clone());
        go(0, &["queue"]);
        go(0, &["queue", "pause", "--reason", "x"]);
    }

    // Data is refused as it is, not turned into something else.
    set("locks", json!({ "tip": BAD, "locks": [], "more": false }));
    go(2, &["locks"]);
    for path in [BAD, "../../a"] {
        set("locks", lock(path));
        one(2, &["locks"]);
    }
    set("locks", json!({ "tip": id, "locks": [], "more": false }));
    set("unlock", json!({ "paths": [BAD] }));
    go(2, &["unlock", "a"]);
    set("finish", pushed(BAD));
    go(2, &["push", "feat"]);
    set("finish", pushed(&tip));
    // A tip that cannot be cut after twelve bytes.
    for bad in [BAD, "a\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"] {
        set("land", pushed(bad));
        one(2, &["land", "feat"]);
    }
    for r in [
        refs(BAD, "main", "main", &id, ""),
        refs(repo, BAD, "main", &id, ""),
        refs(repo, "main", BAD, &id, ""),
        refs(repo, "main", "main", BAD, ""),
        refs(repo, "main", "main", &id, BAD),
    ] {
        let mut fetched = r.clone();
        (fetched["objects"], fetched["bytes"]) = (0.into(), 0.into());
        set("fetch", fetched);
        one(2, &["pull"]);
        set("refs", r);
        one(2, &["push", "feat"]);
        one(2, &["clone", "sc://studio/game", "new"]);
        assert!(!pc.has("new/.sc"));
    }
    set(
        "refs",
        json!({ "id": repo, "head": "main", "branches": {}, "locks": id }),
    );

    // And each refusal.
    let commands: [(&'static str, &[&str]); 12] = [
        ("locks", &["locks"]),
        ("lock-log", &["locks", "--log"]),
        ("lock", &["lock", "a"]),
        ("unlock", &["unlock", "a"]),
        ("finish", &["push", "feat"]),
        ("push", &["push", "feat"]),
        ("land", &["land", "main"]),
        ("fetch", &["pull"]),
        ("refs", &["clone", "sc://studio/game", "new"]),
        ("queue", &["queue"]),
        ("queue-entry", &["queue", "show", "1"]),
        ("queue-log", &["queue", "log"]),
    ];
    for (what, args) in commands {
        refuse(what);
        let said = one(1, args);
        assert!(said.contains("the host says: "), "{args:?}: {said:?}");
    }
    refuse("hello");
    go(1, &["pull"]);
    go(3, &["host", "test", "studio"]);
}

/// Whoever made a commit wrote its message, and hosts and folders pass it on
/// as it is: its id is made of it. So it is cleaned where people read it.
#[test]
fn t411_a_commits_message_is_plain_text_where_people_read_it() {
    let w = World::new();
    let pc = w.computer("ada-pc");
    std::fs::create_dir(pc.home.join("game")).unwrap();
    pc.sc(&["init", "game"]);
    pc.write(".sc-visibility", "public **\n");
    pc.write("a", "a");
    let message = "\u{1b}[2J\u{1b}[31mX\u{202e}\u{200b}\u{9b}1m\n\nforged? é 日本\u{1b}[1A";
    pc.sc(&["commit", "-m", message]);
    let shown = |s: &str| !s.contains(|c: char| c != '\n' && sc::text::is_hidden(c));
    for args in [&["log"][..], &["show", "HEAD"], &["who", "a"]] {
        let said = pc.sc(args);
        assert!(shown(&said) && said.contains("[31mX"), "{args:?}: {said:?}");
    }
    assert!(pc.sc(&["show", "HEAD"]).contains("forged? é 日本"));
    // As data it is what it is.
    let all: Value = serde_json::from_str(&pc.sc(&["log", "--json"])).unwrap();
    assert_eq!(all[0]["commit"]["message"], message);
}
