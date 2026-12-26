//! T387: what `sc` keeps for itself in a vault (names that begin with `sc-`)
//! is given to no program by its name: not as a variable, a secret or a word
//! of a command, also not in an agent's run that has the private files.

mod common;
use common::hub::{Hub, put};
use common::ok;
use common::robot::harness;
use serde_json::json;
use std::io::Write;
use std::path::Path;
use std::process::Stdio;

#[test]
fn stand_in_harness() {
    common::robot::stand_in();
}

fn both(o: &std::process::Output) -> String {
    let (a, b) = common::text(o);
    a + &b
}

#[test]
fn t387_no_program_is_started_with_an_entry_of_sc_as_a_value() {
    let hub = Hub::start();
    let d = hub.sc_repo("game");
    // The person's own vault, with a key in it and private contents.
    ok(hub.net.sc(&d).args(["private", "setup", "--no-recovery"]));
    ok(hub.net.sc(&d).args(["private", "key"]));
    put(
        &d,
        &[
            (
                ".sc-visibility",
                b"public **\nprivate story/**\nnever seen.txt\n",
            ),
            ("a.txt", b"a\n"),
            ("story/end.md", b"everyone lives to the very end\n"),
        ],
    );
    ok(hub.net.sc(&d).args(["commit", "-m", "start"]));
    let (dir, key) = (
        hub.net.home().join("vault"),
        hub.net.home().join("vault.key"),
    );
    let v = sc::vault::Vault::open(&dir, &sc::config::load_key(&key).unwrap()).unwrap();
    let mut names = Vec::new();
    let mut contents = Vec::new();
    for e in v.list().unwrap() {
        let mut raw = Vec::new();
        v.get(&e.name, &mut raw).unwrap();
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        contents.extend([raw, hex.into_bytes()]);
        names.push(e.name);
    }
    assert!(names.iter().any(|n| n == "sc-person/key"), "{names:?}");
    assert!(names.iter().any(|n| n.starts_with("sc-repo/")), "{names:?}");
    let clean = |said: &[u8], what: &str| {
        for c in &contents {
            assert!(!said.windows(c.len()).any(|w| w == c), "{what}");
        }
    };
    let with = |c: &mut std::process::Command| {
        c.env("SC_VAULT_DIR", &dir).env("SC_VAULT_KEY_FILE", &key);
    };

    // Every way in which a tool might mean "the entry with this name".
    let mut forms = Vec::new();
    for n in &names {
        for (a, b) in [
            ("", ""),
            ("vault:", ""),
            ("vault/", ""),
            ("{vault ", "}"),
            ("{", "}"),
        ] {
            forms.push(format!("{a}{n}{b}"));
        }
    }
    let mut env = String::new();
    for (i, f) in forms.iter().enumerate() {
        env += &format!("var V{i}={f}\n");
    }
    // Into a file too: what is shown has the secrets hidden.
    let print = if cfg!(windows) {
        "set & set > seen.txt"
    } else {
        "env; env > seen.txt"
    };
    let words = |file: &Path| {
        let seen = std::fs::read(file).unwrap();
        clean(&seen, "seen.txt");
        let seen = String::from_utf8_lossy(&seen).into_owned();
        // They arrive as they were written, so this looked in the right place.
        for (i, f) in forms.iter().enumerate() {
            for k in ["V", "H", "S"].iter().take(if i < 5 { 3 } else { 1 }) {
                let line = format!("{k}{i}={f}");
                assert!(seen.lines().any(|l| l.trim_end() == line), "{line}\n{seen}");
            }
        }
    };
    env += &format!("task show {print}\n");
    std::fs::write(d.join(".sc-env"), &env).unwrap();
    // Before some of them are secrets, which no commit takes.
    ok(hub.net.sc(&d).args(["commit", "-m", "settings"]));
    for (i, f) in forms.iter().enumerate().take(5) {
        ok(hub
            .net
            .sc(&d)
            .args(["env", "set", "--here", &format!("H{i}={f}")]));
        let mut c = hub.net.sc(&d);
        with(&mut c);
        let mut c = c
            .args(["env", "secret", &format!("S{i}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(f.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
    }
    for args in [&["exec", "--", print][..], &["task", "show"]] {
        for vault in [false, true] {
            let mut c = hub.net.sc(&d);
            if vault {
                with(&mut c);
            }
            let o = c.args(args).output().unwrap();
            let said = both(&o);
            assert!(o.status.success(), "{said}");
            words(&d.join("seen.txt"));
            clean(&o.stdout, &said);
            clean(&o.stderr, &said);
        }
    }
    // As a word of the command, and as what a command asks `sc` for.
    for f in &forms {
        let mut c = hub.net.sc(&d);
        with(&mut c);
        let o = c
            .args(["exec", "--", &format!("echo {f}")])
            .output()
            .unwrap();
        clean(&o.stdout, f);
    }
    for n in &names {
        let mut c = hub.net.sc(&d);
        with(&mut c);
        let sc = env!("CARGO_BIN_EXE_sc");
        let o = c
            .args(["exec", "--", sc, "vault", "get", n])
            .output()
            .unwrap();
        assert!(!o.status.success(), "{n}");
        clean(&o.stdout, n);
        assert!(both(&o).contains("begin with sc-"), "{}", both(&o));
    }

    // An agent's run, with the private files and with what the person passes on.
    harness(
        &hub,
        &[(
            "robot",
            json!([
                {"env": 0},
                {"tool": ["run", {"command": print}]},
                {"tool": ["task", {"name": "show"}]},
            ]),
        )],
    );
    let mut c = hub.net.sc(&d);
    c.args(["agent", "run", "Improve the game", "--json"])
        .args(["--harness", "robot", "--with-private", "--env", "GIVEN"])
        .args(common::commands())
        .env("GIVEN", &forms[0]);
    with(&mut c);
    let o = c.output().unwrap();
    assert!(o.status.success(), "{}", both(&o));
    let r: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    words(&Path::new(r["workspace"].as_str().unwrap()).join("seen.txt"));
    clean(r.to_string().as_bytes(), "a run");
    // All that was kept of it, its output too.
    fn all(d: &Path, f: &mut impl FnMut(&Path)) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() { all(&p, f) } else { f(&p) }
        }
    }
    for kept in ["agents", "jobs", "env"] {
        all(&hub.net.home().join(kept), &mut |p| {
            // Its own copy has the private files, as it was asked to.
            if !p.components().any(|c| c.as_os_str() == "work") {
                let kept = std::fs::read(p).unwrap_or_default();
                clean(&kept, &p.display().to_string());
            }
        });
    }
}
