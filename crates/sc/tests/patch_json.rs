//! The lines of a change as data: `sc diff` and `sc show` with `--json
//! --patch`, for one file or all, as the desktop app reads them.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct W {
    _d: tempfile::TempDir,
    root: PathBuf,
}

fn sc(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(args)
        .current_dir(dir)
        .env("SC_PERSON", "sam")
        .env_remove("SC_AGENT")
        .env_remove("SC_MODEL")
        .env_remove("SC_VAULT_DIR")
        .env_remove("SC_VAULT_KEY_FILE")
        .output()
        .unwrap()
}

impl W {
    fn new() -> W {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("w");
        fs::create_dir(&root).unwrap();
        let w = W { _d: d, root };
        w.ok(&["init"]);
        w.put(".sc-visibility", "public src/**\npublic .sc-visibility\n");
        w
    }
    fn put(&self, p: &str, data: impl AsRef<[u8]>) {
        let f = self.root.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, data).unwrap();
    }
    fn ok(&self, args: &[&str]) -> String {
        self.ok_in(&self.root, args)
    }
    fn ok_in(&self, dir: &Path, args: &[&str]) -> String {
        let o = sc(dir, args);
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "{args:?}: {err}");
        String::from_utf8(o.stdout).unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.ok(args)).unwrap()
    }
}

fn paths(v: &Value) -> Vec<&str> {
    let all = v["changes"].as_array().unwrap();
    all.iter().map(|c| c["path"].as_str().unwrap()).collect()
}

#[test]
fn a_patch_as_data_is_the_text_patch_file_by_file() {
    let w = W::new();
    w.put("src/a.rs", "one\ntwo\n");
    w.put("src/gone.rs", "bye\n");
    w.ok(&["commit", "-m", "first"]);
    w.put("src/a.rs", "one\n2\n");
    w.put("src/new.rs", "hi");
    fs::remove_file(w.root.join("src/gone.rs")).unwrap();

    let check = |all: &Value, text: String| {
        assert_eq!(paths(all), ["src/a.rs", "src/gone.rs", "src/new.rs"]);
        let parts = all["changes"].as_array().unwrap().iter();
        let joined: String = parts.map(|c| c["patch"].as_str().unwrap()).collect();
        assert!(joined.contains("-two\n+2\n"), "{joined}");
        assert_eq!(joined, text);
    };
    check(&w.json(&["diff", "--json", "--patch"]), w.ok(&["diff"]));
    // Without --patch the shape is what it was.
    let plain = w.json(&["diff", "--json"]);
    assert!(plain["changes"][0].get("patch").is_none());

    w.ok(&["commit", "-m", "second"]);
    let shown = w.ok(&["show", "-p"]);
    let text = shown[shown.find("--- a/").unwrap()..].to_string();
    check(&w.json(&["show", "HEAD", "--json", "-p"]), text);
}

#[test]
fn one_file_can_be_asked_for_from_any_folder() {
    let w = W::new();
    for f in ["src/a.rs", "src/b.rs", "src/-x.rs"] {
        w.put(f, "1\n");
    }
    w.ok(&["commit", "-m", "first"]);
    let one = w.json(&["show", "--json", "--patch", "--path", "src/b.rs"]);
    assert_eq!(paths(&one), ["src/b.rs"]);
    for f in ["src/a.rs", "src/b.rs", "src/-x.rs"] {
        w.put(f, "2\n");
    }
    let two = w.json(&["diff", "--json", "--path", "src/b.rs", "--path=src/-x.rs"]);
    assert_eq!(paths(&two), ["src/-x.rs", "src/b.rs"]);
    // Counted from where it was typed, like the other commands.
    let text = w.ok_in(&w.root.join("src"), &["diff", "--path=-x.rs"]);
    assert_eq!(text.matches("+++ ").count(), 1);
    assert!(text.contains("+++ b/src/-x.rs"), "{text}");
    // A file with no change has nothing to show; it is no error.
    assert_eq!(w.ok(&["diff", "--path", "src/none.rs"]), "");
}

#[test]
fn a_file_with_no_lines_says_why() {
    let w = W::new();
    w.put("src/art.png", [0x89, b'P', 0, 1]);
    w.put("src/latin.txt", [b'a', 0xE9, b'\n']);
    w.put("src/long.txt", "a line\n".repeat(200_000));
    let v = w.json(&["diff", "--json", "--patch"]);
    let why = |p: &str| {
        let all = v["changes"].as_array().unwrap();
        let c = all.iter().find(|c| c["path"] == p).unwrap();
        assert!(c.get("patch").is_none(), "{p} has a patch");
        c["no_patch"].as_str().unwrap().to_string()
    };
    assert_eq!(why("src/art.png"), "binary");
    assert_eq!(why("src/latin.txt"), "binary");
    assert_eq!(why("src/long.txt"), "too-long");
    // As text there is no limit on lines.
    let text = w.ok(&["diff", "--path", "src/long.txt"]);
    assert_eq!(text.lines().count(), 200_003);
}

/// A side that could not be read was taken for an empty file, so a one-line
/// edit read as a whole new file.
#[test]
fn a_side_that_cannot_be_read_is_not_an_empty_file() {
    let w = W::new();
    w.put("src/a.rs", "one\ntwo\n");
    w.ok(&["commit", "-m", "first"]);
    let id = w.json(&["show", "--json"])["id"].clone();
    w.put("src/a.rs", "one\n2\n");
    // Break the stored copy of the file, not the commit.
    let mut broke = 0;
    let mut dirs = vec![w.root.join(".sc")];
    while let Some(d) = dirs.pop() {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if fs::read(&p).unwrap().ends_with(b"one\ntwo\n") {
                let mut perm = fs::metadata(&p).unwrap().permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perm.set_readonly(false);
                fs::set_permissions(&p, perm).unwrap();
                fs::write(&p, "junk").unwrap();
                broke += 1;
            }
        }
    }
    assert_eq!(broke, 1, "objects are stored another way now");
    let v = w.json(&["diff", id.as_str().unwrap(), "--json", "--patch"]);
    assert_eq!(v["changes"][0]["no_patch"], "unreadable");
    assert_eq!(w.ok(&["diff"]), "could not read src/a.rs modified\n");
}

#[test]
fn status_says_which_folder_it_is_about() {
    let w = W::new();
    w.put("src/a.rs", "1\n");
    let inner = w.ok_in(&w.root.join("src"), &["status", "--json"]);
    let v: Value = serde_json::from_str(&inner).unwrap();
    let root = PathBuf::from(v["root"].as_str().unwrap());
    assert_eq!(
        fs::canonicalize(root).unwrap(),
        fs::canonicalize(&w.root).unwrap()
    );
}

/// `sc overlap` says where each branch left this one, so what a branch
/// brings can be told from what this one did since.
#[test]
fn a_forecast_says_where_the_branch_began() {
    let w = W::new();
    w.put("src/a.rs", "one\n");
    w.ok(&["commit", "-m", "first"]);
    let first = w.json(&["log", "--json"])[0]["id"].clone();
    w.ok(&["branch", "merged"]);
    w.ok(&["switch", "-c", "side"]);
    w.put("src/b.rs", "side\n");
    w.ok(&["commit", "-m", "side"]);
    w.ok(&["switch", "main"]);
    w.put("src/a.rs", "two\n");
    w.ok(&["commit", "-m", "main went on"]);

    let all = w.json(&["overlap", "--json"]);
    let of = |name: &str| {
        let all = all.as_array().unwrap();
        all.iter().find(|f| f["branch"] == name).unwrap().clone()
    };
    let side = of("side");
    assert_eq!(side["outcome"], "would-merge");
    assert_eq!(side["base"], first);
    let (base, tip) = (side["base"].as_str(), side["tip"].as_str());
    let brings = w.json(&["diff", base.unwrap(), tip.unwrap(), "--json"]);
    assert_eq!(paths(&brings), ["src/b.rs"], "not what main did");
    let merged = of("merged");
    assert_eq!(merged["outcome"], "up-to-date");
    assert_eq!(merged["base"], merged["tip"], "it brings nothing");
}
