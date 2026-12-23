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

/// `sc` with no vault and nobody's settings.
fn sc_command(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sc"));
    c.args(args).current_dir(dir).env("SC_PERSON", "sam");
    for k in ["SC_AGENT", "SC_MODEL", "SC_VAULT_DIR", "SC_VAULT_KEY_FILE"] {
        c.env_remove(k);
    }
    c
}

fn sc(dir: &Path, args: &[&str]) -> Output {
    sc_command(dir, args).output().unwrap()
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
    w.put("src/fits.txt", "a line\n".repeat(120_000));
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
    // 1 MiB of patch: 120,000 of these lines are under it.
    let fits = w.json(&["diff", "--json", "--patch", "--path", "src/fits.txt"]);
    let patch = fits["changes"][0]["patch"].as_str().unwrap();
    assert_eq!(patch.lines().count(), 120_003);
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

    // One branch is the same answer, without the others.
    let one = w.json(&["overlap", "--json", "--", "side"]);
    assert_eq!(one.as_array().unwrap(), &[side]);
    for no in ["main", "nowhere"] {
        let o = sc(&w.root, &["overlap", "--json", no]);
        assert_eq!(o.status.code(), Some(2), "{no}");
        let said = String::from_utf8(o.stderr).unwrap();
        assert!(said.contains("no other branch named"), "{said}");
    }
}

/// A file is asked for by the name in the list of changes. What a link of
/// that name leads to by now is another file.
#[cfg(unix)]
#[test]
fn a_file_that_became_a_link_is_asked_for_by_its_name() {
    let w = W::new();
    w.put("src/a.rs", "a\n");
    w.put("src/b.rs", "b\n");
    w.put("src/dir/c.rs", "c\n");
    w.ok(&["commit", "-m", "first"]);
    w.put("src/b.rs", "b2\n");
    fs::remove_file(w.root.join("src/a.rs")).unwrap();
    std::os::unix::fs::symlink("b.rs", w.root.join("src/a.rs")).unwrap();
    fs::remove_dir_all(w.root.join("src/dir")).unwrap();
    std::os::unix::fs::symlink("/", w.root.join("src/dir")).unwrap();
    // Also from inside its folder, and through a link to the repository.
    let inside = w.ok_in(&w.root.join("src"), &["diff", "--json", "--path", "a.rs"]);
    let v: Value = serde_json::from_str(&inside).unwrap();
    assert_eq!(paths(&v), ["src/a.rs"]);
    let other = w._d.path().join("other");
    std::os::unix::fs::symlink(&w.root, &other).unwrap();
    let there = other.join("src/a.rs");
    let one = w.json(&["diff", "--json", "--path", there.to_str().unwrap()]);
    assert_eq!(paths(&one), ["src/a.rs"]);
    for name in ["src/a.rs", "src/b.rs", "src/dir/c.rs"] {
        let one = w.json(&["diff", "--json", "--path", name]);
        assert_eq!(paths(&one), [name]);
        // What stands here now does not change what a commit did.
        let one = w.json(&["show", "--json", "--path", name]);
        assert_eq!(paths(&one), [name]);
    }
}

/// A folder that became a link to its neighbour, with the same file changed
/// in both: the one asked for is the one named, however it is written.
#[cfg(unix)]
#[test]
fn a_folder_that_became_a_link_does_not_change_whose_file_is_named() {
    let w = W::new();
    w.put("src/dir/x.rs", "dir\n");
    w.put("src/real/x.rs", "real\n");
    w.ok(&["commit", "-m", "first"]);
    w.put("src/real/x.rs", "real 2\n");
    fs::remove_dir_all(w.root.join("src/dir")).unwrap();
    std::os::unix::fs::symlink("real", w.root.join("src/dir")).unwrap();
    let other = w._d.path().join("other");
    std::os::unix::fs::symlink(&w.root, &other).unwrap();
    let there = other.join("src/dir/x.rs");
    let names = ["src/dir/x.rs", "src/dir/../dir/x.rs", "src\\dir\\x.rs"];
    for name in names.into_iter().chain(there.to_str()) {
        let one = w.json(&["diff", "--json", "--path", name]);
        assert_eq!(paths(&one), ["src/dir/x.rs"], "{name}");
    }
}

/// A folder that became a link to the repository itself: what was in it is
/// still asked for by its name, not taken for the file at the top.
#[cfg(unix)]
#[test]
fn a_folder_that_became_a_link_to_the_top_keeps_its_files_names() {
    let w = W::new();
    w.put("src/x.rs", "top\n");
    w.put("src/pkg/src/x.rs", "in pkg\n");
    w.ok(&["commit", "-m", "first"]);
    w.put("src/x.rs", "top 2\n");
    fs::remove_dir_all(w.root.join("src/pkg")).unwrap();
    std::os::unix::fs::symlink("..", w.root.join("src/pkg")).unwrap();
    for name in ["src/pkg/src/x.rs", "src/x.rs"] {
        let one = w.json(&["diff", "--json", "--path", name]);
        assert_eq!(paths(&one), [name]);
    }
}

/// Over 2 GiB: said, not read. The file is all hole, so it takes no room.
#[cfg(target_os = "linux")]
#[test]
fn a_file_too_large_to_compare_is_said_so() {
    let w = W::new();
    w.put("src/big.bin", "small\n");
    w.ok(&["commit", "-m", "first"]);
    let f = fs::File::options()
        .write(true)
        .open(w.root.join("src/big.bin"));
    f.unwrap().set_len((1 << 31) + 1).unwrap();
    let v = w.json(&["diff", "--json", "--patch"]);
    assert_eq!(v["changes"][0]["no_patch"], "too-large");
    let text = w.ok(&["diff"]);
    assert_eq!(text, "file too large to compare src/big.bin modified\n");
}

/// A name that is no changed file's is the file it leads to.
#[cfg(unix)]
#[test]
fn a_path_through_links_is_the_file_it_leads_to() {
    let w = W::new();
    w.put("src/a.rs", "a\n");
    w.ok(&["commit", "-m", "first"]);
    w.put("src/a.rs", "a2\n");
    std::os::unix::fs::symlink("src", w.root.join("by-folder")).unwrap();
    std::os::unix::fs::symlink("src/a.rs", w.root.join("by-file")).unwrap();
    let other = w._d.path().join("other");
    std::os::unix::fs::symlink(&w.root, &other).unwrap();
    let there = other.join("src/a.rs");
    let names = ["by-folder/a.rs", "by-file", "src/../src/a.rs"];
    for name in names.into_iter().chain(there.to_str()) {
        let one = w.json(&["show", "--json", "--path", name]);
        assert_eq!(paths(&one), ["src/a.rs"], "{name}");
    }
}

/// The folder's name is only told: one that is not text is no reason to
/// fail.
#[cfg(target_os = "linux")]
#[test]
fn status_as_data_works_in_a_folder_whose_name_is_not_text() {
    use std::os::unix::ffi::OsStrExt;
    let w = W::new();
    let odd = w.root.join(std::ffi::OsStr::from_bytes(b"n\xffx"));
    fs::create_dir(&odd).unwrap();
    w.ok_in(&odd, &["init"]);
    let v: Value = serde_json::from_str(&w.ok_in(&odd, &["status", "--json"])).unwrap();
    assert_eq!(v["branch"], "main");
    assert!(v["root"].as_str().unwrap().contains('n'));
}

#[test]
fn between_two_commits_the_files_here_do_not_count() {
    let w = W::new();
    w.put("src/a.rs", "one\n");
    w.put("src/zero.bin", "a\0b");
    w.ok(&["commit", "-m", "first"]);
    let id = || {
        w.json(&["show", "--json"])["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let first = id();
    w.put("src/a.rs", "two\n");
    w.put("src/zero.bin", "a\0c");
    w.ok(&["commit", "-m", "second"]);
    w.put("src/a.rs", "three\n");
    let v = w.json(&["diff", &first, &id(), "--json", "--patch"]);
    let patch = v["changes"][0]["patch"].as_str().unwrap();
    assert!(patch.contains("-one\n+two\n"), "{patch}");
    // Text but for one NUL is still no text.
    assert_eq!(v["changes"][1]["no_patch"], "binary");
}

/// Private lines come only with the vault. Without it the file is
/// `unreadable`: not empty, and not a word of it.
#[test]
fn private_lines_need_the_vault() {
    let w = W::new();
    let (key, dir) = (w._d.path().join("key"), w._d.path().join("vault"));
    let with = |args: &[&str]| {
        let mut c = sc_command(&w.root, args);
        c.env("SC_VAULT_DIR", &dir).env("SC_VAULT_KEY_FILE", &key);
        let o = c.output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "{args:?}: {err}");
        String::from_utf8(o.stdout).unwrap()
    };
    w.ok(&["key", "new", key.to_str().unwrap()]);
    with(&["vault", "init", "--no-recovery"]);
    w.put("plan.md", "hidden one\n");
    with(&["commit", "-m", "first"]);
    // It came with this commit: there is only a new side to read.
    let args = ["show", "--json", "--patch", "--path", "plan.md"];
    let v: Value = serde_json::from_str(&w.ok(&args)).unwrap();
    assert_eq!(v["changes"][0]["change"], "added");
    assert_eq!(v["changes"][0]["no_patch"], "unreadable");
    w.put("plan.md", "hidden two\n");
    with(&["commit", "-m", "second"]);
    w.put("plan.md", "hidden three\n");
    for what in ["diff", "show"] {
        let args = [what, "--json", "--patch", "--path", "plan.md"];
        let v: Value = serde_json::from_str(&with(&args)).unwrap();
        let patch = v["changes"][0]["patch"].as_str().unwrap();
        assert!(patch.contains("hidden two"), "{patch}");
        let text = w.ok(&args);
        assert!(!text.contains("hidden"), "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["changes"][0]["no_patch"], "unreadable");
    }
}

#[test]
fn conflicts_say_how_each_file_stands_now() {
    let w = W::new();
    w.put("src/a.rs", "base\n");
    w.ok(&["commit", "-m", "base"]);
    w.ok(&["switch", "-c", "side"]);
    w.put("src/a.rs", "theirs\n");
    w.ok(&["commit", "-m", "theirs"]);
    w.ok(&["switch", "main"]);
    w.put("src/a.rs", "ours\n");
    w.ok(&["commit", "-m", "ours"]);
    assert_eq!(sc(&w.root, &["merge", "side"]).status.code(), Some(1));
    let now = || -> Value {
        let o = sc(&w.root, &["conflicts", "--json"]);
        assert_eq!(o.status.code(), Some(1));
        serde_json::from_slice::<Value>(&o.stdout).unwrap()[0].clone()
    };
    // Which commit is being merged: the branch may have others by now.
    let side = w.json(&["branch", "--json"])["branches"]["side"].clone();
    assert!(side.is_string(), "{side}");
    assert_eq!(w.json(&["status", "--json"])["merging_commit"], side);
    let c = now();
    assert_eq!(
        (&c["path"], &c["kind"]),
        (&"src/a.rs".into(), &"text".into())
    );
    assert_eq!((&c["marks"], &c["edited"]), (&true.into(), &false.into()));
    // Half settled: a commit still refuses it, so nothing may say otherwise.
    let left = fs::read_to_string(w.root.join("src/a.rs")).unwrap();
    w.put("src/a.rs", format!("{left}more\n"));
    let c = now();
    assert_eq!((&c["marks"], &c["edited"]), (&true.into(), &true.into()));
    let said = String::from_utf8(sc(&w.root, &["conflicts"]).stdout).unwrap();
    assert!(said.contains("src/a.rs (text)"), "{said}");
    w.put("src/a.rs", "both\n");
    let c = now();
    assert_eq!((&c["marks"], &c["edited"]), (&false.into(), &true.into()));
    let said = String::from_utf8(sc(&w.root, &["conflicts"]).stdout).unwrap();
    assert!(
        said.contains("(text, edited: `sc commit` takes it as it is)"),
        "{said}"
    );
    w.ok(&["commit", "-m", "merged by hand"]);
    assert!(w.json(&["status", "--json"])["merging_commit"].is_null());
}

/// Who deleted a file that the other side changed: taking that side
/// deletes it.
#[test]
fn a_conflict_says_which_side_deleted_the_file() {
    for ours_deletes in [true, false] {
        let w = W::new();
        w.put("src/a.rs", "base\n");
        w.ok(&["commit", "-m", "base"]);
        w.ok(&["switch", "-c", "side"]);
        let side = |deletes: bool, name: &str| {
            match deletes {
                true => fs::remove_file(w.root.join("src/a.rs")).unwrap(),
                false => w.put("src/a.rs", name),
            }
            w.ok(&["commit", "-m", name]);
        };
        side(!ours_deletes, "theirs");
        w.ok(&["switch", "main"]);
        side(ours_deletes, "ours");
        assert_eq!(sc(&w.root, &["merge", "side"]).status.code(), Some(1));
        let o = sc(&w.root, &["conflicts", "--json"]);
        let c = &serde_json::from_slice::<Value>(&o.stdout).unwrap()[0];
        let who = if ours_deletes { "ours" } else { "theirs" };
        assert_eq!(
            (&c["kind"], &c["deleted_by"]),
            (&"delete-vs-change".into(), &who.into())
        );
        w.ok(&["resolve", "src/a.rs", "--take", who]);
        assert!(!w.root.join("src/a.rs").exists(), "{who}");
    }
}
