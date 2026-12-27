//! Files larger than what a commit keeps in memory (8 MiB): the same rules
//! hold for them as for small ones, and memory does not grow with them.
//! Design: docs/design.md ("Large files"). Edits that race a commit or a
//! checkout are tested in `src/repo/stream.rs`, which can stop between the
//! steps.

use sc::crypto::Key;
use sc::integrity::Finding;
use sc::policy::{Policy, Verdict, check_tree};
use sc::repo::{By, CommitOpts, Repo, RepoError};
use sc::vault::Vault;
use std::fs;
use std::path::{Path, PathBuf};

const MIB: usize = 1 << 20;

struct Env {
    d: tempfile::TempDir,
    root: PathBuf,
    vault: Vault,
    repo: Repo,
}

fn env(policy: &str) -> Env {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("w");
    let repo = Repo::init(&root).unwrap();
    let vault = Vault::init(&d.path().join("v"), &Key::generate().unwrap()).unwrap();
    fs::write(root.join(".sc-visibility"), policy).unwrap();
    Env {
        d,
        root,
        vault,
        repo,
    }
}

fn agent() -> By {
    By {
        person: Some("p".into()),
        agent: Some("a".into()),
        model: None,
    }
}

impl Env {
    fn put(&self, p: &str, data: impl AsRef<[u8]>) {
        let f = self.root.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, data).unwrap();
    }

    fn commit_by(&self, by: By) -> Result<sc::repo::CommitResult, RepoError> {
        let opts = CommitOpts {
            message: "m".into(),
            by,
            ..Default::default()
        };
        self.repo.commit(&opts, Some(&self.vault))
    }

    fn commit(&self) -> String {
        self.commit_by(By::default()).unwrap().id
    }

    fn switch(&self, to: &str) -> Result<(), RepoError> {
        let new = !self.repo.branches().unwrap().contains_key(to);
        self.repo.switch(to, Some(&self.vault), new, &By::default())
    }

    fn stages(&self) -> Vec<PathBuf> {
        stages(&self.root)
    }
}

/// Stages every file under `root` in Git, as people do in a folder that is
/// a Git repository too, and asks `sc guard`, which Git's hook runs.
fn guard(root: &Path) -> (Option<i32>, String) {
    let run = |program: &str, args: &[&str]| {
        let out = std::process::Command::new(program)
            .args(args)
            .current_dir(root)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        (out.status.code(), said)
    };
    for args in [&["init", "-q"][..], &["add", "-A"]] {
        let (code, said) = run("git", args);
        assert_eq!(code, Some(0), "git {args:?}: {said}");
    }
    run(env!("CARGO_BIN_EXE_sc"), &["guard"])
}

/// A new folder is staged whole beside its place, so a private file in it no
/// longer has the path its rule names. What a killed command leaves of it is
/// not "safe to commit" to Git, which would keep it in plaintext (T145).
#[test]
fn guard_refuses_a_private_folder_a_killed_checkout_left() {
    let e = env("public **\nprivate secret/**\n");
    fs::remove_dir_all(e.root.join(".sc")).unwrap();
    e.put("secret/plan.txt", "the plan");
    let (code, said) = guard(&e.root);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("WARN   secret/plan.txt"), "{said}");
    // The names `Staging::name` gives, at the root and deeper.
    let mut was = e.root.join("secret");
    e.put("sub/x.txt", "x");
    for to in [
        ".sc-stage~0-0123456789abcdef-0",
        "sub/.sc-stage~0-0123456789abcdef-12",
    ] {
        fs::rename(&was, e.root.join(to)).unwrap();
        was = e.root.join(to);
        let (code, said) = guard(&e.root);
        assert_eq!(code, Some(1), "{said}");
        assert!(said.contains(&format!("BLOCK  {to}/plan.txt")), "{said}");
    }
}

/// `sc check` says nothing of what is in a file that is never stored, so it
/// does not read one: this one, all holes, has 64 GiB.
#[cfg(target_os = "linux")]
#[test]
fn check_does_not_read_a_file_that_is_never_stored() {
    let e = env("public **\nnever *.img\n");
    let image = fs::File::create(e.root.join("vm.img")).unwrap();
    image.set_len(64 << 30).unwrap();
    let mut check = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .arg("check")
        .current_dir(&e.root)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // It takes milliseconds; reading 64 GiB takes minutes on any machine.
    for _ in 0..600 {
        if let Some(status) = check.try_wait().unwrap() {
            assert!(status.success());
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    check.kill().unwrap();
    check.wait().unwrap();
    panic!("sc check reads the image");
}

fn stages(root: &Path) -> Vec<PathBuf> {
    fs::read_dir(root.join(".sc/local"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("stage-")
        })
        .collect()
}

/// Bytes that do not repeat, so no chunk or object is stored twice.
fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

/// Every file under the root but `.sc`, with its contents' hash.
fn tree(root: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                if p.file_name().unwrap() != ".sc" {
                    dirs.push(p);
                }
            } else {
                let hash = blake3::hash(&fs::read(&p).unwrap()).to_hex().to_string();
                out.push((p, hash));
            }
        }
    }
    out.sort();
    out
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// A damaged object, public or private, stops a switch before any working
/// file changes, whichever of the files it is, and leaves no stage behind.
#[test]
fn a_damaged_large_object_leaves_the_tree_untouched() {
    for damaged in ["b.bin", "secret/b.bin"] {
        let e = env("public **\nprivate secret/**\n");
        for (i, f) in ["a.bin", "b.bin", "c.txt", "secret/b.bin", "secret/c.txt"]
            .iter()
            .enumerate()
        {
            e.put(f, noise(i as u64, 40));
        }
        e.commit();
        e.switch("side").unwrap();
        let before = files(&e.d.path().join("v/objects"));
        for (i, f) in ["a.bin", "b.bin", "c.txt", "secret/b.bin", "secret/c.txt"]
            .iter()
            .enumerate()
        {
            let n = if f.ends_with(".bin") { 3 * MIB + 5 } else { 50 };
            e.put(f, noise(10 + i as u64, n));
        }
        e.commit();
        let id = e.repo.head().unwrap().unwrap();
        let key = e.repo.snapshot(&id, Some(&e.vault)).unwrap()[damaged]
            .key
            .clone();
        e.switch("main").unwrap();
        let was = tree(&e.root);
        // One bit near the end: everything before it has been written to the
        // stage by the time it is noticed.
        let target = if damaged.starts_with("secret") {
            files(&e.d.path().join("v/objects"))
                .into_iter()
                .filter(|p| !before.contains(p))
                .max_by_key(|p| fs::metadata(p).unwrap().len())
                .unwrap()
        } else {
            e.root.join(".sc/objects").join(&key[..2]).join(&key[2..])
        };
        let mut data = fs::read(&target).unwrap();
        let at = data.len() - 9;
        data[at] ^= 1;
        fs::write(&target, &data).unwrap();
        let err = e.switch("side").unwrap_err();
        assert!(
            matches!(err, RepoError::Corrupt(_) | RepoError::Vault(_)),
            "{damaged}: {err}"
        );
        assert_eq!(tree(&e.root), was, "{damaged}");
        assert_eq!(e.repo.current_branch().unwrap(), "main");
        assert_eq!(e.stages(), Vec::<PathBuf>::new());
        data[at] ^= 1;
        fs::write(&target, &data).unwrap();
        e.switch("side").unwrap();
        assert_eq!(e.repo.status().unwrap(), vec![]);
    }
}

/// `sc merge --abort` goes through the same stage: with a damaged object it
/// puts nothing back rather than some files.
#[test]
fn a_merge_abort_with_a_damaged_object_changes_nothing() {
    let e = env("public **\n");
    e.put("a.txt", "base\n");
    e.put("big.bin", noise(1, 2 * MIB));
    e.commit();
    e.switch("side").unwrap();
    e.put("a.txt", "side\n");
    e.commit();
    e.switch("main").unwrap();
    e.put("a.txt", "main\n");
    e.commit();
    let v = Some(&e.vault);
    let m = e.repo.merge("side", &By::default(), v).unwrap();
    assert_eq!(m.outcome, "conflicts");
    e.put("big.bin", "typed over");
    let was = tree(&e.root);
    let id = e.repo.head().unwrap().unwrap();
    let key = e.repo.snapshot(&id, v).unwrap()["big.bin"].key.clone();
    let object = e.root.join(".sc/objects").join(&key[..2]).join(&key[2..]);
    let good = fs::read(&object).unwrap();
    fs::write(&object, &good[..good.len() - 1]).unwrap();
    assert!(e.repo.merge_abort(v).is_err());
    assert_eq!(tree(&e.root), was);
    assert_eq!(e.repo.merging().as_deref(), Some("side"));
    fs::write(&object, &good).unwrap();
    e.repo.merge_abort(v).unwrap();
    assert_eq!(e.repo.status().unwrap(), vec![]);
    assert_eq!(fs::read_to_string(e.root.join("a.txt")).unwrap(), "main\n");
}

fn secret() -> String {
    format!("{}{}", "AKIA", "QZ7WX2PLM4TR8VNB")
}

/// A secret anywhere in a large public file blocks the commit: past 8 MiB,
/// across the edge of a block of the scan, in a line with no end, and in a
/// binary file. Files over 8 MiB used to be let through for a person to
/// look at.
#[test]
fn a_secret_anywhere_in_a_large_file_is_blocked() {
    let line = "nothing to see on this line\n";
    let lines = line.repeat(9 * MIB / line.len());
    let secret = secret();
    let at_the_end = format!("{lines}key {secret}\n");
    let mut one_line = " ".repeat(10 * MIB);
    // The scan of a line without an end cuts it every 960 KiB.
    let edge = 9 * (960 << 10);
    one_line.replace_range(edge - 9..edge - 9 + secret.len(), &secret);
    let mut binary = noise(3, 9 * MIB);
    binary[..4].copy_from_slice(&[0, 1, 2, 3]);
    binary.extend_from_slice(format!("\n{secret}\n").as_bytes());
    for (name, data) in [
        ("end.txt", at_the_end.as_bytes()),
        ("line.json", one_line.as_bytes()),
        ("mesh.bin", &binary),
    ] {
        let e = env("public **\n");
        e.put(name, data);
        let pol = Policy::load(&e.root).unwrap();
        let r = check_tree(&e.root, &pol).unwrap();
        let f = r.iter().find(|r| r.path == name).unwrap();
        assert_eq!(f.verdict, Verdict::Block, "{name}");
        if name == "end.txt" {
            let n = lines.lines().count() + 1;
            assert_eq!((f.findings[0].line, f.findings[0].column), (n, 5));
        }
        match e.commit_by(By::default()).unwrap_err() {
            RepoError::Blocked(p) => assert_eq!(p, [name]),
            err => panic!("{name}: {err}"),
        }
        // As a private file it is encrypted, and may hold one.
        fs::write(e.root.join(".sc-visibility"), "private **\n").unwrap();
        e.commit();
    }
}

/// A large clean text file no longer needs a person to look at it; a binary
/// one still does.
#[test]
fn a_large_text_file_is_fully_scanned() {
    let e = env("public **\n");
    e.put("notes.txt", "a quiet line\n".repeat(9 * MIB / 13));
    e.put("mesh.bin", vec![0u8; 9 * MIB]);
    let r = e.commit_by(By::default()).unwrap();
    assert_eq!(r.review, ["mesh.bin"]);
    assert!(e.repo.leaks().unwrap().is_empty());
}

/// In a file over 8 MiB a tab next to the `=` or `:` hides an assigned
/// secret (a tab once counted as garbage). `"password":\t"..."` is what
/// cJSON_Print writes.
#[test]
fn a_tab_does_not_hide_a_secret_in_a_large_file() {
    let value = "k9#Fq2!zLp0@xW7v";
    let pad = "nothing to see on this line\n".repeat(9 * MIB / 28);
    let mut missed = vec![];
    for line in [
        format!("password = \"{value}\"\n"),
        format!("\"password\":\t\"{value}\"\n"),
        format!("API_KEY\t= {value}\n"),
        format!("db_password\t:=\t{value}\n"),
    ] {
        for (size, pad) in [("small", ""), ("large", &pad)] {
            let e = env("public **\n");
            e.put("dump.json", format!("{pad}{line}"));
            if e.commit_by(By::default()).is_ok() {
                missed.push(format!("{size}: {line:?}"));
            }
        }
    }
    assert!(missed.is_empty(), "stored in the clear: {missed:#?}");
}

/// The same for a value or key with one byte that is not UTF-8
/// (Latin-1 or Windows-1252 text) before its 12th character.
#[test]
fn latin1_does_not_hide_a_secret_in_a_large_file() {
    let pad = "nothing to see on this line\n".repeat(9 * MIB / 28);
    let e = env("public **\n");
    // In parts: this repository scans itself.
    let line = [b"pass", &b"word = \"Gr\xFCn-k9#Fq2!zLp0@xW7v\"\n"[..]].concat();
    e.put("s.ini", &line);
    assert!(e.commit_by(By::default()).is_err(), "small is blocked");
    e.put("s.ini", [pad.as_bytes(), &line].concat());
    assert!(e.commit_by(By::default()).is_err(), "large is stored");
}

/// `sc leaks` reads large files in history to the end too.
#[test]
fn leaks_reads_large_files_in_history() {
    let e = env("private **\n");
    let line = "nothing to see on this line\n";
    let secrets = format!("{}\n", secret()).repeat(1002);
    let data = format!("{}{secrets}", line.repeat(9 * MIB / line.len()));
    e.put("log.txt", &data);
    e.commit();
    assert!(
        e.repo.leaks().unwrap().is_empty(),
        "private files are not public"
    );
    // An older `sc` stored such a file as public.
    let object = [b"sc-blob\n", data.as_bytes()].concat();
    let id = sc::repo::blob_id(data.as_bytes());
    let dir = e.root.join(".sc/objects").join(&id[..2]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(&id[2..]), object).unwrap();
    let framed = |kind: &str, body: &str| {
        let full = format!("sc-{kind}\n{body}");
        let id = blake3::hash(full.as_bytes()).to_hex().to_string();
        let dir = e.root.join(".sc/objects").join(&id[..2]);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(&id[2..]), full).unwrap();
        id
    };
    let tree = framed("tree", &format!(r#"{{"files":{{"log.txt":"{id}"}}}}"#));
    let commit = framed(
        "commit",
        &format!(r#"{{"format":3,"parents":[],"tree":"{tree}","message":"m","by":{{}},"time":1}}"#),
    );
    let refs = e.root.join(".sc/refs.json");
    let text = fs::read_to_string(&refs).unwrap();
    let head = e.repo.head().unwrap().unwrap();
    fs::write(&refs, text.replace(&head, &commit)).unwrap();
    let leaks = e.repo.leaks().unwrap();
    assert_eq!(leaks.len(), 1);
    assert_eq!(leaks[0].path, "log.txt");
    assert_eq!(leaks[0].findings[0].kind, "aws-access-key");
    // The first thousand are named, the rest counted.
    assert_eq!((leaks[0].findings.len(), leaks[0].more), (1000, 2));
}

/// Padding a file does not hide it from the test-integrity judge: past what
/// is kept in memory it is read and judged as before; past what the judge
/// reads at all (32 MiB), or made binary, it is refused.
#[test]
fn a_padded_test_file_is_still_judged() {
    let test = |body: &str, pad: usize| {
        let pad = "// padding padding padding padding\n".repeat(pad / 35);
        format!("#[test]\nfn adds() {{\n    {body}\n}}\n{pad}")
    };
    let (full, gutted) = ("assert_eq!(add(1, 1), 2);", "add(1, 1);");
    let rules = |r: Result<sc::repo::CommitResult, RepoError>| -> Vec<(String, String)> {
        match r {
            Err(RepoError::Integrity(f)) => {
                f.into_iter().map(|f: Finding| (f.path, f.rule)).collect()
            }
            Err(e) => panic!("{e}"),
            Ok(_) => vec![],
        }
    };
    let judged = &|policy: &str, path: &str, pad: usize| {
        let e = env(policy);
        e.put(path, test(full, 0));
        e.commit();
        e.put(path, test(gutted, pad));
        let found = rules(e.commit_by(agent()));
        let want = if pad > 32 * MIB {
            "test-unreadable"
        } else {
            "assertions-removed"
        };
        assert!(
            found.contains(&(path.into(), want.into())),
            "{policy:?} {path} +{pad}: {found:?}"
        );
        // Honest work in a large file still goes through.
        if pad == 9 * MIB {
            e.put(path, test(full, pad));
            assert_eq!(rules(e.commit_by(agent())), []);
            e.put(path, format!("{}\0", test(full, pad)));
            let found = rules(e.commit_by(agent()));
            assert!(
                found.contains(&(path.into(), "test-unreadable".into())),
                "{found:?}"
            );
        }
    };
    // Test code by its name, and a source file with a test in it. Side by side:
    // each in a folder of its own.
    std::thread::scope(|s| {
        for (policy, path) in [
            ("public **\n", "tests/add.rs"),
            ("private **\npublic .sc-*\n", "src/add.rs"),
        ] {
            for pad in [0, 9 * MIB, 33 * MIB] {
                s.spawn(move || judged(policy, path, pad));
            }
        }
    });
}

/// A deleted test counts as moved only when its exact bytes are elsewhere.
/// Contents are compared by hash, not held: also when one side is public and
/// the other private, and never when a byte differs.
#[test]
fn a_moved_test_is_known_by_its_contents() {
    let body = "#[test]\nfn adds() { assert_eq!(add(1, 1), 2); }\n// end\n";
    for (to, change, moved) in [
        ("tests/b_test.rs", "", true),
        ("hidden/b_test.rs", "", true),
        ("tests/b_test.rs", " ", false),
        ("hidden/b_test.rs", " ", false),
    ] {
        let e = env("public **\nprivate hidden/**\n");
        e.put("tests/a_test.rs", body);
        e.commit();
        fs::remove_file(e.root.join("tests/a_test.rs")).unwrap();
        // Same length, one byte different.
        let text = if change.is_empty() {
            body.to_string()
        } else {
            format!("{}{change}", &body[..body.len() - 1])
        };
        e.put(to, text);
        let r = e.commit_by(agent());
        match (moved, r) {
            (true, Ok(_)) => {}
            (false, Err(RepoError::Integrity(f))) => {
                assert!(f.iter().any(|f| f.rule == "test-deleted"), "{f:?}");
            }
            (_, r) => panic!("{to} {change:?}: {r:?}"),
        }
    }
}

/// A conflict's markers left in a file too large to keep are still found.
#[test]
fn conflict_markers_in_a_large_file_are_found() {
    let e = env("public **\n");
    let pad = "a line of padding that stays\n".repeat(9 * MIB / 29);
    e.put("a.txt", format!("base\n{pad}"));
    e.commit();
    e.switch("side").unwrap();
    e.put("a.txt", format!("side\n{pad}"));
    e.commit();
    e.switch("main").unwrap();
    e.put("a.txt", format!("main\n{pad}"));
    e.commit();
    let m = e
        .repo
        .merge("side", &By::default(), Some(&e.vault))
        .unwrap();
    assert_eq!(m.outcome, "conflicts");
    let err = e.commit_by(By::default()).unwrap_err().to_string();
    assert!(err.contains("conflict markers"), "{err}");
    e.put("a.txt", format!("both\n{pad}"));
    e.commit();
}

/// Large binary files changed on both sides are a conflict, found without
/// reading them as text, and either side can be taken whole.
#[test]
fn large_binaries_changed_on_both_sides_conflict() {
    let e = env("public **\n");
    let (base, main, side) = (noise(1, 9 * MIB), noise(2, 9 * MIB), noise(3, 9 * MIB));
    e.put("mesh.bin", base);
    e.commit();
    e.switch("side").unwrap();
    e.put("mesh.bin", &side);
    e.commit();
    e.switch("main").unwrap();
    e.put("mesh.bin", &main);
    e.commit();
    let v = Some(&e.vault);
    let m = e.repo.merge("side", &By::default(), v).unwrap();
    assert_eq!(m.details[0].kind, "binary");
    assert!(fs::read(e.root.join("mesh.bin")).unwrap() == main);
    let left = e
        .repo
        .resolve_conflict("mesh.bin", sc::merge::Take::Theirs, v)
        .unwrap();
    assert_eq!(left, 0);
    assert!(fs::read(e.root.join("mesh.bin")).unwrap() == side);
    e.commit();
}

/// Making a large private file public by copying it needs a person, as for a
/// small one.
#[test]
fn a_large_private_file_copied_to_a_public_path_is_an_exposure() {
    let e = env("public **\nprivate secret/**\n");
    let plan = "the plan, line by line\n".repeat(9 * MIB / 23);
    e.put("secret/plan.txt", &plan);
    e.commit();
    e.put("notes.txt", &plan);
    match e.commit_by(By::default()).unwrap_err() {
        RepoError::Exposure(p) => assert_eq!(p, ["notes.txt"]),
        err => panic!("{err}"),
    }
}

/// A large private file goes in, across a push and a clone, and back out,
/// and none of its text is anywhere outside the working tree.
#[test]
fn a_large_private_file_round_trips_encrypted() {
    let e = env("public **\nprivate secret/**\n");
    e.put("a.txt", "one");
    e.commit();
    e.switch("side").unwrap();
    let words = "nobody may read this in the store. ";
    // Read twice and whole vault chunks long; and kept, and not.
    for (name, n) in [("whole", 9 * MIB), ("odd", MIB + 77)] {
        let text: String = words.chars().cycle().take(n).collect();
        e.put(&format!("secret/{name}.txt"), text);
    }
    e.commit();
    let want = tree(&e.root);
    let remote = e.d.path().join("remote");
    let bare = Repo::init_bare(&remote, Some(e.repo.id())).unwrap();
    let key = Key::generate().unwrap();
    let theirs = Vault::init(&e.d.path().join("rv"), &key).unwrap();
    let by = By::default();
    let v = Some(&e.vault);
    for b in ["main", "side"] {
        e.repo.push(&remote, b, &by, v, Some(&theirs)).unwrap();
    }
    e.switch("main").unwrap();
    assert!(!e.root.join("secret/odd.txt").exists());
    e.switch("side").unwrap();
    assert_eq!(tree(&e.root), want);
    let clear = regex::bytes::Regex::new("nobody may read").unwrap();
    assert!(clear.is_match(&fs::read(e.root.join("secret/odd.txt")).unwrap()));
    for dir in [
        e.root.join(".sc"),
        bare.root().join(".sc"),
        e.d.path().join("v"),
        e.d.path().join("rv"),
    ] {
        for f in files(&dir) {
            let data = fs::read(&f).unwrap();
            assert!(!clear.is_match(&data), "plaintext in {}", f.display());
        }
    }
    let mine = Vault::init(&e.d.path().join("cv"), &Key::generate().unwrap()).unwrap();
    let (c, _) = Repo::clone_from(
        &remote,
        &e.d.path().join("clone"),
        &by,
        Some(&mine),
        Some(&theirs),
    )
    .unwrap();
    c.switch("side", Some(&mine), false, &by).unwrap();
    let names = |t: Vec<(PathBuf, String)>, root: &Path| -> Vec<(PathBuf, String)> {
        t.into_iter()
            .map(|(p, h)| (p.strip_prefix(root).unwrap().to_path_buf(), h))
            .collect()
    };
    assert_eq!(names(tree(c.root()), c.root()), names(want, &e.root));
    assert!(e.vault.verify().unwrap().is_empty());
}

/// A file on one branch that is a folder on the other cannot be switched
/// over yet; the refusal comes before anything is written.
#[test]
fn a_file_that_is_a_folder_elsewhere_is_refused_untouched() {
    for (here, there) in [("a", "a/b"), ("a/b", "a")] {
        let e = env("public **\n");
        e.put("0.txt", "one");
        e.put(here, "x");
        e.commit();
        e.switch("side").unwrap();
        let top = e.root.join("a");
        if top.is_dir() {
            fs::remove_dir_all(top).unwrap();
        } else {
            fs::remove_file(top).unwrap();
        }
        e.put("0.txt", "two");
        e.put("new/c.txt", "two");
        e.put(there, "y");
        e.commit();
        let was = tree(&e.root);
        let err = e.switch("main").unwrap_err().to_string();
        assert!(err.contains("a folder on the other"), "{err}");
        assert_eq!(tree(&e.root), was);
        assert_eq!(e.repo.status().unwrap(), vec![]);
        assert_eq!(e.stages(), Vec::<PathBuf>::new());
    }
}

/// A file someone made read-only is replaced by a switch like any other.
#[test]
fn a_read_only_file_is_replaced() {
    let e = env("public **\n");
    e.put("a.txt", "one");
    e.commit();
    e.switch("side").unwrap();
    e.put("a.txt", "two");
    e.commit();
    let p = e.root.join("a.txt");
    let mut perm = fs::metadata(&p).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&p, perm).unwrap();
    e.switch("main").unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "one");
}

/// Runs the real `sc` under limits a shell can set.
#[cfg(target_os = "linux")]
mod limited {
    use super::*;
    use std::process::{Command, Output};

    /// `setup` is shell text run before `sc`.
    fn sc(dir: &Path, setup: &str, args: &[&str]) -> Output {
        Command::new("sh")
            .arg("-c")
            .arg(format!("{setup}\nexec \"$0\" \"$@\""))
            .arg(env!("CARGO_BIN_EXE_sc"))
            .args(args)
            .current_dir(dir)
            .env_remove("SC_AGENT")
            .env("SC_PERSON", "p")
            // One heap: each thread's own would reserve address space that
            // the limit below counts and nothing uses.
            .env("MALLOC_ARENA_MAX", "1")
            .output()
            .unwrap()
    }

    fn two_branches() -> Env {
        let e = env("public **\n");
        for i in 0..6 {
            e.put(&format!("f{i}.bin"), noise(i, 100));
        }
        e.commit();
        e.switch("side").unwrap();
        for i in 0..6 {
            e.put(&format!("f{i}.bin"), noise(20 + i, 3 * MIB));
        }
        e.commit();
        e.switch("main").unwrap();
        e
    }

    /// The disk fills up while a switch is staging (here: a limit on how far
    /// a file can be written): every working file stays, and so does no
    /// stage.
    #[test]
    fn a_full_disk_while_staging_leaves_the_tree_untouched() {
        let e = two_branches();
        let was = tree(&e.root);
        let out = sc(&e.root, "trap '' XFSZ; ulimit -f 2048", &["switch", "side"]);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(tree(&e.root), was);
        assert_eq!(e.repo.current_branch().unwrap(), "main");
        assert_eq!(e.stages(), Vec::<PathBuf>::new());
        assert!(sc(&e.root, "", &["switch", "side"]).status.success());
        assert_eq!(e.repo.status().unwrap(), vec![]);
    }

    /// The same moment, but `sc` is killed: the tree is untouched, and the
    /// next command that takes the lock clears what was staged.
    #[test]
    fn a_crash_while_staging_is_cleared_by_the_next_command() {
        let e = two_branches();
        let was = tree(&e.root);
        let out = sc(&e.root, "ulimit -f 2048", &["switch", "side"]);
        assert_eq!(out.status.code(), None, "not killed: {out:?}");
        // Beside the working files are what it staged, which no command of
        // `sc` sees, and nothing else.
        let (staged, rest): (Vec<_>, Vec<_>) = tree(&e.root).into_iter().partition(|(p, _)| {
            let name = p.file_name().unwrap().to_string_lossy();
            name.starts_with(".sc-stage~0-")
        });
        assert!(!staged.is_empty());
        assert_eq!(rest, was);
        assert_eq!(e.repo.status().unwrap(), vec![]);
        assert_eq!(e.stages().len(), 1);
        // Git does see it, so the hook that guards Git refuses it.
        let (code, said) = guard(&e.root);
        assert_eq!(code, Some(1), "{said}");
        let name = staged[0].0.file_name().unwrap().to_string_lossy();
        assert!(said.contains(&format!("BLOCK  {name}")), "{said}");
        fs::remove_dir_all(e.root.join(".git")).unwrap();
        assert!(sc(&e.root, "", &["branch", "other"]).status.success());
        assert_eq!(e.stages(), Vec::<PathBuf>::new());
        assert_eq!(tree(&e.root), was);
        e.switch("side").unwrap();
        assert_eq!(e.repo.status().unwrap(), vec![]);
    }

    /// Memory does not grow with a file: `sc` gets less address space than
    /// the file has bytes, and still commits, switches, clones, pushes and
    /// checks it. (Private files that large are slow in a debug build; they
    /// take the same path, and docs/design.md "Speed" has their peak.)
    #[test]
    fn a_file_larger_than_memory_is_handled() {
        const FILE: usize = 400 * MIB;
        // In KiB: threads' stacks, the program itself and its buffers.
        let limit = "ulimit -v 300000";
        let e = env("public **\n");
        e.put("a.txt", "one");
        e.commit();
        let run = |dir: &Path, args: &[&str]| {
            let out = sc(dir, limit, args);
            assert!(out.status.success(), "{args:?}: {out:?}");
        };
        run(&e.root, &["switch", "-c", "side"]);
        let block = noise(5, 4 * MIB);
        {
            use std::io::Write;
            let mut f = fs::File::create(e.root.join("big.bin")).unwrap();
            for _ in 0..FILE / block.len() {
                f.write_all(&block).unwrap();
            }
        }
        run(&e.root, &["commit", "-m", "big"]);
        // The limit is real: a command that has to hold the file fails.
        let cat = sc(&e.root, limit, &["cat", "side", "big.bin"]);
        assert!(!cat.status.success() && cat.stdout.is_empty());
        run(&e.root, &["switch", "main"]);
        assert!(!e.root.join("big.bin").exists());
        run(&e.root, &["switch", "side"]);
        run(&e.root, &["fsck"]);
        let clone = e.d.path().join("clone");
        run(
            e.d.path(),
            &["clone", e.root.to_str().unwrap(), clone.to_str().unwrap()],
        );
        assert_eq!(tree(&clone).len(), tree(&e.root).len());
        assert_eq!(
            fs::metadata(clone.join("big.bin")).unwrap().len(),
            FILE as u64
        );
    }

    /// A public file over 2 GiB, which no `sc` before this could store.
    /// Ignored: it writes about 9 GB. Run by hand:
    /// `cargo test --release --test large_files -- --ignored`
    #[test]
    #[ignore = "writes about 9 GB"]
    fn a_public_file_over_2_gib_round_trips() {
        const LEN: u64 = (1 << 31) + 12_345;
        let e = env("public **\n");
        e.put("a.txt", "one");
        e.commit();
        e.switch("side").unwrap();
        let f = fs::File::create(e.root.join("big.bin")).unwrap();
        f.set_len(LEN).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&f, b"the end", LEN - 7).unwrap();
        drop(f);
        let id = e.commit();
        let err = e.repo.read_file(&id, "big.bin", None).unwrap_err();
        assert!(matches!(err, RepoError::TooLarge(..)), "{err}");
        e.switch("main").unwrap();
        let remote = e.d.path().join("remote");
        Repo::init_bare(&remote, Some(e.repo.id())).unwrap();
        let by = By::default();
        for b in ["main", "side"] {
            e.repo.push(&remote, b, &by, None, None).unwrap();
        }
        let to = e.d.path().join("clone");
        let (c, _) = Repo::clone_from(&remote, &to, &by, None, None).unwrap();
        c.switch("side", None, false, &by).unwrap();
        let f = fs::File::open(to.join("big.bin")).unwrap();
        assert_eq!(f.metadata().unwrap().len(), LEN);
        let mut end = [1u8; 9];
        std::os::unix::fs::FileExt::read_exact_at(&f, &mut end, LEN - 9).unwrap();
        assert_eq!(&end, b"\0\0the end");
        assert!(c.fsck().unwrap().is_empty());
        assert_eq!(c.status().unwrap(), vec![]);
    }

    /// Millions of findings in one file do not grow memory either: the first
    /// are kept and the rest counted, in every report, and a secret after
    /// all of them still blocks.
    #[test]
    fn a_log_of_addresses_is_scanned_in_flat_memory() {
        let e = env("public **\n");
        let lines = 60 * MIB / 8;
        let log = "9.1.2.3\n".repeat(lines);
        e.put("access.log", &log);
        let limit = "ulimit -v 300000";
        let out = sc(&e.root, limit, &["commit", "-m", "log"]);
        assert!(out.status.success(), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("access.log"));
        let text = |out: Output| String::from_utf8(out.stdout).unwrap();
        let more = format!("and {} more", lines - 1000);
        let html = e.d.path().join("r.html");
        let check = text(sc(
            &e.root,
            limit,
            &["check", "--html", html.to_str().unwrap()],
        ));
        assert_eq!(check.matches("ipv4-address at ").count(), 1000);
        assert_eq!(check.matches(&more).count(), 1, "{more}");
        let html = fs::read_to_string(html).unwrap();
        assert_eq!(html.matches("ipv4-address at line").count(), 1000);
        assert_eq!(html.matches(&more).count(), 1);
        let json = text(sc(&e.root, limit, &["check", "--json"]));
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        let files = json["files"].as_array().unwrap();
        let file = files.iter().find(|f| f["path"] == "access.log").unwrap();
        assert_eq!(file["more"], lines - 1000);

        e.put("access.log", format!("{log}{}\n", secret()));
        let out = sc(&e.root, limit, &["commit", "-m", "log"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let check = text(sc(&e.root, limit, &["check"]));
        assert!(check.contains(&format!("aws-access-key at {}:1", lines + 1)));
    }
}
