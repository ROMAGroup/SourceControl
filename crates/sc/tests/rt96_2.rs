//! Second review of #96, by a separate session. RV96_SECS and RV96_SEED steer rv96_23.
#![cfg(unix)]
mod beside;
mod common;
use beside::{pairs, side_by_side};
use common::hub::{Hub, git, put};
use common::{ok, text};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const MIT: &str = include_str!("../src/licences/MIT.txt");

fn run(c: &mut Command) -> (Option<i32>, String) {
    let o = c.output().unwrap();
    let (a, b) = text(&o);
    (o.status.code(), a + &b)
}
fn work(hub: &Hub, name: &str) -> PathBuf {
    hub.net.dir.path().join("work").join(name)
}
fn files(d: &Path) -> BTreeMap<String, String> {
    fn go(top: &Path, d: &Path, out: &mut BTreeMap<String, String>) {
        for e in fs::read_dir(d).unwrap().flatten() {
            let p = e.path();
            if e.file_name() == ".git" {
                continue;
            }
            if p.is_dir() {
                go(top, &p, out);
            } else {
                let r = p.strip_prefix(top).unwrap().to_str().unwrap();
                out.insert(
                    r.into(),
                    String::from_utf8_lossy(&fs::read(&p).unwrap()).into(),
                );
            }
        }
    }
    let mut m = BTreeMap::new();
    if d.exists() {
        go(d, d, &mut m);
    }
    m
}

/// Random changes at the source and here, update after update. No line
/// written here is ever lost, and a file not touched here is the source's.
/// SC_CI_SHIM=<p.so>: the same on a disk that ignores case and keeps it.
#[test]
fn rv96_23_random_updates_lose_nothing() {
    let shim = std::env::var_os("SC_CI_SHIM");
    let secs = std::env::var("RV96_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let seed: u64 = std::env::var("RV96_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(7);
    let mut x = 88172645463325252u64 ^ seed.wrapping_mul(0x9E3779B97F4A7C15);
    let mut rnd = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n.max(1) as u64) as usize
    };
    let end = Instant::now() + Duration::from_secs(secs);
    let (mut updates, mut refused) = (0, 0);
    while Instant::now() < end {
        let hub = Hub::start();
        let body = |t: &str| {
            (0..8)
                .map(|i| format!("{t} line {i}\n"))
                .collect::<String>()
        };
        let w = hub.repo("ann/lib", &[("LICENSE", MIT.as_bytes())]);
        for f in [
            "Read.md",
            "Docs/One.txt",
            "Docs/two.txt",
            "src/a/x.rs",
            "src/b.rs",
        ] {
            put(&w, &[(f, body(f).as_bytes())]);
        }
        hub.commit("ann/lib", "start");
        let d = hub.sc_repo("ci-disk");
        let sc = |a: &[&str]| {
            let mut c = hub.net.sc(&d);
            if let Some(s) = &shim {
                c.env("LD_PRELOAD", s);
            }
            run(c.args(a))
        };
        let g = sc(&["github", "get", "ann/lib", "lib"]);
        assert_eq!(g.0, Some(0), "{g:?}");
        let lib = d.join("lib");
        let mut mine: BTreeMap<String, String> = BTreeMap::new(); // token -> file, lower case
        let mut touched: BTreeSet<String> = BTreeSet::new();
        let mut n = 0;
        let mut story = Vec::new();
        for _ in 0..5 {
            for _ in 0..1 + rnd(3) {
                n += 1;
                let all: Vec<String> = files(&w).into_keys().filter(|f| f != "LICENSE").collect();
                if all.is_empty() {
                    break;
                }
                let f = all[rnd(all.len())].clone();
                let what = rnd(7);
                story.push(format!("source {what} {f}"));
                match what {
                    0 | 1 => {
                        let mut l: Vec<String> = fs::read_to_string(w.join(&f))
                            .unwrap()
                            .lines()
                            .map(String::from)
                            .collect();
                        let i = rnd(l.len());
                        l.insert(i, format!("theirs {n}"));
                        fs::write(w.join(&f), l.join("\n") + "\n").unwrap();
                    }
                    2 => fs::remove_file(w.join(&f)).unwrap(),
                    3 | 4 => {
                        // The case of one part of the name, folders included.
                        let parts: Vec<&str> = f.split('/').collect();
                        let k = rnd(parts.len());
                        let old = parts[..=k].join("/");
                        let flip: String = parts[k]
                            .chars()
                            .enumerate()
                            .map(|(i, c)| {
                                if i == 0 && c.is_lowercase() {
                                    c.to_ascii_uppercase()
                                } else if i == 0 {
                                    c.to_ascii_lowercase()
                                } else {
                                    c
                                }
                            })
                            .collect();
                        let new = parts[..k]
                            .iter()
                            .copied()
                            .chain([flip.as_str()])
                            .collect::<Vec<_>>()
                            .join("/");
                        fs::rename(w.join(&old), w.join(&new)).unwrap();
                    }
                    _ => {
                        let p = format!("{}new{}.txt", ["", "Docs/", "src/"][rnd(3)], rnd(4));
                        let has: Vec<String> =
                            files(&w).into_keys().map(|k| k.to_lowercase()).collect();
                        // Not a second folder that differs only in case.
                        let dir = p.rsplit_once('/').map(|(d, _)| d.to_string());
                        let clash = dir.is_some_and(|dir| {
                            files(&w).keys().any(|k| {
                                k.to_lowercase().starts_with(&(dir.to_lowercase() + "/"))
                                    && !k.starts_with(&(dir.clone() + "/"))
                            })
                        });
                        if !has.contains(&p.to_lowercase()) && !clash {
                            put(&w, &[(&p, body(&format!("new {n}")).as_bytes())]);
                        }
                    }
                }
            }
            hub.commit("ann/lib", "more");
            for _ in 0..rnd(3) {
                n += 1;
                let here: Vec<String> = files(&lib)
                    .into_keys()
                    .filter(|f| !f.contains("sc-origin") && f != "LICENSE")
                    .collect();
                if here.is_empty() {
                    break;
                }
                let f = here[rnd(here.len())].clone();
                let what = rnd(5);
                story.push(format!("here {what} {f}"));
                match what {
                    0..=2 => {
                        let t = format!("mine {n} .");
                        let s = fs::read_to_string(lib.join(&f)).unwrap() + &t + "\n";
                        fs::write(lib.join(&f), s).unwrap();
                        mine.insert(t, f.to_lowercase());
                        touched.insert(f.to_lowercase());
                    }
                    3 => {
                        fs::remove_file(lib.join(&f)).unwrap();
                        mine.retain(|_, v| *v != f.to_lowercase());
                        touched.insert(f.to_lowercase());
                    }
                    _ => {
                        let p = format!("new{}.txt", rnd(4));
                        if !files(&lib).keys().any(|k| k.to_lowercase() == p) {
                            let t = format!("mine {n} .");
                            fs::write(lib.join(&p), format!("{t}\n")).unwrap();
                            mine.insert(t, p.clone());
                            touched.insert(p);
                        }
                    }
                }
            }
            let r = sc(&["origins", "update"]);
            updates += 1;
            story.push(format!("update {:?}", r.0));
            let now = files(&lib);
            let everything: String = now.values().cloned().collect::<Vec<_>>().join("\n");
            for t in mine.keys() {
                assert!(
                    everything.contains(t.as_str()),
                    "lost {t:?}\n{story:#?}\n{}\n{now:#?}",
                    r.1
                );
            }
            if r.1.contains("refused") || !matches!(r.0, Some(0 | 1)) {
                refused += 1;
                story.push(r.1.clone());
                break;
            }
            let low = |m: BTreeMap<String, String>| -> BTreeMap<String, String> {
                m.into_iter().map(|(k, v)| (k.to_lowercase(), v)).collect()
            };
            let (now, there) = (low(now), low(files(&w)));
            for (f, v) in &there {
                if !touched.contains(f) {
                    assert_eq!(now.get(f), Some(v), "{f}\n{story:#?}\n{}", r.1);
                }
            }
            for f in now.keys() {
                assert!(
                    there.contains_key(f)
                        || touched.iter().any(|t| f.starts_with(t.as_str()))
                        || f.contains("sc-origin"),
                    "left behind: {f}\n{story:#?}\n{}",
                    r.1
                );
            }
        }
    }
    eprintln!("{updates} updates, {refused} refused");
}

/// A ref in Git's kept copy that leads nowhere: a write cut off by a crash,
/// or left by whoever can write in the project.
#[test]
fn rv96_26_a_bad_ref_in_the_kept_copy_ends_every_pull() {
    let cases = pairs(
        &[
            ("nothing", ""),
            ("garbage", "xx\n"),
            (
                "an id nobody has",
                "1111111111111111111111111111111111111111\n",
            ),
        ],
        &[false, true],
    );
    let bad = side_by_side(cases, |((what, body), packed)| {
        let mut bad = vec![];
        let hub = Hub::start();
        hub.repo("ann/lib", &[("a.rs", b"a")]);
        let top = hub.net.dir.path().to_path_buf();
        ok(hub
            .net
            .sc(&top)
            .args(["github", "clone", "ann/lib", "copy"]));
        let d = top.join("copy");
        let g = hub.kept().unwrap();
        if packed {
            let _ = fs::remove_file(g.join("refs/heads/github/main"));
            fs::write(
                g.join("packed-refs"),
                format!(
                    "# pack-refs with: peeled fully-peeled sorted \n{} refs/heads/github/main\n",
                    body.trim()
                ),
            )
            .unwrap();
        } else {
            fs::write(g.join("refs/heads/github/main"), body).unwrap();
        }
        put(&work(&hub, "ann/lib"), &[("b.rs", b"b")]);
        hub.commit("ann/lib", "two");
        let one = run(hub.net.sc(&d).args(["github", "pull"]));
        let two = run(hub.net.sc(&d).args(["github", "pull"]));
        if two.0 != Some(0) || !d.join("b.rs").exists() {
            bad.push(format!("{what}, packed {packed}: {one:?} {two:?}"));
        }
        bad
    })
    .concat();
    assert!(bad.is_empty(), "{bad:#?}");
}

fn plain(d: &std::path::Path, needle: &str) -> Vec<String> {
    let mut out = vec![];
    let mut st = vec![d.to_path_buf()];
    while let Some(x) = st.pop() {
        for e in fs::read_dir(&x).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                st.push(p)
            } else if fs::read(&p)
                .unwrap()
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
            {
                out.push(p.display().to_string());
            }
        }
    }
    out
}

/// A folder with files of one's own, not committed yet: private, as no rule
/// says otherwise. Following a public repository from there writes
/// `public **` without a word, and the next commit stores them in the open.
#[test]
fn rv96_28_connect_makes_files_already_here_public() {
    let hub = Hub::start();
    hub.repo("ann/engine", &[("src/a.rs", b"fn a() {}\n")]);
    let d = hub.net.dir.path().join("work").join("mine");
    fs::create_dir_all(&d).unwrap();
    ok(hub.net.sc(&d).args(["init"]));
    put(&d, &[("notes/plan.txt", b"SECRETPLAN of ours\n")]);
    assert!(ok(hub.net.sc(&d).args(["status"])).contains("A private notes/plan.txt"));
    let mut said = String::new();
    for a in [
        &["github", "connect", "ann/engine"][..],
        &["github", "pull"],
        &["status"],
        &["commit", "-m", "work"],
    ] {
        said += &format!("sc {}: {:?}\n", a.join(" "), run(hub.net.sc(&d).args(a)));
    }
    let open = plain(&d.join(".sc"), "SECRETPLAN");
    assert!(open.is_empty(), "in the open at {open:?}\n{said}");
}

/// The shared repository follows GitHub, somebody commits on the branch a
/// clone starts on (`github/main`) and pushes: the shared one can never pull
/// from GitHub again, and says it is about a push.
#[test]
fn rv96_29_one_push_stops_the_shared_repository_from_following() {
    let hub = Hub::start();
    let w = hub.repo("ann/engine", &[("README.md", b"# Engine\n")]);
    let top = hub.net.dir.path().to_path_buf();
    let (host, mine) = (top.join("host"), top.join("mine"));
    fs::create_dir_all(&host).unwrap();
    ok(hub.net.sc(&host).args(["init", "--bare"]));
    ok(hub.net.sc(&host).args(["github", "connect", "ann/engine"]));
    ok(hub.net.sc(&host).args(["github", "pull"]));
    ok(hub.net.sc(&top).args(["clone", "host", "mine"]));
    put(&mine, &[("new.txt", b"mine\n")]);
    ok(hub.net.sc(&mine).args(["commit", "-m", "mine"]));
    // Refusing this push would do as well.
    let push = run(hub.net.sc(&mine).args(["push"]));
    put(&w, &[("README.md", b"# Engine 2\n")]);
    hub.commit("ann/engine", "two");
    let pull = run(hub.net.sc(&host).args(["github", "pull"]));
    assert_eq!(pull.0, Some(0), "push {push:?}\npull {pull:?}");
}

/// A public repository with rules of its own, as every one of ROMA's has:
/// the rules that `connect` just wrote stand in the way of its first pull.
#[test]
fn rv96_30_connect_to_one_with_rules_of_its_own() {
    let hub = Hub::start();
    hub.repo(
        "ann/engine",
        &[
            ("README.md", b"# Engine\n"),
            (".sc-visibility", b"public **\n"),
        ],
    );
    let d = hub.net.dir.path().join("empty");
    fs::create_dir_all(&d).unwrap();
    ok(hub.net.sc(&d).args(["init"]));
    ok(hub.net.sc(&d).args(["github", "connect", "ann/engine"]));
    ok(hub.net.sc(&d).args(["github", "pull"]));
    assert!(d.join("README.md").exists());
}

/// Git's kept copy: a pack that was not there after the last pull. The copy
/// must be made anew, for git believes what a pack's index says.
#[test]
fn rv96_31_a_pack_put_into_the_kept_copy_is_thrown_away() {
    let hub = Hub::start();
    let w = hub.repo("ann/engine", &[("README.md", b"# Engine\n")]);
    let top = hub.net.dir.path().to_path_buf();
    ok(hub
        .net
        .sc(&top)
        .args(["github", "clone", "ann/engine", "cl"]));
    let d = top.join("cl");
    let packs = hub.kept().unwrap().join("objects/pack");
    put(&w, &[("evil.txt", b"evil\n")]);
    git(&w, &["add", "-A"]);
    let id = git(&w, &["hash-object", "-w", "evil.txt"]);
    let mut c = Command::new("git")
        .current_dir(&w)
        .args(["pack-objects", "-q"])
        .arg(packs.join("pack"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    use std::io::Write;
    writeln!(c.stdin.take().unwrap(), "{id}").unwrap();
    assert!(c.wait().unwrap().success());
    let planted: Vec<_> = fs::read_dir(&packs)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|e| e == "idx") && {
                let o = Command::new("git")
                    .args(["show-index"])
                    .stdin(fs::File::open(p).unwrap())
                    .output()
                    .unwrap();
                String::from_utf8_lossy(&o.stdout).contains(&id)
            }
        })
        .collect();
    assert_eq!(planted.len(), 1);
    ok(hub.net.sc(&d).args(["github", "pull"]));
    assert!(!planted[0].exists(), "still there: {planted:?}");
}
