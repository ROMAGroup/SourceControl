//! A stand-in for GitHub: real Git repositories served over Git's own HTTP
//! protocol, plus the few API answers a test needs, on `common::Net`.

use super::{Answer, Asked, Net};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

pub const HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "evil.example.com",
];

/// Not a real token's shape, so the scanner has nothing to say about it.
pub const TOKEN: &str = "stand-in-sign-in-for-tests-only";

#[derive(Default)]
pub struct Extra {
    /// Answers for `host/path`, before anything else.
    pub answers: BTreeMap<String, Answer>,
    /// The answer to git when it asks for commits and files.
    pub fetch: Option<Answer>,
}

pub struct Hub {
    pub net: Net,
    pub root: PathBuf,
    pub extra: Arc<Mutex<Extra>>,
}

/// `git` with a fixed identity and none of the machine's settings.
pub fn git(dir: &Path, args: &[&str]) -> String {
    let mut c = Command::new("git");
    super::clean(&mut c);
    let o = c
        .current_dir(dir)
        .args([
            "-c",
            "user.name=Ann",
            "-c",
            "user.email=ann@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.symlinks=true",
            // Nobody waits for tidying in a repository of a few commits.
            "-c",
            "maintenance.auto=false",
        ])
        .args(args)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

pub fn put(dir: &Path, files: &[(&str, &[u8])]) {
    for (p, d) in files {
        let p = dir.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, d).unwrap();
    }
}

fn authorized(a: &Asked) -> bool {
    let h = a.headers.get("authorization").map_or("", String::as_str);
    // Basic is base64 of `x-access-token:<TOKEN>`.
    h == format!("Bearer {TOKEN}")
        || h == "Basic eC1hY2Nlc3MtdG9rZW46c3RhbmQtaW4tc2lnbi1pbi1mb3ItdGVzdHMtb25seQ=="
}

fn smart_http(root: &Path, a: &Asked) -> Answer {
    let (path, query) = a.path.split_once('?').unwrap_or((&a.path, ""));
    let (repo, what) = if let Some(r) = path.strip_suffix("/info/refs") {
        (r, "refs")
    } else if let Some(r) = path.strip_suffix("/git-upload-pack") {
        (r, "pack")
    } else {
        return Answer::new(404, "text/plain", "no");
    };
    let dir = root.join(repo.trim_matches('/'));
    if !dir.is_dir() || (dir.join("PRIVATE").exists() && !authorized(a)) {
        return Answer::new(401, "text/plain", "sign in")
            .with("www-authenticate", "Basic realm=\"GitHub\"");
    }
    let mut c = Command::new("git");
    super::clean(&mut c);
    c.args([
        "-c",
        "uploadpack.allowFilter=true",
        "-c",
        "uploadpack.allowAnySHA1InWant=true",
    ])
    .args(["upload-pack", "--stateless-rpc"]);
    if let Some(p) = a.headers.get("git-protocol") {
        c.env("GIT_PROTOCOL", p);
    }
    let mut out = Vec::new();
    if what == "refs" {
        assert_eq!(query, "service=git-upload-pack");
        c.arg("--advertise-refs");
        out.extend(b"001e# service=git-upload-pack\n0000");
    }
    let mut child = c
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut to = child.stdin.take().unwrap();
    let body = a.body.clone();
    let feed = std::thread::spawn(move || {
        let _ = to.write_all(&body);
    });
    let o = child.wait_with_output().unwrap();
    let _ = feed.join();
    out.extend(o.stdout);
    let kind = if what == "refs" {
        "advertisement"
    } else {
        "result"
    };
    Answer::new(200, &format!("application/x-git-upload-pack-{kind}"), out)
}

/// GitHub is only read from (docs/outside.md). Whether a request reads: a
/// fetch, a question about large files, or a sign-in.
fn reads(a: &Asked) -> bool {
    let path = a.path.split('?').next().unwrap_or("");
    let body = || serde_json::from_slice::<serde_json::Value>(&a.body).unwrap_or_default();
    match a.method.as_str() {
        "GET" | "HEAD" => !a.path.contains("git-receive-pack"),
        "POST" if path.ends_with("/info/lfs/objects/batch") => body()["operation"] == "download",
        "POST" => path.ends_with("/git-upload-pack") || path.starts_with("/login/"),
        _ => false,
    }
}

/// Every test that uses it checks that nothing was sent to GitHub.
impl Drop for Hub {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        for a in self.net.asked() {
            assert!(
                !a.host.contains("github") || reads(&a),
                "not a read: {} {}{}",
                a.method,
                a.host,
                a.path
            );
        }
    }
}

impl Hub {
    /// Git's copy of a public repository that `sc` keeps for later pulls.
    pub fn kept(&self) -> Option<PathBuf> {
        let all = std::fs::read_dir(self.net.home().join("kept")).ok()?;
        let mut all = all.flatten().map(|e| e.path());
        all.find(|p| p.extension().is_some_and(|x| x == "git"))
    }

    pub fn start() -> Hub {
        let extra: Arc<Mutex<Extra>> = Arc::default();
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("repos");
        std::fs::create_dir_all(&root).unwrap();
        let (r, e) = (root.clone(), extra.clone());
        let keep = Arc::new(base);
        let net = Net::start(HOSTS, move |a| {
            let _ = &keep; // the folder lives as long as the server
            let key = format!("{}{}", a.host, a.path);
            if let Some(x) = e.lock().unwrap().answers.get(&key) {
                return x.clone();
            }
            let fetch = a.body.windows(13).any(|w| w == b"command=fetch");
            if let (true, Some(x)) = (fetch, &e.lock().unwrap().fetch) {
                return x.clone();
            }
            match a.host.as_str() {
                "github.com" => smart_http(&r, a),
                "api.github.com" if a.path == "/user" => {
                    if authorized(a) {
                        Answer::json(json!({"login": "ann"}))
                    } else {
                        Answer::new(401, "application/json", r#"{"message":"Bad credentials"}"#)
                    }
                }
                _ => Answer::new(404, "application/json", r#"{"message":"Not Found"}"#),
            }
        });
        Hub { net, root, extra }
    }

    /// Makes a vault; the settings that open it.
    #[allow(dead_code)] // only some test files use it
    pub fn vault(&self) -> Vec<(String, PathBuf)> {
        let top = self.net.dir.path();
        let key = top.join("vault.key");
        super::ok(self.net.sc(top).args(["key", "new"]).arg(&key));
        let v = vec![
            ("SC_VAULT_DIR".to_string(), top.join("vault")),
            ("SC_VAULT_KEY_FILE".to_string(), key),
        ];
        super::ok(
            self.net
                .sc(top)
                .envs(v.clone())
                .args(["vault", "init", "--no-recovery"]),
        );
        v
    }

    pub fn answer(&self, at: &str, a: Answer) {
        self.extra.lock().unwrap().answers.insert(at.into(), a);
    }

    /// A working clone to commit in; `publish` sends it.
    pub fn repo(&self, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let w = self.net.dir.path().join("work").join(name);
        std::fs::create_dir_all(&w).unwrap();
        git(&w, &["init", "-q", "--template="]);
        put(&w, files);
        self.commit(name, "first");
        w
    }

    pub fn commit(&self, name: &str, msg: &str) -> String {
        let w = self.net.dir.path().join("work").join(name);
        git(&w, &["add", "-A", "-f"]);
        git(&w, &["commit", "-q", "--allow-empty", "-m", msg]);
        self.publish(name);
        git(&w, &["rev-parse", "HEAD"])
    }

    pub fn publish(&self, name: &str) {
        let w = self.net.dir.path().join("work").join(name);
        let bare = self.root.join(name);
        if !bare.exists() {
            std::fs::create_dir_all(&bare).unwrap();
            git(&bare, &["init", "-q", "--bare", "--template="]);
            git(&bare, &["config", "receive.autogc", "false"]);
        }
        git(
            &w,
            &[
                "push",
                "-q",
                "--force",
                bare.to_str().unwrap(),
                "refs/heads/*:refs/heads/*",
                "refs/tags/*:refs/tags/*",
            ],
        );
    }

    pub fn make_private(&self, name: &str) {
        std::fs::write(self.root.join(name).join("PRIVATE"), "").unwrap();
    }

    /// An empty SourceControl repository whose files are public.
    pub fn sc_repo(&self, name: &str) -> PathBuf {
        let d = self.net.dir.path().join(name);
        std::fs::create_dir_all(&d).unwrap();
        super::ok(self.net.sc(&d).arg("init"));
        std::fs::write(d.join(".sc-visibility"), "public **\n").unwrap();
        d
    }
}
