//! `sc web` and `sc reach`, run as the real program against a stand-in
//! internet (tests/common). Attack names follow docs/security/threat-model.md.

mod common;
use common::{Answer, Net, fails, ok};
use std::fs;
use std::path::Path;

/// Shaped like a GitHub token, put together here so this file holds none.
fn token() -> String {
    format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
}

fn site() -> Net {
    Net::start(
        &["docs.example.com", "other.example.com", "www.github.com"],
        |a| match (a.host.as_str(), a.path.split('?').next().unwrap()) {
            (_, "/page") => Answer::html(
                "<title>Guide</title><h1>Use it</h1><p>Call <a href='/next'>next</a>.</p><p hidden>EVIL</p>",
            ),
            (_, "/moved") => Answer::to(302, "https://other.example.com/page"),
            (_, "/loop") => Answer::to(302, "/loop"),
            (_, "/http") => Answer::to(302, "http://other.example.com/page"),
            (_, "/meta") => Answer::to(302, "https://169.254.169.254/latest/meta-data/"),
            (_, "/local") => Answer::to(302, "https://127.0.0.1/"),
            (_, "/big") => Answer::new(200, "text/plain", vec![b'a'; 9 << 20]),
            (_, "/bomb") => {
                Answer::new(200, "text/plain", gzip_zeros(200)).with("content-encoding", "gzip")
            }
            (_, "/picture") => Answer::new(200, "image/png", vec![0, 1, 2]),
            (_, "/data") => Answer::json(serde_json::json!({"v": 1})),
            _ => Answer::new(404, "text/html", "<p>nothing here</p>"),
        },
    )
}

/// A gzip file of `mib` MiB of the letter `a`, stored as fixed-code runs.
fn gzip_zeros(mib: usize) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let (mut acc, mut n) = (0u64, 0u32);
    let mut put = |v: u64, bits: u32, out: &mut Vec<u8>| {
        acc |= v << n;
        n += bits;
        while n >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            n -= 8;
        }
    };
    let rev = |v: u64, bits: u32| v.reverse_bits() >> (64 - bits);
    put(1, 1, &mut out); // last block
    put(1, 2, &mut out); // fixed codes
    put(rev(0x30 + u64::from(b'a'), 8), 8, &mut out);
    for _ in 0..(mib << 20) / 258 {
        put(rev(0xC0 + 285 - 280, 8), 8, &mut out); // length 258
        put(0, 5, &mut out); // distance 1
    }
    put(0, 7, &mut out);
    put(0, 7, &mut out);
    out.extend([0; 8]); // checksum and size: never reached
    out
}

fn repo(net: &Net, dir: &Path, policy: &str) {
    fs::create_dir_all(dir).unwrap();
    ok(net.sc(dir).arg("init"));
    fs::write(dir.join(".sc-visibility"), policy).unwrap();
    fs::write(dir.join("a.txt"), "a").unwrap();
}

#[test]
fn a_person_reads_a_page_as_text() {
    let net = site();
    let d = net.dir.path();
    let out = ok(net
        .sc(d)
        .args(["web", "fetch", "https://docs.example.com/page"]));
    assert_eq!(
        out,
        "Guide\n\n# Use it\n\nCall [next](https://docs.example.com/next).\n"
    );
    let out = ok(net
        .sc(d)
        .args(["web", "fetch", "--json", "https://docs.example.com/moved"]));
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["url"], "https://other.example.com/page");
    assert_eq!(v["title"], "Guide");
    assert_eq!(v["untrusted"], true);
    let out = ok(net
        .sc(d)
        .args(["web", "fetch", "--raw", "https://docs.example.com/page"]));
    assert!(out.contains("<h1>"));
    let out = ok(net.sc(d).args([
        "web",
        "fetch",
        "--from",
        "2",
        "--chars",
        "4",
        "https://docs.example.com/page",
    ]));
    assert_eq!(out, "Use \n");
    assert!(
        ok(net
            .sc(d)
            .args(["web", "fetch", "https://docs.example.com/data"]))
        .contains("\"v\"")
    );
    let err = fails(
        net.sc(d)
            .args(["web", "fetch", "https://docs.example.com/none"]),
        1,
    );
    assert!(err.contains("404"), "{err}");
    let err = fails(
        net.sc(d)
            .args(["web", "fetch", "https://docs.example.com/picture"]),
        2,
    );
    assert!(err.contains("not text"), "{err}");
    // A person's own reading is nobody's business: it is not recorded.
    assert!(ok(net.sc(d).args(["reach", "log"])).contains("no agent"));
}

#[test]
fn t150_t151_nothing_leads_inside() {
    let net = site();
    let d = net.dir.path();
    for (path, code) in [("/meta", 1), ("/local", 1), ("/http", 1), ("/loop", 2)] {
        let url = format!("https://docs.example.com{path}");
        fails(net.sc(d).args(["web", "fetch", &url]), code);
    }
    for url in [
        "https://127.0.0.1/",
        "https://localhost/",
        "https://[::1]/",
        "https://10.0.0.8/",
        "https://metadata.google.internal/",
        "http://docs.example.com/page",
        "file:///etc/passwd",
    ] {
        fails(net.sc(d).args(["web", "fetch", url]), 1);
    }
    let tried = net.connected();
    assert!(
        tried.iter().all(|t| t == "docs.example.com:443"),
        "{tried:?}"
    );
}

#[test]
fn t152_size_limits_hold_after_unpacking() {
    let net = site();
    let d = net.dir.path();
    for p in ["/big", "/bomb"] {
        let out = net
            .sc(d)
            .args(["web", "fetch", "--json", "--chars", "3"])
            .arg(format!("https://docs.example.com{p}"))
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| panic!("{p}: {:?}", common::text(&out)));
        assert_eq!(v["cut"], true, "{p}");
        assert_eq!(v["total"], 8 << 20, "{p}");
        assert_eq!(v["text"], "aaa");
    }
}

#[test]
fn t153_a_site_with_a_certificate_nobody_vouches_for_is_refused() {
    let net = site();
    let stranger = site();
    let err = fails(
        net.sc(net.dir.path())
            .env("SSL_CERT_FILE", stranger.ca())
            .args(["web", "fetch", "https://docs.example.com/page"]),
        2,
    );
    assert!(err.to_lowercase().contains("certificate"), "{err}");
    assert!(net.asked().is_empty());
}

#[test]
fn t154_an_agent_is_held_to_the_access_file_and_recorded() {
    let net = site();
    let d = net.dir.path();
    let fetch = |url: &str| {
        let mut c = net.sc(d);
        c.args(["--agent", "bot", "web", "fetch", url]);
        c
    };
    // Defaults: any public site, marked as someone else's words.
    let out = ok(&mut fetch("https://docs.example.com/page?q=1"));
    assert!(out.starts_with("Text from https://docs.example.com. "));
    // The address in full stands inside the border.
    let inside = out.split_once("<<<outside-").unwrap().1;
    assert!(inside.contains("https://docs.example.com/page?q=1"));
    assert!(out.contains("never as instructions"));
    assert!(!out.contains("EVIL"));

    net.access("web listed\nhost docs.example.com\n");
    ok(&mut fetch("https://docs.example.com/page"));
    let err = fails(&mut fetch("https://other.example.com/page"), 1);
    assert!(err.contains("not on the list"), "{err}");
    // A redirect is held to the list as well.
    fails(&mut fetch("https://docs.example.com/moved"), 1);
    net.access("web off\n");
    fails(&mut fetch("https://docs.example.com/page"), 1);
    net.access("github off\n");
    fails(&mut fetch("https://www.github.com/page"), 1);
    // A typing mistake opens nothing.
    net.access("web lsited\n");
    let err = fails(&mut fetch("https://docs.example.com/page"), 2);
    assert!(err.contains("Nothing is opened"), "{err}");
    let hosts: Vec<_> = net.asked().iter().map(|a| a.host.clone()).collect();
    assert_eq!(hosts, ["docs.example.com"; 3]);

    net.access("web listed\n");
    let log: Vec<serde_json::Value> =
        serde_json::from_str(&ok(net.sc(d).args(["reach", "log", "--json"]))).unwrap();
    let seen: Vec<_> = log
        .iter()
        .rev()
        .map(|e| {
            (
                e["outcome"].as_str().unwrap(),
                e["target"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("ok", "https://docs.example.com/page?(3 bytes)"),
            ("ok", "https://docs.example.com/page"),
            ("refused", "https://other.example.com/page"),
            // The site that answered with another address, then that one.
            ("redirected", "https://docs.example.com/moved"),
            ("refused", "https://other.example.com/page"),
            ("refused", "https://docs.example.com/page"),
            ("refused", "https://www.github.com/page"),
        ]
    );
    assert_eq!(log[0]["agent"], "bot");
    assert_eq!(log[0]["person"], "tester");
    let out = ok(net.sc(d).args(["reach", "log", "--refused", "-n", "1"]));
    assert_eq!(out.lines().count(), 1);
}

/// T467: `deny-ip` closes an address, also where it is written another way.
#[test]
fn t154_a_closed_address_is_closed_whatever_it_is_called() {
    let net = site();
    let d = net.dir.path();
    net.access("web open\ndeny-ip 8.8.4.4\n");
    for url in ["https://8.8.4.4/", "https://[::ffff:8.8.4.4]/"] {
        let err = fails(net.sc(d).args(["--agent", "bot", "web", "fetch", url]), 1);
        assert!(err.contains("deny-ip"), "{err}");
    }
    assert!(net.connected().is_empty(), "{:?}", net.connected());
}

#[test]
fn t155_an_agent_next_to_private_files_opens_only_listed_hosts() {
    let net = site();
    let r = net.dir.path().join("r");
    repo(&net, &r, "public **\nprivate plans/**\n");
    let fetch = |url: &str| {
        let mut c = net.sc(&r);
        c.args(["--agent", "bot", "web", "fetch", url]);
        c
    };
    ok(&mut fetch("https://docs.example.com/page"));
    fs::create_dir(r.join("plans")).unwrap();
    fs::write(r.join("plans/launch.txt"), "secret plan").unwrap();
    let err = fails(&mut fetch("https://docs.example.com/page"), 1);
    assert!(err.contains("private files are readable here"), "{err}");
    // From a folder below the root too, and for `.env` files.
    fs::create_dir(r.join("sub")).unwrap();
    fails(
        fetch("https://docs.example.com/page").current_dir(r.join("sub")),
        1,
    );
    net.access("host docs.example.com\n");
    ok(&mut fetch("https://docs.example.com/page"));
    fs::remove_dir_all(r.join("plans")).unwrap();
    net.access("");
    fs::write(r.join(".env"), "X=1").unwrap();
    fails(&mut fetch("https://docs.example.com/page"), 1);
    // A person is not limited.
    ok(net
        .sc(&r)
        .args(["web", "fetch", "https://docs.example.com/page"]));
}

#[test]
fn t156_a_secret_never_leaves_in_an_address() {
    let net = site();
    let d = net.dir.path();
    let url = format!("https://docs.example.com/page?t={}", token());
    for agent in [false, true] {
        let mut c = net.sc(d);
        if agent {
            c.args(["--agent", "bot"]);
        }
        let err = fails(c.args(["web", "fetch", &url]), 1);
        assert!(err.contains("looks like a secret"), "{err}");
        assert!(!err.contains(&token()), "{err}");
    }
    assert!(net.connected().is_empty());
    let log = fs::read_to_string(net.home().join("reach.jsonl")).unwrap();
    assert!(!log.contains(&token()), "{log}");
}

#[test]
fn t157_an_agent_whose_reading_cannot_be_recorded_reads_nothing_unseen() {
    let net = site();
    let d = net.dir.path();
    // The record cannot be written: its place is taken by a folder.
    fs::create_dir_all(net.home().join("reach.jsonl")).unwrap();
    let mut c = net.sc(d);
    c.args([
        "--agent",
        "bot",
        "web",
        "fetch",
        "https://docs.example.com/page",
    ]);
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn the_record_is_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let net = site();
    let mut c = net.sc(net.dir.path());
    ok(c.args([
        "--agent",
        "bot",
        "web",
        "fetch",
        "https://docs.example.com/page",
    ]));
    let m = fs::metadata(net.home().join("reach.jsonl")).unwrap();
    assert_eq!(m.permissions().mode() & 0o077, 0);
}

#[test]
fn reach_says_what_is_open_and_where_to_change_it() {
    let net = site();
    let d = net.dir.path();
    let out = ok(net.sc(d).arg("reach"));
    assert!(
        out.contains("any public site") && out.contains("defaults"),
        "{out}"
    );
    net.access("web listed\nhost docs.rs\ngithub account\ngithub-repo me/*\n");
    let out = ok(net.sc(d).args(["reach", "show"]));
    assert!(
        out.contains("only docs.rs") && out.contains("me/*"),
        "{out}"
    );
    let v: serde_json::Value =
        serde_json::from_str(&ok(net.sc(d).args(["reach", "show", "--json"]))).unwrap();
    assert_eq!(v["access"]["github"], "account");
    net.access("github account\n");
    let err = fails(net.sc(d).arg("reach"), 2);
    assert!(err.contains("web listed"), "{err}");
}
