//! Guards on what goes outside (T150 to T156) that no other test noticed
//! when they were taken out. The real `sc` against a stand-in internet
//! (tests/common).

mod common;
use common::{Answer, Net, fails, ok, text};
use sc::access::{Access, Github};
use sc::net::{Client, Req, Url, is_public_ip};
use std::fs;
use std::process::Command;

/// Shaped like a GitHub token, put together here so this file holds none.
fn token() -> String {
    format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
}

fn bot(net: &Net, url: &str) -> Command {
    let mut c = net.sc(net.dir.path());
    c.args(["--agent", "bot", "web", "fetch", "--json", url]);
    c
}

fn log(net: &Net) -> String {
    fs::read_to_string(net.home().join("reach.jsonl")).unwrap()
}

/// Runs test `name` again in a process whose internet is `net`.
fn inside(net: &Net, name: &str) {
    let mut c = Command::new(std::env::current_exe().unwrap());
    common::clean(&mut c);
    let o = c
        .args(["--exact", name, "--nocapture"])
        .env("HTTPS_PROXY", format!("http://127.0.0.1:{}", net.port))
        .env("SSL_CERT_FILE", net.ca())
        .env("SC_TEST_NAMES", &net.names)
        .env("GUARDS_INSIDE", "1")
        .output()
        .unwrap();
    assert!(o.status.success(), "{:?}", text(&o));
}

fn is_inside() -> bool {
    std::env::var_os("GUARDS_INSIDE").is_some()
}

/// T150: characters two programs could read differently are refused in the
/// path too, not only where a host name could not hold them anyway.
#[test]
fn t150_odd_characters_in_a_path_are_refused() {
    for c in [' ', '\t', '\u{a0}', '\u{1}', '\u{7f}', '\\', '\u{202e}'] {
        let url = format!("https://docs.example.com/a{c}b");
        assert!(Url::parse(&url).is_err(), "{c:?}");
    }
    // A port is digits only, though a number parser takes a sign.
    assert!(Url::parse("https://docs.example.com:+443/").is_err());
    assert!(Url::parse("https://docs.example.com:443/a").is_ok());
}

/// T150: the old 6to4 relay addresses lead to whichever relay is near.
#[test]
fn t150_relay_addresses_are_not_public() {
    assert!(!is_public_ip("192.88.99.1".parse().unwrap()));
    assert!(is_public_ip("192.88.98.1".parse().unwrap()));
}

/// T150: every name under `.localhost` is this computer; nobody is asked.
#[test]
fn t150_names_under_localhost_are_refused_before_anyone_is_asked() {
    let net = Net::start(&["app.localhost"], |_| Answer::html("inside"));
    let err = fails(&mut bot(&net, "https://app.localhost/"), 1);
    assert!(err.contains("not on the public internet"), "{err}");
    assert!(net.connected().is_empty());
}

/// T151: another port is another server, so a sign-in does not follow there.
#[test]
fn t151_headers_do_not_follow_to_another_port() {
    if is_inside() {
        let req = Req {
            headers: vec![("authorization", "Bearer x".into())],
            ..Req::default()
        };
        let at = Url::parse("https://docs.example.com/out").unwrap();
        let c = Client::new().unwrap();
        c.fetch(&at, &req, &mut |_| Ok(())).unwrap();
        return;
    }
    let net = Net::start(&["docs.example.com"], |a| match a.path.as_str() {
        "/out" => Answer::to(302, "https://docs.example.com:8443/end"),
        _ => Answer::html("end"),
    });
    inside(&net, "t151_headers_do_not_follow_to_another_port");
    let sent: Vec<_> = net
        .asked()
        .iter()
        .map(|a| (a.path.clone(), a.headers.contains_key("authorization")))
        .collect();
    assert_eq!(sent, [("/out".into(), true), ("/end".into(), false)]);
}

/// T152: a site cannot fill memory with headers.
#[test]
fn t152_a_reply_with_huge_headers_is_refused() {
    let net = Net::start(&["docs.example.com"], |a| {
        let n = if a.path == "/big" { 100 << 10 } else { 1 << 10 };
        Answer::html("hi").with("x-filler", &"a".repeat(n))
    });
    ok(&mut bot(&net, "https://docs.example.com/small"));
    fails(&mut bot(&net, "https://docs.example.com/big"), 2);
}

/// T152: a title is a line, however long the site makes it.
#[test]
fn t152_a_title_is_cut() {
    let net = Net::start(&["docs.example.com"], |_| {
        Answer::html(&format!("<title>{}</title>text", "t".repeat(5000)))
    });
    let v: serde_json::Value =
        serde_json::from_str(&ok(&mut bot(&net, "https://docs.example.com/"))).unwrap();
    assert_eq!(v["title"].as_str().unwrap().len(), 300);
}

/// T152: what says it is text but holds NUL is some other kind of file.
#[test]
fn t152_a_binary_file_named_text_is_not_shown() {
    let net = Net::start(&["docs.example.com"], |_| {
        Answer::new(200, "text/plain", b"MZ\0\x01\x02program".to_vec())
    });
    let err = fails(&mut bot(&net, "https://docs.example.com/"), 2);
    assert!(err.contains("not text"), "{err}");
}

/// T154: a rule set twice is a mistake, not "the last one wins".
#[test]
fn t154_a_rule_set_twice_opens_nothing() {
    assert!(Access::parse("github off\ngithub public").is_err());
    assert!(Access::parse("web listed\nweb off").is_err());
    // What a run is told it has is what it has.
    let file = Access::parse("github off").unwrap();
    let run = Access::parse("github public").unwrap();
    assert_eq!(file.narrowed(&run).github, Github::Off);
}

/// T156: an address that cannot be read is refused without its user name or
/// query reaching the record or the message, and without its control
/// characters reaching the terminal.
#[test]
fn t156_a_refused_address_is_shown_without_its_private_parts() {
    let net = Net::start(&["docs.example.com"], |_| Answer::html("hi"));
    for url in [
        "https://opensesame@docs.example.com/a",
        "http://docs.example.com/a?key=opensesame",
        "http://docs.example.com/a#opensesame",
    ] {
        let err = fails(&mut bot(&net, url), 1);
        assert!(!err.contains("opensesame"), "{err}");
        assert!(err.contains("docs.example.com"), "{err}");
    }
    let err = fails(
        &mut bot(&net, "https://docs.example.com/\u{1b}[2J\u{202e}"),
        1,
    );
    assert!(!err.contains(['\u{1b}', '\u{202e}']), "{err:?}");
    let log = log(&net);
    assert_eq!(log.lines().count(), 4);
    assert!(!log.contains("opensesame"), "{log}");
    assert!(net.connected().is_empty());
}

/// T156: a signed address a site redirects to is followed, but neither the
/// record nor the answer keeps the signature, in its path or its query.
#[test]
fn t156_a_signed_address_is_not_kept() {
    let t = token();
    let (path, query) = (format!("/dl/{t}/f"), format!("/dl/f?sig={t}"));
    let net = Net::start(
        &["docs.example.com", "files.example.com"],
        move |a| match a.path.as_str() {
            "/path" => Answer::to(302, &format!("https://files.example.com{path}")),
            "/query" => Answer::to(302, &format!("https://files.example.com{query}")),
            _ => Answer::html("the file"),
        },
    );
    for p in ["path", "query"] {
        let out = ok(&mut bot(&net, &format!("https://docs.example.com/{p}")));
        assert!(out.contains("the file"), "{out}");
        assert!(!out.contains(&token()), "{out}");
    }
    let log = log(&net);
    assert!(log.contains("files.example.com"), "{log}");
    assert!(!log.contains(&token()), "{log}");
}

/// T156: what a site writes in a redirect that is refused, and the path of a
/// reply that is too large, stay out of our own messages.
#[test]
fn t156_messages_name_the_site_only() {
    if is_inside() {
        let req = Req {
            limit: 1,
            ..Req::default()
        };
        let at = Url::parse("https://docs.example.com/large?code=opensesame").unwrap();
        let c = Client::new().unwrap();
        let e = c.fetch(&at, &req, &mut |_| Ok(())).unwrap_err().to_string();
        assert!(e.contains("larger than the limit"), "{e}");
        assert!(!e.contains("opensesame"), "{e}");
        return;
    }
    let net = Net::start(&["docs.example.com"], |a| match a.path.as_str() {
        "/go" => Answer::to(302, "http://x.example/the-person-approved-this"),
        _ => Answer::html("some text"),
    });
    let err = fails(&mut bot(&net, "https://docs.example.com/go"), 1);
    assert!(err.contains("redirects to an address that is refused"));
    assert!(!err.contains("approved"), "{err}");
    assert!(!log(&net).contains("approved"));
    inside(&net, "t156_messages_name_the_site_only");
}

/// The record is cut to a line's length and read back without characters
/// that could rewrite the terminal or hide in it.
#[test]
fn t157_the_record_reads_as_plain_lines() {
    let net = Net::start(&["docs.example.com"], |_| Answer::html("hi"));
    let long = format!("https://docs.example.com/{}", "a".repeat(1500));
    ok(&mut bot(&net, &long));
    let e: serde_json::Value = serde_json::from_str(log(&net).lines().next().unwrap()).unwrap();
    assert_eq!(e["target"].as_str().unwrap().len(), 500);

    let line = serde_json::json!({
        "time": 1, "tool": "web_fetch", "outcome": "ok", "agent": "b\u{202e}ot",
        "target": "https://docs.example.com/\u{1b}[2J\nok  \u{200b}fake",
    });
    fs::write(net.home().join("reach.jsonl"), format!("{line}\n")).unwrap();
    let out = ok(net.sc(net.dir.path()).args(["reach", "log"]));
    assert_eq!(out.lines().count(), 1, "{out:?}");
    assert!(!out.contains(['\u{1b}', '\u{202e}', '\u{200b}']), "{out:?}");
}
