//! Details of a real machine or person that must not be in this repository
//! (AGENTS.md: server details never go in here): where a host is, its
//! addresses, a user's own folder. The repository is public, and the host
//! works on any machine, so its place is a setting outside it.
//!
//! It knows their shapes, not names: a computer's bare name reads like any
//! other word. Give it such words in a file outside the repository
//! (`SC_PRIVATE_WORDS=<file>`, one on each line); they are looked for too and
//! never printed.

use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

/// Addresses in tests and examples that belong to nobody's machine here. A
/// new one goes in here only if that is true of it too. Addresses kept for
/// examples (192.0.2.0/24, 2001:db8::/32 and so on) and of the machine itself
/// need no entry.
const KNOWN: &[&str] = &[
    // What `net.rs` must refuse to open, or open: one on each side of an edge.
    "1.1.1.1",
    "1.2.3.4",
    "8.8.4.4",
    "9.1.2.3",
    "10.0.0.1",
    "10.0.0.8",
    "10.1.2.3",
    "93.184.215.14",
    "93.184.215.15",
    "100.64.0.1",
    "100.128.0.1",
    "140.82.112.3",
    "169.254.169.254",
    "172.16.0.1",
    "172.31.255.255",
    "172.32.0.1",
    "192.0.0.1",
    "192.0.1.1",
    "192.88.98.1",
    "192.88.99.1",
    "192.168.1.1",
    "198.18.0.1",
    "224.0.0.1",
    "255.255.255.255",
    // The scanner's own examples of a server address.
    "10.40.3.7",
    "10.40.3.10",
    // In a file of the app's tests.
    "8.8.4.17",
];

/// The same for IPv6: public name servers, a block set aside, and two that
/// `net.rs` must refuse.
const V6_KNOWN: &[&str] = &[
    "2001:0:1::1",
    "2606:4700::1111",
    "2001:4860:4860::8888",
    "fc00::1",
    "fd12::1",
];

/// Names of users in examples, also before a host in an address that `sc`
/// refuses.
const USERS: &[&str] = &[
    "example", "user", "you", "me", "x", "ada", "sam", "runner", "name", "someone", "token",
];

/// Endings of names that only a network of one's own knows.
const OWN_NETWORK: &[&str] = &[".local", ".lan", ".internal", ".home.arpa", ".ts.net"];

/// What stands before such an ending without being a machine: files in the
/// tests, an example of a database's address, a setting of Maven's, and what
/// has a field of that name in the code.
const NAMES: &[&str] = &[
    "env",
    "setup",
    "runner",
    "db",
    "metadata.google",
    "dmaven.repo",
    "self",
    "b",
];

/// One detail: its line, and what it is. Never the detail itself.
type Found = (usize, &'static str);

fn is_example(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.is_loopback() || a.is_unspecified() || a.is_documentation(),
        IpAddr::V6(a) => {
            a.is_loopback() || a.is_unspecified() || a.segments()[..2] == [0x2001, 0xdb8]
        }
    }
}

/// A host's name that is nobody's: `host.example`, `localhost`, `<name>`, and
/// `studio`, what the host in docs/host.md calls itself.
fn is_example_host(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let last = n.rsplit('.').next().unwrap_or("");
    n.is_empty()
        || ["localhost", "host", "studio"].contains(&n.as_str())
        || USERS.contains(&n.as_str())
        || ["example", "test", "invalid"].contains(&last)
        || ["example.com", "example.org", "example.net"]
            .iter()
            .any(|e| n == *e || n.ends_with(&format!(".{e}")))
        || n.parse().is_ok_and(is_example)
}

/// The words of a line that could be an address or a name.
fn words(line: &str) -> impl Iterator<Item = &str> {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || ".:-_".contains(c)))
        .map(|w| w.trim_matches(['.', ':', '-', '_']))
        .filter(|w| !w.is_empty())
}

fn own_address(word: &str) -> bool {
    // `10.1.2.3:7420` too.
    let v4 = word.split(':').next().unwrap_or(word);
    let four = v4.split('.').count() == 4
        && v4
            .split('.')
            .all(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
    if four {
        return !KNOWN.contains(&v4) && v4.parse().is_ok_and(|ip| !is_example(ip));
    }
    // Of IPv6 only what a machine has: a global or a private one, which begins
    // with four digits. Code is full of short things with two colons (`a::b`),
    // and none of them does.
    word.parse::<std::net::Ipv6Addr>().is_ok_and(|a| {
        let first = a.segments()[0];
        (0x2000..0x3000).contains(&first) && !is_example(a.into())
            || (0xfc00..0xfe00).contains(&first)
    }) && !V6_KNOWN.contains(&word)
}

/// The users in all paths of a line to someone's own folder.
fn users_in<'a>(line: &'a str, folder: &'a str) -> impl Iterator<Item = &'a str> {
    line.split(folder).skip(1).filter_map(|rest| {
        let end = rest
            .find(|c: char| !(c.is_alphanumeric() || "._-".contains(c)))
            .unwrap_or(rest.len());
        (end > 0).then(|| &rest[..end])
    })
}

/// The text of a file. Windows' own programs write UTF-16, where each letter
/// has a zero beside it: without a mark in front it is known by that.
fn text_of(bytes: &[u8]) -> String {
    let zeros = |from: usize| {
        bytes
            .iter()
            .skip(from)
            .step_by(2)
            .filter(|b| **b == 0)
            .count()
    };
    let half = bytes.len() / 2;
    let little = bytes.starts_with(&[0xff, 0xfe]) || half > 0 && zeros(1) * 10 >= half * 7;
    let big = bytes.starts_with(&[0xfe, 0xff]) || half > 0 && zeros(0) * 10 >= half * 7;
    if little == big {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let two = |b: &[u8; 2]| match little {
        true => u16::from_le_bytes(*b),
        false => u16::from_be_bytes(*b),
    };
    let all: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(two).collect();
    String::from_utf16_lossy(&all)
}

/// What of a real machine or person is in `text`.
fn look(text: &str, own_words: &[String]) -> Vec<Found> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let mut say = |what| found.push((i + 1, what));
        for at in line.split("sc://").skip(1) {
            let end = at
                .find(|c: char| !(c.is_ascii_alphanumeric() || ".-_[]:@".contains(c)))
                .unwrap_or(at.len());
            let place = at[..end].rsplit('@').next().unwrap_or("");
            let name = match place.strip_prefix('[') {
                Some(v6) => v6.split(']').next().unwrap_or(""),
                // `host[:port]` too, as a page writes it.
                None => place.split([':', '[']).next().unwrap_or(""),
            };
            let name = name.trim_matches('.');
            if !is_example_host(name) {
                say("where a host is (sc://...)");
            }
        }
        if words(line).any(own_address) {
            say("an address of a machine");
        }
        if words(line).any(|w| {
            let w = w.split(':').next().unwrap_or(w).to_ascii_lowercase();
            OWN_NETWORK
                .iter()
                .any(|e| w.strip_suffix(e).is_some_and(|n| !NAMES.contains(&n)))
        }) {
            say("a name from someone's own network");
        }
        for folder in ["/home/", "/Users/", "\\Users\\", "\\\\Users\\\\"] {
            if users_in(line, folder).any(|u| !USERS.contains(&u.to_lowercase().as_str())) {
                say("a user's own folder");
                break;
            }
        }
        let low = line.to_lowercase();
        if own_words.iter().any(|w| low.contains(w)) {
            say("one of your own words (SC_PRIVATE_WORDS)");
        }
    }
    found
}

fn own_words() -> Result<Vec<String>, String> {
    let Some(p) = std::env::var_os("SC_PRIVATE_WORDS") else {
        return Ok(Vec::new());
    };
    let text = std::fs::read_to_string(p).map_err(|e| format!("SC_PRIVATE_WORDS: {e}"))?;
    Ok(text
        .lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty())
        .collect())
}

fn git(args: &[&str]) -> Result<Vec<u8>, String> {
    let o = Command::new("git")
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if o.status.success() {
        Ok(o.stdout)
    } else {
        Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
    }
}

/// Looks through every file Git keeps here and the messages of the commits
/// that are not on `main` yet, or only through `files` (the text of a pull
/// request, say). `Ok(false)` when it found something.
pub fn check(files: &[String]) -> Result<bool, String> {
    let own = own_words()?;
    let mut texts: Vec<(String, Vec<u8>)> = Vec::new();
    let read = |p: &str| std::fs::read(Path::new(p)).map_err(|e| format!("{p}: {e}"));
    if files.is_empty() {
        for p in git(&["ls-files", "-z"])?
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
        {
            let p = String::from_utf8_lossy(p).into_owned();
            // Of a link Git keeps where it leads to, not what is there.
            if let Ok(to) = std::fs::read_link(&p) {
                texts.push((p, to.to_string_lossy().into_owned().into_bytes()));
            // One that is deleted here but not committed so has no text.
            } else if Path::new(&p).is_file() {
                texts.push((p.clone(), read(&p)?));
            }
        }
        // A checkout of one commit has no `main` to compare with; then the
        // message of that one is read.
        let new = git(&["log", "--format=%B", "origin/main..HEAD"])
            .or_else(|_| git(&["log", "-1", "--format=%B"]))?;
        texts.push(("(commit messages)".into(), new));
    } else {
        for p in files {
            texts.push((p.clone(), read(p)?));
        }
    }
    let mut clean = true;
    for (name, bytes) in &texts {
        let mut found = look(&text_of(bytes), &own);
        // A path is public too.
        found.extend(look(name, &own).into_iter().map(|(_, what)| (0, what)));
        for (line, what) in found {
            clean = false;
            println!("{name}:{line}: {what}");
        }
    }
    if !clean {
        println!(
            "Details of real machines and people stay outside this repository. Use host.example, 192.0.2.1 or /home/example, or see xtask/src/details.rs"
        );
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::{look, text_of};

    fn kinds(line: &str) -> usize {
        look(line, &[]).len()
    }

    #[test]
    fn details_of_a_machine_are_found() {
        // Put together here, so that this file has none itself.
        for l in [
            format!("sc clone sc:/{}/game", "/build-box"),
            format!("sc remote sc:/{}:7421/game", "/vcs.some-studio.dev"),
            format!("sc clone sc:/{}:1:2:3::4]/game", "/[2a02"),
            format!("SC_HOST_LISTEN=10.{}:7420", "7.7.7"),
            format!("listen 192.168.{}", "0.17"),
            format!("on 2a02:{}::4", "1:2:3"),
            format!("on fd12:3456:789a::{}", "1"),
            format!("on 2a02:{}::4 or", "26f0"),
            format!("on fd77::{}", "1"),
            format!("ssh tower.{}", "lan"),
            format!("https://nas.tail1234.ts.{}:7420", "net"),
            format!("cd /home/{}/work", "somebody"),
            format!("cd /Users/{}/work", "Somebody"),
            format!("cp /home/example/x /home/{}/x", "somebody"),
            format!("cp /home/{{user}}/x /home/ada/x /home/{}/x", "somebody"),
            format!(r"C:\Users\{}\work", "somebody"),
            format!(r"C:\\Users\\{}\\work", "somebody"),
        ] {
            assert_eq!(kinds(&l), if l.contains("[2a02") { 2 } else { 1 }, "{l}");
        }
    }

    #[test]
    fn examples_and_code_are_not() {
        for l in [
            "sc clone sc://host.example/game game; sc clone sc://studio/game",
            "sc://host[:port]/repository, sc://<name>:7420/game, sc://localhost:{}/{repo}",
            "sc://192.0.2.7/game sc://[::1]:7420/game sc://[2001:db8::7]/game",
            "SC_HOST_LISTEN=127.0.0.1:7420 or 0.0.0.0:7420 or [::]:7420",
            "SC_VAULT_DIR=/home/example/.local C:\\Users\\example\\x /home/{user}/x",
            "std::collections::hash_map::Entry at 12:30:45 a::b::c::d",
            "version 1.2.3 and 1.2.3.4.5, local, src/local/lan.rs, .sc/local/remote",
            "sc://token@host/game, `sc://...`, tools/setup.local, .env.local",
            "sha 2001:abcz and dead:beef, fade::out, 2024::x, b::fd12",
        ] {
            assert_eq!(look(l, &[]), [], "{l}");
        }
    }

    #[test]
    fn a_file_in_utf_16_is_read_as_text() {
        let line = format!("PATH=C:\\Users\\{}\\bin\r\nx", "somebody");
        let little: Vec<u8> = line.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let big: Vec<u8> = line.encode_utf16().flat_map(u16::to_be_bytes).collect();
        for all in [
            little.clone(),
            big.clone(),
            [&[0xff, 0xfe], &little[..]].concat(),
            [&[0xfe, 0xff], &big[..]].concat(),
        ] {
            assert_eq!(look(&text_of(&all), &[]).len(), 1, "{all:?}");
        }
        for other in [&b""[..], b"a", b"\0", &[0; 40], "é 日本".as_bytes()] {
            assert_eq!(text_of(other), String::from_utf8_lossy(other));
        }
    }

    #[test]
    fn words_of_ones_own_are_found_and_not_printed() {
        let own = ["bigtower".to_string()];
        assert_eq!(look("runs on BigTower\nand here", &own).len(), 1);
        assert_eq!(look("runs on a tower", &own), []);
        assert!(!look("BigTower", &own)[0].1.contains("ower"));
    }
}
