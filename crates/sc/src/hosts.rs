//! Hosts this person joined: where each is and what opens it. Kept in
//! `~/.sc/hosts.json` (or `$SC_HOME/hosts.json`), readable by its owner only,
//! and never in a repository. A working copy names its host, `sc://studio/game`,
//! so nothing that is shared says where the machine is (T350).
//!
//! A clone cannot say where it comes from before it is there. So the way in is
//! an *invite*: one text, made on the host, with its addresses, its CA and a
//! code that works once.

use crate::access;
use crate::crypto;
use crate::host::{Client, HostError, Identity, PORT, Way};
use crate::remote::RemoteError;
use crate::sync::{Ask, FaultKind, Signed};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

const FILE: &str = "hosts.json";
/// The token of a join that has not ended.
const JOINING: &str = "joining.json";
const MAX: u64 = 1 << 20;
/// How an invite begins. The scanner blocks it in public files.
pub const INVITE: &str = "sc-invite-v1:";

type Result<T> = std::result::Result<T, RemoteError>;

fn bad(m: impl Into<String>) -> RemoteError {
    RemoteError::Setup(m.into())
}

/// One host.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Known {
    /// Its addresses, `name[:port]`, the usual one first: at home, through a
    /// VPN, from outside.
    pub at: Vec<String>,
    /// The name in its certificate.
    pub tls_name: String,
    /// The CA that signed it, PEM.
    pub ca: String,
    /// The token to sign in with.
    pub token: String,
    /// The one that is to take its place, while the host was asked for it and
    /// its answer did not come: it may work already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// Files with a certificate and key for this client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<(PathBuf, PathBuf)>,
    /// The same as text, for a program that cannot see those files. Never
    /// stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<(String, String)>,
}

impl Known {
    /// How to get there.
    pub fn way(&self) -> Result<Way> {
        let at = self.at.iter().map(|a| address(a)).collect::<Result<_>>()?;
        let cas = CertificateDer::pem_slice_iter(self.ca.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .ok()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| bad("the host's CA does not read: join it again"))?;
        Ok(Way {
            at,
            tls_name: self.tls_name.clone(),
            cas,
            identity: match &self.certificate {
                Some((cert, key)) => Some(Identity::Text(cert.clone(), key.clone())),
                None => self.client.clone().map(Identity::from),
            },
        })
    }
}

/// Addresses one host may have. Each connection tries all of them, one after
/// the other: with an invite that names thousands, a stranger could have a
/// member's computer knock at as many doors, behind their firewall too.
pub const ADDRESSES: usize = 8;

/// Refuses more than that.
pub fn check_many(at: &[String]) -> Result<()> {
    if at.len() > ADDRESSES {
        return Err(bad(format!(
            "a host has {ADDRESSES} addresses at most, not {}",
            at.len()
        )));
    }
    Ok(())
}

/// Reads `name`, `name:port`, `192.0.2.1`, `[2001:db8::1]:port` or
/// `2001:db8::1`.
pub fn address(s: &str) -> Result<(String, u16)> {
    let no = || bad(format!("{s:?} is not an address like host.example:7420"));
    let (name, port) = if let Some(v6) = s.strip_prefix('[') {
        let (name, rest) = v6.split_once(']').ok_or_else(no)?;
        (name, rest.strip_prefix(':'))
    } else if s.matches(':').count() > 1 {
        (s, None)
    } else {
        s.split_once(':').map_or((s, None), |(n, p)| (n, Some(p)))
    };
    let port = port.map_or(Ok(PORT), str::parse).map_err(|_| no())?;
    let fits = |c: char| c.is_ascii_alphanumeric() || "-_.:".contains(c);
    if name.is_empty() || name.len() > 253 || port == 0 || !name.chars().all(fits) {
        return Err(no());
    }
    Ok((name.to_string(), port))
}

/// A name for a host that reads as the host's part of an address.
pub fn check_name(s: &str) -> Result<()> {
    let edge = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if s.len() > 64 || !s.chars().all(ok) || !edge(s.chars().next()) || !edge(s.chars().last()) {
        return Err(bad(format!(
            "{s:?} is not a name for a host: letters, digits, `-`, `_` and `.`, 64 at most"
        )));
    }
    Ok(())
}

/// What `sc-host invite` prints and `sc host join` reads.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    /// What the host calls itself.
    pub name: String,
    /// As in [`Known`].
    pub at: Vec<String>,
    /// As in [`Known`].
    pub tls_name: String,
    /// As in [`Known`].
    pub ca: String,
    /// Works once, for the person it was made for.
    pub code: String,
}

impl Invite {
    /// As one line of text.
    pub fn text(&self) -> String {
        let raw = serde_json::to_vec(self).unwrap_or_default();
        let sum = blake3::hash(&raw);
        // The point says where it ends.
        format!(
            "{INVITE}{}{}.",
            crypto::hex(&sum.as_bytes()[..4]),
            crypto::hex(&raw)
        )
    }

    /// Reads that text, with whatever a mail or chat put around and into it.
    pub fn read(text: &str) -> Result<Invite> {
        let no = || bad("this is no invite, or a part of it is missing: copy all of it");
        let (_, rest) = text.split_once(INVITE).ok_or_else(no)?;
        let (rest, _) = rest.split_once('.').ok_or_else(no)?;
        let hex: String = rest.split_whitespace().collect();
        let raw = crypto::unhex(&hex).ok_or_else(no)?;
        let (sum, raw) = raw.split_at_checked(4).ok_or_else(no)?;
        if blake3::hash(raw).as_bytes()[..4] != *sum {
            return Err(no());
        }
        let i: Invite = serde_json::from_slice(raw).map_err(|_| no())?;
        check_name(&i.name)?;
        i.at.iter().try_for_each(|a| address(a).map(drop))?;
        if i.at.is_empty() {
            return Err(no());
        }
        check_many(&i.at)?;
        Ok(i)
    }
}

type All = BTreeMap<String, Known>;

fn path() -> Result<PathBuf> {
    let home = access::home().map_err(|e| bad(e.to_string()))?;
    Ok(home.join(FILE))
}

fn read(path: &Path) -> Result<All> {
    let trouble = |e: io::Error| bad(format!("{}: {e}", path.display()));
    crate::config::close_secret(path).map_err(trouble)?;
    let f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(All::new()),
        Err(e) => return Err(trouble(e)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if f.metadata().map_err(trouble)?.permissions().mode() & 0o077 != 0 {
            return Err(bad(format!(
                "{} is readable by other users; run `chmod 600` on it",
                path.display()
            )));
        }
    }
    let mut text = Vec::new();
    f.take(MAX).read_to_end(&mut text).map_err(trouble)?;
    // Not what is wrong with it: that would quote a token.
    serde_json::from_slice(&text).map_err(|_| {
        bad(format!(
            "{} does not read: repair or remove it",
            path.display()
        ))
    })
}

/// Every host that was joined, by name.
pub fn all() -> Result<All> {
    read(&path()?)
}

/// The host `name`, if it was joined.
pub fn find(name: &str) -> Result<Option<Known>> {
    Ok(all()?.remove(name))
}

/// Changes the list, one program at a time.
pub fn change<T>(f: impl FnOnce(&mut All) -> Result<T>) -> Result<T> {
    let path = path()?;
    let trouble = |e: io::Error| bad(format!("{}: {e}", path.display()));
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir).map_err(trouble)?;
    let mut lock = fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut lock, 0o600);
    let lock = lock
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("hosts.lock"))
        .map_err(trouble)?;
    lock.lock().map_err(trouble)?;
    let mut all = read(&path)?;
    let out = f(&mut all)?;
    let text = serde_json::to_vec_pretty(&all).map_err(|e| trouble(e.into()))?;
    put(&path, &text)?;
    Ok(out)
}

/// Writes a file for its owner alone to read: all of it, or none.
fn put(path: &Path, text: &[u8]) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    let _ = fs::remove_file(&tmp);
    let done = crate::config::make_private(&tmp)
        .and_then(|mut f| f.write_all(text).and_then(|()| f.sync_all()))
        .and_then(|()| fs::rename(&tmp, path));
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done.map_err(|e| bad(format!("{}: {e}", path.display())))
}

/// The token to join with by `code`: the one of the last try, if that was by
/// the same. An invite works once, so what it is exchanged for must be on the
/// disk before the host hears of it.
fn token_for(code: &str, at: &Path) -> Result<String> {
    let code = blake3::hash(code.as_bytes()).to_hex().to_string();
    let last = fs::read(at).ok();
    let last = last.and_then(|t| serde_json::from_slice::<(String, String)>(&t).ok());
    if let Some((_, token)) = last.filter(|(c, _)| *c == code) {
        return Ok(token);
    }
    let token = new_token()?;
    let text = serde_json::to_vec(&(code, &token)).map_err(|e| bad(e.to_string()))?;
    if let Some(dir) = at.parent() {
        fs::create_dir_all(dir).map_err(|e| bad(format!("{}: {e}", dir.display())))?;
    }
    put(at, &text)?;
    Ok(token)
}

/// A new token, as the host makes them too.
fn new_token() -> Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| bad("the system gave no random bytes"))?;
    Ok(format!("sct_{}", crypto::hex(&b)))
}

fn block<T>(f: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| bad(e.to_string()))?
        .block_on(f)
}

/// Uses up an invite and remembers the host as `name`. Returns the account's
/// name.
pub fn join(invite: &Invite, name: &str, label: Option<String>) -> Result<String> {
    check_name(name)?;
    if find(name)?.is_some_and(|old| old.ca != invite.ca) {
        return Err(bad(format!(
            "you joined another host as {name:?}: choose a name with --as, or `sc host forget {name}` first"
        )));
    }
    let joining = path()?.with_file_name(JOINING);
    let token = token_for(&invite.code, &joining)?;
    let k = Known {
        at: invite.at.clone(),
        tls_name: invite.tls_name.clone(),
        ca: invite.ca.clone(),
        token: token.clone(),
        next: None,
        client: None,
        certificate: None,
    };
    let way = k.way()?;
    let ask = Ask::Join {
        code: invite.code.clone(),
        token,
        label,
    };
    // Twice: the code works once, and an answer can get lost.
    let signed: Result<Signed> = block(async {
        for last in [false, true] {
            let done = async { Client::through(&way, None).await?.ask(&ask).await }.await;
            match done {
                Err(HostError::Silent | HostError::Unreachable(_) | HostError::Strange(_))
                    if !last => {}
                done => return Ok(done?),
            }
        }
        unreachable!("the last try returns")
    });
    if let Err(RemoteError::Host(HostError::Fault(f))) = &signed
        && f.kind == FaultKind::SignIn
    {
        let _ = fs::remove_file(&joining);
    }
    let signed = signed?;
    change(|all| {
        all.insert(name.into(), k);
        Ok(())
    })?;
    let _ = fs::remove_file(&joining);
    Ok(signed.who)
}

/// Asks the joined host `name` something.
pub fn ask<T: crate::heard::Answer>(name: &str, ask: &Ask) -> Result<T> {
    let k = find(name)?.ok_or_else(|| bad(format!("no host named {name:?} was joined here")))?;
    let way = k.way()?;
    block(async {
        let mut c = Client::through(&way, Some(k.token.clone())).await?;
        Ok(c.ask(ask).await?)
    })
}

/// Tries each address of `name` by itself: its answer in milliseconds, or
/// what is wrong.
pub fn try_each(name: &str) -> Result<Vec<(String, std::result::Result<u128, String>)>> {
    let k = find(name)?.ok_or_else(|| bad(format!("no host named {name:?} was joined here")))?;
    let way = k.way()?;
    block(async {
        let mut out = Vec::new();
        for (said, one) in k.at.iter().zip(&way.at) {
            let only = Way {
                at: vec![one.clone()],
                ..way.clone()
            };
            let began = std::time::Instant::now();
            let got = Client::through(&only, Some(k.token.clone())).await;
            out.push((
                said.clone(),
                got.map(|_| began.elapsed().as_millis())
                    .map_err(|e| crate::text::plain(&e.to_string(), 200)),
            ));
        }
        Ok(out)
    })
}

/// What is known about `name` now, if it is still the host `k` was: another
/// program, or this one an hour ago, may have renewed the token.
pub(crate) fn latest(name: &str, k: &Known) -> Known {
    let now = find(name).ok().flatten().filter(|now| now.ca == k.ca);
    now.unwrap_or_else(|| k.clone())
}

/// Takes `next` for the token of `name` from now on.
pub(crate) fn step_on(name: &str, next: &str) -> Result<()> {
    change(|all| {
        let k = all.get_mut(name);
        if let Some(k) = k.filter(|k| k.next.as_deref() == Some(next)) {
            k.token = next.into();
            k.next = None;
        }
        Ok(())
    })
}

/// Renews the token `used` of the connection `c` to `name` when the host says
/// that it is time. The work itself is done, so what goes wrong is said and
/// left for the next time.
pub(crate) async fn keep_signed_in(name: &str, used: &str, c: &mut Client) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
    if c.renews.is_none_or(|t| now < t) {
        return;
    }
    if let Err(e) = renew(name, used, c).await {
        let ends = c
            .expires
            .map_or(0, |e| u64::try_from(e / 1000).unwrap_or(0));
        let ends: String = crate::repo::utc_time(ends).chars().take(10).collect();
        say_once(format!(
            "note: this computer's sign-in to {name} ends on {ends}, and could not be renewed: {e}"
        ));
    }
}

async fn renew(name: &str, used: &str, c: &mut Client) -> Result<()> {
    // Written down first. When the answer is lost, or another program asks at
    // the same time, the same one is asked for again, and all agree on it.
    let next = change(|all| {
        let Some(k) = all.get_mut(name).filter(|k| k.token == used) else {
            return Ok(None); // Renewed meanwhile, or forgotten.
        };
        let next = match &k.next {
            Some(n) => n.clone(),
            None => new_token()?,
        };
        k.next = Some(next.clone());
        Ok(Some((next, k.way()?)))
    })?;
    let Some((next, way)) = next else {
        return Ok(());
    };
    let ask = Ask::Renew {
        token: next.clone(),
    };
    match c.ask::<Signed>(&ask).await {
        Ok(_) => {
            step_on(name, &next)?;
            // Used once, it is this computer's: until then, a copy of the old
            // one could still put another in its place. If this does not
            // work, the next connection does it.
            let _ = Client::through(&way, Some(next)).await;
            Ok(())
        }
        Err(e) => {
            // The host did not take it, so it need not be kept.
            if matches!(&e, HostError::Fault(f) if f.kind == FaultKind::Refused) {
                change(|all| {
                    let k = all.get_mut(name);
                    if let Some(k) = k.filter(|k| k.next.as_ref() == Some(&next)) {
                        k.next = None;
                    }
                    Ok(())
                })?;
            }
            Err(e.into())
        }
    }
}

/// Prints `text` for whoever runs this, unless it was the last thing said: a
/// lander makes a connection every few seconds.
fn say_once(text: String) {
    static LAST: Mutex<String> = Mutex::new(String::new());
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if *last != text {
        eprintln!("{text}");
        *last = text;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sign-ins do not take the rights of their folder, and a list that an
    /// `sc` before this one left open is closed when it is read.
    #[cfg(windows)]
    #[test]
    fn t195_sign_ins_are_for_one_person_on_windows() {
        let icacls = |p: &Path, to: &str| {
            let mut c = std::process::Command::new("icacls");
            let o = c.arg(p).args(["/grant", to]).output().unwrap();
            assert!(o.status.success(), "{o:?}");
        };
        let d = tempfile::tempdir().unwrap();
        icacls(d.path(), "*S-1-5-32-545:(OI)(CI)R");
        let at = d.path().join(FILE);
        let others = || {
            sc_rights::who_else(&fs::File::open(&at).unwrap())
                .unwrap()
                .0
        };
        put(&at, b"{}").unwrap();
        assert_eq!(others(), Vec::<String>::new());
        icacls(&at, "*S-1-1-0:R");
        assert_eq!(others(), ["S-1-1-0"]);
        assert!(read(&at).unwrap().is_empty());
        assert_eq!(others(), Vec::<String>::new());
        // Where that cannot be done, nothing in it is used.
        icacls(&at, "*S-1-1-0:R");
        let mut c = std::process::Command::new("icacls");
        c.arg(&at).args(["/deny", "*S-1-3-4:(WDAC)"]);
        assert!(c.output().unwrap().status.success());
        let no = read(&at).map(drop).unwrap_err().to_string();
        assert!(no.contains("others who use this computer"), "{no}");
    }

    #[test]
    fn addresses_are_read_as_people_write_them() {
        let ok = |s: &str| address(s).unwrap_or_else(|_| panic!("{s}"));
        assert_eq!(ok("host.example"), ("host.example".into(), PORT));
        assert_eq!(ok("192.0.2.1:99"), ("192.0.2.1".into(), 99));
        assert_eq!(ok("[2001:db8::1]:99"), ("2001:db8::1".into(), 99));
        assert_eq!(ok("2001:db8::1"), ("2001:db8::1".into(), PORT));
        for no in [
            "",
            ":99",
            "a:0",
            "a:x",
            "[2001:db8::1",
            "a b",
            "a/b",
            "me@a",
        ] {
            assert!(address(no).is_err(), "{no}");
        }
    }

    #[test]
    fn t414_an_invite_sends_nobody_to_very_many_addresses() {
        let invite = |n: usize| Invite {
            name: "studio".into(),
            at: (0..n).map(|k| format!("192.0.2.{k}:{}", k + 1)).collect(),
            tls_name: "sc-host".into(),
            ca: "x".into(),
            code: "sct_x".into(),
        };
        assert!(Invite::read(&invite(ADDRESSES).text()).is_ok());
        for n in [ADDRESSES + 1, 200] {
            let e = Invite::read(&invite(n).text()).err().unwrap();
            assert!(e.to_string().contains("at most"), "{e}");
        }
    }

    #[test]
    fn t351_an_invite_survives_a_chat_and_a_cut_one_is_noticed() {
        let i = Invite {
            name: "studio".into(),
            at: vec!["host.example".into(), "192.0.2.1:99".into()],
            tls_name: "sc-host".into(),
            ca: "-----BEGIN CERTIFICATE-----\n".into(),
            code: "sct_x".into(),
        };
        let t = i.text();
        assert!(Invite::read(&t).unwrap() == i);
        let (a, b) = t.split_at(90);
        assert!(
            Invite::read(&format!("Here you go:\n  {a}\n  {b}\nBad feed? Ask.\n")).unwrap() == i
        );
        for cut in [
            &t[..t.len() - 1],
            &t[..t.len() - 3],
            &t[..20],
            "hello",
            INVITE,
            "",
        ] {
            assert!(Invite::read(cut).is_err(), "{cut}");
        }
        for odd in [
            Invite {
                at: vec![],
                ..i.clone()
            },
            Invite {
                at: vec!["a/b".into()],
                ..i.clone()
            },
            Invite {
                name: "../x".into(),
                ..i.clone()
            },
        ] {
            assert!(Invite::read(&odd.text()).is_err());
        }
    }
}
