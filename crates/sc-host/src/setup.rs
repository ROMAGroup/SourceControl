//! What a machine needs to be a host, made on that machine: a name, a
//! certificate authority of its own and a certificate. Nobody else has to be
//! asked for any of it, and none of it says which machine it is: the
//! certificate is for a fixed name, so it stays right when the address changes.

use crate::accounts::AccountError;
use crate::dir::{DataDir, new_private_file, plain_file, sync_dir};
use crate::error::DbError;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The name in a host's own certificate.
pub const TLS_NAME: &str = "sc-host";
const CA_NAME: &str = "SourceControl host CA";
const FILE: &str = "host.json";
const TLS: &str = "tls";
const DAY: u64 = 24 * 3600;
/// The CA outlives the machine: everyone who joined trusts it and only it.
const CA_DAYS: u64 = 30 * 365;
const CERT_DAYS: u64 = 90;
/// A new certificate is made this often while the host runs, in ms.
pub const RENEW_EVERY: i64 = 30 * DAY as i64 * 1000;

type Result<T> = std::result::Result<T, AccountError>;

/// What a host says about itself in an invite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct About {
    /// Short, as in `sc://studio/game`.
    pub name: String,
    /// Where people reach it, `name[:port]`, the usual one first.
    pub at: Vec<String>,
}

/// The files of the host's own certificate.
#[derive(Debug, Clone)]
pub struct Files {
    /// The CA's certificate, which clients trust.
    pub ca: PathBuf,
    ca_key: PathBuf,
    /// The host's certificate.
    pub cert: PathBuf,
    /// Its key.
    pub key: PathBuf,
}

fn files(dir: &DataDir) -> Result<Files> {
    let tls = dir.sub(TLS)?;
    let f = |n: &str| tls.join(n);
    Ok(Files {
        ca: f("ca.pem"),
        ca_key: f("ca.key"),
        cert: f("host.pem"),
        key: f("host.key"),
    })
}

fn odd(e: rcgen::Error) -> AccountError {
    AccountError::Bad(format!("the host's certificate: {e}"))
}

/// Puts `text` in place of `path` in one step, for its owner only.
pub(crate) fn put(path: &Path, text: &[u8]) -> std::result::Result<(), DbError> {
    let tmp = path.with_extension("new");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut f = new_private_file(&tmp)?;
    f.write_all(text)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    if let Some(d) = path.parent() {
        sync_dir(d)?;
    }
    Ok(())
}

fn read(path: &Path) -> std::result::Result<Option<String>, DbError> {
    Ok(match plain_file(path)? {
        Some(_) => Some(fs::read_to_string(path)?),
        None => None,
    })
}

fn params(name: &str, now_ms: i64, days: u64) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    p.distinguished_name = dn;
    let now = Duration::from_millis(u64::try_from(now_ms).unwrap_or(0));
    let start = rcgen::date_time_ymd(1970, 1, 1) + now;
    // A client's clock may be behind.
    p.not_before = start - Duration::from_secs(2 * DAY);
    p.not_after = start + Duration::from_secs(days * DAY);
    p
}

/// What was set up, if anything was.
pub fn about(dir: &DataDir) -> Result<Option<About>> {
    let Some(text) = read(&dir.root().join(FILE))? else {
        return Ok(None);
    };
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|_| AccountError::Bad(format!("{FILE} does not read: run `sc-host setup` again")))
}

/// Sets the host up, or changes its name or addresses. A CA that is there
/// stays: with another one nobody who joined could get in.
pub fn set_up(dir: &DataDir, about: &About, now_ms: i64) -> Result<Files> {
    let bad = |e: sc::remote::RemoteError| AccountError::Bad(e.to_string());
    sc::hosts::check_name(&about.name).map_err(bad)?;
    if about.at.is_empty() || about.at.len() > sc::hosts::ADDRESSES {
        return Err(AccountError::Bad(
            "say where people reach this host, with --at, up to 8 times".into(),
        ));
    }
    for a in &about.at {
        sc::hosts::address(a).map_err(bad)?;
    }
    let f = files(dir)?;
    match (read(&f.ca)?, read(&f.ca_key)?) {
        (Some(_), Some(_)) => {}
        // The key is written first: a certificate alone was never used by us.
        (None, _) => {
            let key = KeyPair::generate().map_err(odd)?;
            let mut p = params(CA_NAME, now_ms, CA_DAYS);
            p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let cert = p.self_signed(&key).map_err(odd)?;
            put(&f.ca_key, key.serialize_pem().as_bytes())?;
            put(&f.ca, cert.pem().as_bytes())?;
        }
        (Some(_), None) => {
            return Err(AccountError::Bad(format!(
                "{} is gone, and only it can make certificates people trust: put it back from a backup. Without one, move {} away; everyone then needs a new invite",
                f.ca_key.display(),
                f.ca.display()
            )));
        }
    }
    renew(dir, now_ms)?;
    let text = serde_json::to_vec_pretty(about).unwrap_or_default();
    put(&dir.root().join(FILE), &text)?;
    Ok(f)
}

/// Makes a new certificate for the same key. One file changes, in one step,
/// so a running host never sees half of it.
pub fn renew(dir: &DataDir, now_ms: i64) -> Result<Files> {
    let f = files(dir)?;
    let missing = |p: &Path| AccountError::Bad(format!("{} is gone", p.display()));
    read(&f.ca)?.ok_or_else(|| missing(&f.ca))?;
    let ca_key = read(&f.ca_key)?.ok_or_else(|| missing(&f.ca_key))?;
    let key = match read(&f.key)? {
        Some(k) => KeyPair::from_pem(&k).map_err(odd)?,
        None => {
            let k = KeyPair::generate().map_err(odd)?;
            put(&f.key, k.serialize_pem().as_bytes())?;
            k
        }
    };
    let ca_key = KeyPair::from_pem(&ca_key).map_err(odd)?;
    let issuer = Issuer::new(params(CA_NAME, now_ms, CA_DAYS), ca_key);
    let mut p = params(TLS_NAME, now_ms, CERT_DAYS);
    p.subject_alt_names = vec![rcgen::SanType::DnsName(TLS_NAME.try_into().map_err(odd)?)];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = p.signed_by(&key, &issuer).map_err(odd)?;
    put(&f.cert, cert.pem().as_bytes())?;
    Ok(f)
}

/// The text of the CA people trust.
pub fn ca(dir: &DataDir) -> Result<String> {
    let f = files(dir)?;
    read(&f.ca)?.ok_or_else(|| AccountError::Missing("CA: run `sc-host setup` first".into()))
}
