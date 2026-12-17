//! Secret scanner. Finds credentials and server details before they reach a
//! public view. Pattern-based, so it misses secrets with no recognisable
//! shape; it is a safety net, not a guarantee. Findings never contain the
//! secret itself, only its kind and position.

use regex::Regex;
use serde::Serialize;
use std::sync::OnceLock;

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Probably a server detail; a person should look.
    Warn,
    /// Almost certainly a secret. Never allowed in public content.
    Block,
}

/// One suspected secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Short machine name, for example `github-token`.
    pub kind: &'static str,
    /// 1-based line.
    pub line: usize,
    /// 1-based byte column.
    pub column: usize,
    /// Block or warn.
    pub severity: Severity,
}

struct Rule {
    kind: &'static str,
    severity: Severity,
    re: Regex,
    /// Capture group holding the secret value, checked against placeholders.
    value_group: Option<usize>,
    min_entropy: f64,
}

fn rules() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let r = |kind, severity, pat: &str, value_group, min_entropy| Rule {
            kind,
            severity,
            // The patterns are constants tested below; a typo is a programmer error.
            re: Regex::new(pat).expect("built-in secret pattern must compile"),
            value_group,
            min_entropy,
        };
        use Severity::*;
        vec![
            r("private-key", Block, r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----", None, 0.0),
            r("aws-access-key", Block, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", None, 0.0),
            r("github-token", Block, r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b", None, 0.0),
            r("slack-token", Block, r"\bxox[abposr]-[A-Za-z0-9-]{10,}", None, 0.0),
            r("anthropic-key", Block, r"\bsk-ant-[A-Za-z0-9_-]{20,}", None, 0.0),
            r("openai-key", Block, r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}", None, 0.0),
            r("google-api-key", Block, r"\bAIza[0-9A-Za-z_-]{35}\b", None, 0.0),
            r("stripe-key", Block, r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}", None, 0.0),
            r("jwt", Block, r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", None, 0.0),
            r(
                "url-credentials",
                Block,
                r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@]+:([^\s/@]{3,})@[^\s/]+",
                Some(1),
                0.0,
            ),
            r(
                "assigned-secret",
                Block,
                // Keyword may follow `_` (DB_PASSWORD) and carry a suffix (SECRET_ACCESS_KEY);
                // `:=`, `::=` and `?=` assign too (Go, Make).
                r#"(?i)(?:\b|_)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret|private[_-]?key)[a-z0-9_]*["']?\s*(?:==?|::?=|\?=|:\s|:["'])\s*["']?([^\s"',;]{12,})"#,
                Some(1),
                3.5,
            ),
            r("sc-vault-key", Block, r"sc-(?:vault|recovery|approver|runner)-key-v1:[0-9a-fA-F]{64}", None, 0.0),
            r(
                "aws-secret-key",
                Block,
                r#"(?i)aws.{0,20}secret.{0,20}[:=]\s*["']?([A-Za-z0-9/+]{40})\b"#,
                Some(1),
                0.0,
            ),
            r("ipv6-address", Warn, r"\[?[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*\]?", Some(0), 0.0),
            r("ipv4-address", Warn, r"\b(?:\d{1,3}\.){3}\d{1,3}\b", Some(0), 0.0),
        ]
    })
}

/// Values that are obviously placeholders, not secrets.
fn is_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    const WORDS: [&str; 12] = [
        "example",
        "changeme",
        "change-me",
        "placeholder",
        "your",
        "dummy",
        "fake",
        "xxxx",
        "redacted",
        "<",
        "${",
        "env(",
    ];
    WORDS.iter().any(|w| l.contains(w)) || l.chars().all(|c| c == '*' || c == 'x')
}

/// Addresses safe to publish: loopback, unspecified, and the documentation
/// ranges from RFC 5737. Anything else might be a real server.
fn is_safe_ip(v: &str) -> bool {
    let parts: Vec<u32> = v.split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 || parts.iter().any(|&p| p > 255) {
        return true; // not an address at all (for example a version number like 1.2.300.4)
    }
    matches!(
        (parts[0], parts[1], parts[2]),
        (127, _, _) | (0, 0, 0) | (192, 0, 2) | (198, 51, 100) | (203, 0, 113) | (255, 255, 255)
    )
}

/// IPv6 addresses that could be a real server: parses, at least three
/// non-empty groups (so `a::b` in code does not count), and not loopback,
/// unspecified, or the documentation range 2001:db8::/32 (RFC 3849).
fn is_server_ipv6(v: &str) -> bool {
    let v = v.trim_start_matches('[').trim_end_matches(']');
    if v.split(':').filter(|g| !g.is_empty()).count() < 3 {
        return false;
    }
    match v.parse::<std::net::Ipv6Addr>() {
        Ok(a) => {
            let s = a.segments();
            !(a.is_loopback() || a.is_unspecified() || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
        Err(_) => false,
    }
}

/// Required entropy for a value: the rule's floor, scaled down for short
/// values (a 12-character random string cannot reach 3.5 bits per char).
fn entropy_floor(rule_floor: f64, v: &str) -> f64 {
    rule_floor.min(0.8 * (v.len() as f64).log2())
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Scans text and returns findings in order of position.
pub fn scan_text(text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (li, line) in text.lines().enumerate() {
        for rule in rules() {
            for caps in rule.re.captures_iter(line) {
                let whole = caps.get(0).map_or(0, |m| m.start());
                // `regex` has no look-ahead: keep Anthropic keys out of the OpenAI rule here.
                if rule.kind == "openai-key" && line[whole..].starts_with("sk-ant-") {
                    continue;
                }
                if let Some(g) = rule.value_group {
                    let Some(v) = caps.get(g) else { continue };
                    let v = v.as_str();
                    if rule.kind == "ipv4-address" {
                        if is_safe_ip(v) {
                            continue;
                        }
                    } else if rule.kind == "ipv6-address" {
                        if !is_server_ipv6(v) {
                            continue;
                        }
                    } else if is_placeholder(v) || entropy(v) < entropy_floor(rule.min_entropy, v) {
                        continue;
                    }
                }
                out.push(Finding {
                    kind: rule.kind,
                    line: li + 1,
                    column: whole + 1,
                    severity: rule.severity,
                });
            }
        }
    }
    out.sort_by_key(|f| (f.line, f.column));
    out
}

/// Outcome of scanning raw bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanResult {
    /// Findings, if the content was scanned.
    pub findings: Vec<Finding>,
    /// Why the content was not (fully) scanned, if it wasn't.
    pub skipped: Option<&'static str>,
}

/// Largest file scanned in full. Larger files are reported as not scanned.
pub const MAX_SCAN: usize = 8 << 20;

/// Scans bytes: text is scanned; binary or oversized content is reported as
/// skipped so the caller can decide (public content that cannot be scanned
/// should be reviewed by a person).
pub fn scan_bytes(data: &[u8]) -> ScanResult {
    if data.len() > MAX_SCAN {
        return ScanResult {
            findings: vec![],
            skipped: Some("larger than the scan limit"),
        };
    }
    if data[..data.len().min(8192)].contains(&0) {
        // Binary: still run every rule over the readable text, so one NUL byte
        // cannot hide a known token. Encoded or compressed secrets are missed.
        return ScanResult {
            findings: scan_text(&String::from_utf8_lossy(data)),
            skipped: Some("binary file: only readable text was checked"),
        };
    }
    ScanResult {
        findings: scan_text(&String::from_utf8_lossy(data)),
        skipped: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(t: &str) -> Vec<&'static str> {
        scan_text(t).into_iter().map(|f| f.kind).collect()
    }

    // Test strings are assembled at run time so this file does not itself
    // look like it contains secrets to other scanners.
    fn fake(prefix: &str, n: usize) -> String {
        let body: String = (0..n)
            .map(|i| (b'A' + (i * 7 % 26) as u8) as char)
            .collect();
        format!("{prefix}{body}")
    }

    #[test]
    fn finds_known_token_shapes() {
        let pem = format!("-----BEGIN {}PRIVATE KEY-----", "RSA ");
        assert_eq!(kinds(&pem), ["private-key"]);
        assert_eq!(kinds(&fake("AKIA", 16)), ["aws-access-key"]);
        assert_eq!(kinds(&fake("ghp_", 36)), ["github-token"]);
        assert_eq!(kinds(&fake("sk-ant-", 30)), ["anthropic-key"]);
        assert_eq!(
            kinds(&format!("x = {}", fake("AIza", 35))),
            ["google-api-key"]
        );
        let url = format!("postgres://admin:{}@db.internal/app", "Zq8!wLp2");
        assert_eq!(kinds(&url), ["url-credentials"]);
    }

    #[test]
    fn assigned_secret_needs_entropy_and_no_placeholder() {
        assert_eq!(
            kinds("password = \"k9#Fq2!zLp0@xW7v\""),
            ["assigned-secret"]
        );
        assert!(kinds("password = \"changeme-please-now\"").is_empty());
        assert!(kinds("api_key = \"your-api-key-here\"").is_empty());
        assert!(kinds("password = aaaaaaaaaaaaaaaa").is_empty());
        // Go, Make and Pascal assignments.
        for op in [":=", "::=", "?="] {
            let line = format!("password {op} \"k9#Fq2!zLp0@xW7v\"");
            assert_eq!(kinds(&line), ["assigned-secret"], "{line}");
        }
        assert!(kinds("let password = read_password_from_env();").is_empty());
        assert!(
            kinds("PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()))").is_empty()
        );
    }

    #[test]
    fn ip_addresses_warn_except_safe_ranges() {
        let f = scan_text(&format!("server: {}.1.2.3", 10));
        assert_eq!(f[0].severity, Severity::Warn);
        assert!(kinds("bind 127.0.0.1 and 192.0.2.10").is_empty());
        assert!(kinds("version 1.2.300.4").is_empty());
    }

    #[test]
    fn approver_keys_are_blocked() {
        let k = format!("{}{}", "sc-approver-key-v1:", "ab".repeat(32));
        assert_eq!(kinds(&k), ["sc-vault-key"]);
    }

    #[test]
    fn positions_are_one_based() {
        let f = scan_text(&format!("ok\n  {}", fake("AKIA", 16)));
        assert_eq!((f[0].line, f[0].column), (2, 3));
    }

    #[test]
    fn binary_checked_as_text() {
        let mut data = vec![0u8, 1, 2];
        data.extend_from_slice(fake("AKIA", 16).as_bytes());
        let r = scan_bytes(&data);
        assert!(r.findings.len() == 1 && r.skipped.is_some());
        let mut key = vec![0u8];
        key.extend_from_slice(format!("-----BEGIN {}-----", "PRIVATE KEY").as_bytes());
        assert_eq!(scan_bytes(&key).findings.len(), 1);
    }
}
