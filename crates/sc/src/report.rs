//! Self-contained HTML visibility report: what a repository would publish,
//! what it would encrypt, and what needs a person. Design rules:
//! `docs/ui/DESIGN.md`. Every value from the repository (paths, reasons) is
//! HTML-escaped; the page loads nothing from the network and its one inline
//! script is pinned by a Content Security Policy hash.

use crate::policy::{Class, FileReport, Summary, Verdict};
use sha2::{Digest, Sha256};

/// Escapes text for HTML element content and quoted attributes.
pub fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c if c.is_control() || crate::text::is_format_char(c) => o.push('\u{FFFD}'),
            c => o.push(c),
        }
    }
    o
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

const STYLE: &str = r#"
:root{--ground:#f6f5f1;--panel:#ffffff;--rail:#1d2a3a;--rail-ink:#e9eef5;--ink:#17202b;--muted:#52606f;--line:#dcd9d0;
--public:#2c6e9b;--private:#5a4b8a;--never:#6b6b6b;--ok:#2f6b3d;--review:#8a5a00;--review-bg:#fdf1d8;--block:#a12d23;--block-bg:#fbe4e1;--focus:#2c6e9b}
@media (prefers-color-scheme:dark){:root{--ground:#11161d;--panel:#18202a;--rail:#0b1016;--rail-ink:#dbe3ec;--ink:#e6ebf1;--muted:#a3afbd;--line:#2a3542;
--public:#7cb6de;--private:#b3a4e6;--never:#9aa3ad;--ok:#7fc690;--review:#f0c060;--review-bg:#3a2f14;--block:#ff8a7f;--block-bg:#3d1a17;--focus:#7cb6de}}
*{box-sizing:border-box}
html{color-scheme:light dark}
body{margin:0;background:var(--ground);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-variant-numeric:tabular-nums}
::selection{background:var(--public);color:var(--panel)}
header{background:var(--rail);color:var(--rail-ink);padding:20px 24px 0}
h1{font-size:1.25rem;margin:0 0 4px;font-weight:650;text-wrap:balance}
.sub{margin:0 0 16px;color:var(--rail-ink);opacity:.8;font-size:.875rem}
.strip{display:flex;height:10px;border-radius:5px 5px 0 0;overflow:hidden;gap:2px}
.strip span{display:block;min-width:0}
.s-public{background:var(--public)}.s-private{background:var(--private)}.s-never{background:var(--never)}
main{max-width:1200px;margin:0 auto;padding:24px}
.totals{display:flex;flex-wrap:wrap;gap:8px 24px;margin:0 0 20px;padding:0;list-style:none;color:var(--muted);font-size:.875rem}
.totals b{color:var(--ink);font-size:1rem;margin-right:4px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:1px}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.filters button{font:inherit;font-size:.875rem;padding:6px 12px;border:1px solid var(--line);border-radius:6px;background:var(--panel);color:var(--ink);cursor:pointer;transition:background-color .15s ease-out,border-color .15s ease-out}
.filters button:hover{border-color:var(--muted)}
.filters button[aria-pressed=true]{background:var(--ink);color:var(--panel);border-color:var(--ink)}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.tablewrap{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:8px}
table{width:100%;border-collapse:collapse;font-size:.875rem}
th{text-align:left;font-weight:600;color:var(--muted);padding:10px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}
td.path{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.8125rem;overflow-wrap:anywhere;min-width:12ch}
tr.v-block{background:var(--block-bg)}tr.v-review{background:var(--review-bg)}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;border:1px solid currentColor;font-size:.75rem;font-weight:600;white-space:nowrap}
.c-public{color:var(--public)}.c-private{color:var(--private)}.c-never{color:var(--never)}
.v-ok .verdict{color:var(--ok)}.v-review .verdict{color:var(--review)}.v-block .verdict{color:var(--block)}.v-excluded .verdict{color:var(--never)}
.verdict{font-weight:600;white-space:nowrap}
.finding{display:block;color:var(--muted);font-size:.8125rem}
.empty{padding:32px 12px;text-align:center;color:var(--muted)}
.foot{color:var(--muted);font-size:.8125rem;margin-top:16px;max-width:75ch}
@media (max-width:640px){main{padding:16px}header{padding:16px 16px 0}th:nth-child(2),td:nth-child(2){display:none}}
"#;

const SCRIPT: &str = r#"
document.querySelectorAll('.filters button').forEach(function(b){b.addEventListener('click',function(){
var f=b.getAttribute('data-filter');document.querySelectorAll('.filters button').forEach(function(x){x.setAttribute('aria-pressed',x===b?'true':'false')});
var shown=0;document.querySelectorAll('tbody tr[data-v]').forEach(function(r){var on=f==='all'||(f==='attention'?r.getAttribute('data-v')!=='ok'&&r.getAttribute('data-v')!=='excluded':r.getAttribute('data-c')===f);r.hidden=!on;if(on)shown++});
document.getElementById('empty').hidden=shown!==0;});});
"#;

fn class_name(c: Class) -> &'static str {
    match c {
        Class::Public => "public",
        Class::Private => "private",
        Class::Never => "never",
    }
}

fn verdict_name(v: Verdict) -> (&'static str, &'static str) {
    match v {
        Verdict::Ok => ("ok", "OK"),
        Verdict::Review => ("review", "Review"),
        Verdict::Block => ("block", "Blocked"),
        Verdict::Excluded => ("excluded", "Not stored"),
    }
}

fn pct(n: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        n as f64 * 100.0 / total as f64
    }
}

/// Renders the full HTML page.
pub fn render(title: &str, reports: &[FileReport], s: &Summary) -> String {
    let script_hash = base64(&Sha256::digest(SCRIPT.as_bytes()));
    let mut h = String::with_capacity(4096 + reports.len() * 300);
    h.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    h.push_str(&format!(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script_hash}'\">"
    ));
    h.push_str(&format!(
        "<title>Visibility: {}</title><style>{STYLE}</style></head><body>",
        escape(title)
    ));
    h.push_str(&format!(
        "<header><h1>What {} publishes</h1><p class=\"sub\">Public files are readable by anyone. Private files reach the server only as ciphertext. Not-stored files never leave this machine.</p>",
        escape(title)
    ));
    h.push_str(&format!(
        "<div class=\"strip\" role=\"img\" aria-label=\"{} public, {} private, {} not stored\"><span class=\"s-public\" style=\"flex:{:.3}\"></span><span class=\"s-private\" style=\"flex:{:.3}\"></span><span class=\"s-never\" style=\"flex:{:.3}\"></span></div></header>",
        s.public, s.private, s.never,
        pct(s.public, s.files), pct(s.private, s.files), pct(s.never, s.files)
    ));
    h.push_str("<main><ul class=\"totals\">");
    for (n, label, var) in [
        (s.public, "public", "--public"),
        (s.private, "private", "--private"),
        (s.never, "not stored", "--never"),
        (s.review, "need review", "--review"),
        (s.blocked, "blocked", "--block"),
    ] {
        h.push_str(&format!(
            "<li><span class=\"dot\" style=\"background:var({var})\"></span><b>{n}</b>{label}</li>"
        ));
    }
    h.push_str("</ul>");
    let attention = s.review + s.blocked;
    let (all_pressed, att_pressed) = if attention > 0 {
        ("false", "true")
    } else {
        ("true", "false")
    };
    h.push_str(&format!(
        "<div class=\"filters\" role=\"group\" aria-label=\"Filter files\"><button type=\"button\" data-filter=\"attention\" aria-pressed=\"{att_pressed}\">Needs attention ({attention})</button><button type=\"button\" data-filter=\"all\" aria-pressed=\"{all_pressed}\">All files ({})</button><button type=\"button\" data-filter=\"public\" aria-pressed=\"false\">Public</button><button type=\"button\" data-filter=\"private\" aria-pressed=\"false\">Private</button><button type=\"button\" data-filter=\"never\" aria-pressed=\"false\">Not stored</button></div>",
        s.files
    ));
    h.push_str("<div class=\"tablewrap\"><table><thead><tr><th scope=\"col\">Path</th><th scope=\"col\">Visibility</th><th scope=\"col\">Status</th><th scope=\"col\">Why</th></tr></thead><tbody>");
    for r in reports {
        let c = class_name(r.class);
        let (v, vlabel) = verdict_name(r.verdict);
        let hidden = attention > 0 && matches!(r.verdict, Verdict::Ok | Verdict::Excluded);
        h.push_str(&format!(
            "<tr class=\"v-{v}\" data-v=\"{v}\" data-c=\"{c}\"{}><td class=\"path\">{}</td><td><span class=\"badge c-{c}\">{}</span></td><td class=\"verdict\">{vlabel}</td><td>{}",
            if hidden { " hidden" } else { "" },
            // Let long paths wrap after a `/` rather than mid-name.
            escape(&r.path).replace('/', "/<wbr>"),
            if c == "never" { "not stored" } else { c },
            escape(&r.reason)
        ));
        for f in &r.findings {
            h.push_str(&format!(
                "<span class=\"finding\">{} at line {}, column {}</span>",
                escape(f.kind),
                f.line,
                f.column
            ));
        }
        if r.more > 0 {
            h.push_str(&format!(
                "<span class=\"finding\">and {} more</span>",
                r.more
            ));
        }
        h.push_str("</td></tr>");
    }
    h.push_str(&format!(
        "</tbody></table><p id=\"empty\" class=\"empty\"{}>{}</p></div>",
        if reports.is_empty() { "" } else { " hidden" },
        if reports.is_empty() {
            "No files found under this path."
        } else {
            "No files match this filter."
        }
    ));
    h.push_str("<p class=\"foot\">Findings show the kind and position of a suspected secret, never its value. The scanner matches known shapes, so a clean report is a safety net, not proof. Rules come from <code>.sc-visibility</code>; files no rule matches are private.</p>");
    h.push_str(&format!("</main><script>{SCRIPT}</script></body></html>\n"));
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Policy, check_file, summarize};

    #[test]
    fn escapes_hostile_paths() {
        let p = Policy::parse("public **").unwrap();
        let r = vec![check_file(
            &p,
            "<script>alert(1)</script>\"'.rs",
            Some(b"x"),
        )];
        let html = render("t<b>", &r, &summarize(&r));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/<wbr>script&gt;&quot;&#39;.rs"));
        assert!(html.contains("t&lt;b&gt;"));
    }

    #[test]
    fn csp_hash_matches_script() {
        let html = render("t", &[], &Summary::default());
        let want = base64(&Sha256::digest(SCRIPT.as_bytes()));
        assert!(html.contains(&format!("'sha256-{want}'")));
        assert!(html.contains("No files found"));
    }

    #[test]
    fn base64_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn never_shows_secret_values() {
        let p = Policy::parse("public **").unwrap();
        let secret = format!("ghp_{}", "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp9Oo8");
        let r = vec![check_file(&p, "a.rs", Some(secret.as_bytes()))];
        let html = render("t", &r, &summarize(&r));
        assert!(!html.contains(&secret));
        assert!(html.contains("github-token at line 1, column 1"));
    }
}
