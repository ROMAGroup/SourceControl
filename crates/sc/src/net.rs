//! Outgoing HTTPS for the parts of SourceControl that read the web and
//! GitHub. One small client with the guards every caller needs, so no
//! caller can forget one (docs/outside.md, threats T150 to T153):
//!
//! - **https only**, certificates checked against the operating system's
//!   roots, no way to turn the check off.
//! - **No internal addresses.** A host is refused if any address it resolves
//!   to is not a public one, and the connection goes to the addresses that
//!   were checked, so a name cannot change between the check and the use.
//! - **Redirects are followed here, one at a time**, and each hop passes the
//!   same checks and the caller's own rule. A caller's headers (which may
//!   hold a token) go to the first host only.
//! - **Limits** on size, time and redirects; the size counts after
//!   decompression, so a small reply cannot unpack into a huge one.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// Longest URL accepted, in bytes.
pub const MAX_URL: usize = 2048;
/// Most redirects followed.
const MAX_HOPS: usize = 5;
/// Sent as `User-Agent`: says what this is, nothing about who runs it.
const USER_AGENT: &str = concat!("SourceControl/", env!("CARGO_PKG_VERSION"));

/// Why a request was not made or did not work. Messages never hold request
/// headers.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// The address is not one this client opens.
    #[error("refused: {0}")]
    Refused(String),
    /// The caller's rule said no.
    #[error("not allowed: {0}")]
    NotAllowed(String),
    /// The other side or the connection failed.
    #[error("{0}")]
    Failed(String),
    /// Bigger than the caller asked for.
    #[error("{url} is larger than the limit of {limit} bytes")]
    TooLarge {
        /// What was fetched.
        url: String,
        /// The limit.
        limit: u64,
    },
}

type Result<T> = std::result::Result<T, NetError>;

/// An https address, read strictly: what is checked is what is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// Lower case, no trailing dot; an IPv6 address keeps its brackets.
    pub host: String,
    /// Port, 443 unless the address names one.
    pub port: u16,
    /// Path and query, starting with `/`. Never a fragment.
    pub path: String,
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.port == 443 {
            write!(f, "https://{}{}", self.host, self.path)
        } else {
            write!(f, "https://{}:{}{}", self.host, self.port, self.path)
        }
    }
}

impl Url {
    /// Parses an absolute `https://` address. Anything two programs could
    /// read differently is refused: user names, backslashes, spaces, control
    /// characters, names that are not plain ASCII, and numbers that are not
    /// a normally written IP address (`2130706433`, `127.1`, `0x7f.1`).
    pub fn parse(text: &str) -> Result<Url> {
        Url::read(text).map_err(|why| NetError::Refused(format!("{}: {why}", shown(text))))
    }

    /// [`Url::parse`] with the reason alone: for an address a site chose,
    /// whose words must not end up in ours.
    fn read(text: &str) -> std::result::Result<Url, String> {
        let bad = |why: &str| why.to_string();
        if text.len() > MAX_URL {
            return Err(format!(
                "the address is {} bytes long, over the limit of {MAX_URL}",
                text.len()
            ));
        }
        let Some((scheme, rest)) = text.split_once("://") else {
            return Err(bad("not a full https:// address"));
        };
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(bad("only https:// addresses are opened"));
        }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let tail = tail.split('#').next().unwrap_or("");
        let path = match tail.chars().next() {
            None => "/".to_string(),
            Some('?') => format!("/{tail}"),
            Some(_) => tail.to_string(),
        };
        if let Some(c) = text.chars().find(|c| {
            c.is_whitespace() || c.is_control() || *c == '\\' || crate::text::is_format_char(*c)
        }) {
            return Err(bad(&format!("holds the character {c:?}")));
        }
        if authority.contains('@') {
            return Err(bad("user names and passwords in an address are refused"));
        }
        let (host, port) = split_port(authority).ok_or_else(|| bad("bad host or port"))?;
        let host = clean_host(host).map_err(|w| bad(&w))?;
        // http::Uri refuses non-ASCII paths; send them as UTF-8 escapes,
        // the way a browser does.
        let path = path.chars().fold(String::new(), |mut s, c| {
            if c.is_ascii() && !matches!(c, '"' | '<' | '>' | '`' | '{' | '}' | '|' | '^') {
                s.push(c);
            } else {
                for b in c.to_string().bytes() {
                    s.push_str(&format!("%{b:02X}"));
                }
            }
            s
        });
        Ok(Url { host, port, path })
    }

    /// The address a redirect to `to` leads to from here.
    pub(crate) fn join(&self, to: &str) -> std::result::Result<Url, String> {
        let to = to.trim();
        // `name:` before any `/`, `?` or `#` is a scheme, and only https is
        // opened (`Url::parse` says so for the others).
        let head = to.split(['/', '?', '#']).next().unwrap_or("");
        if head.contains(':') {
            return Url::read(to);
        }
        if let Some(rest) = to.strip_prefix("//") {
            return Url::read(&format!("https://{rest}"));
        }
        let base = format!("https://{}:{}", self.host, self.port);
        if to.starts_with('/') {
            return Url::read(&format!("{base}{to}"));
        }
        let dir = self.path.split('?').next().unwrap_or("/");
        if to.starts_with('?') {
            return Url::read(&format!("{base}{dir}{to}"));
        }
        let dir = &dir[..=dir.rfind('/').unwrap_or(0)];
        Url::read(&format!("{base}{dir}{to}"))
    }

    /// `https://host`, for messages: a path or query can hold more than an
    /// address, or words a site chose.
    pub fn site(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }

    /// Host and path without the query, for logs: a query can hold more
    /// than an address.
    pub fn without_query(&self) -> String {
        let s = self.to_string();
        match s.split_once('?') {
            Some((a, q)) => format!("{a}?({} bytes)", q.len()),
            None => s,
        }
    }
}

/// An address that cannot be read, for a message or the record: shortened,
/// printable, and without the parts that may hold a secret (a user name and
/// password, a query).
pub(crate) fn shown(text: &str) -> String {
    let text = text.split(['?', '#']).next().unwrap_or("");
    let text = match text.rsplit_once('@') {
        Some((_, host)) => format!("...@{host}"),
        None => text.to_string(),
    };
    text.chars()
        .take(120)
        .map(|c| {
            if c.is_control() || crate::text::is_format_char(c) {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

fn split_port(a: &str) -> Option<(&str, u16)> {
    let (host, port) = if a.starts_with('[') {
        let end = a.find(']')? + 1;
        let rest = &a[end..];
        (
            &a[..end],
            rest.strip_prefix(':')
                .or(rest.is_empty().then_some("443"))?,
        )
    } else {
        match a.split_once(':') {
            Some((h, p)) => (h, p),
            None => (a, "443"),
        }
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port.parse().ok()?;
    (port != 0 && !host.is_empty()).then_some((host, port))
}

/// A host in one normal form, or why it is refused.
fn clean_host(h: &str) -> std::result::Result<String, String> {
    if let Some(v6) = h.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let ip: Ipv6Addr = v6.parse().map_err(|_| "bad IPv6 address")?;
        return Ok(format!("[{ip}]"));
    }
    if !h.is_ascii() {
        return Err(
            "the host name is not plain ASCII; use its xn-- form so look-alike letters show".into(),
        );
    }
    let h = h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if h.len() > 253 || !h.split('.').all(label_ok) {
        return Err("bad host name".into());
    }
    let last = h.rsplit('.').next().unwrap_or("");
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|x| x.bytes().all(|b| b.is_ascii_hexdigit()));
    if numeric && h.parse::<Ipv4Addr>().is_err() {
        return Err("a number that is not a normally written IP address".into());
    }
    if !h.contains('.') {
        return Err("a name with no dot is a machine on the local network".into());
    }
    Ok(h)
}

/// True for an address on the public internet. Everything set aside for one
/// machine, one network, tests or documentation is not, and neither is an
/// IPv6 form that carries such an IPv4 address.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [o, p, q, _] = a.octets();
            !(o == 0
                || o == 10
                || o == 127
                || (o == 100 && (64..128).contains(&p))
                || (o == 169 && p == 254)
                || (o == 172 && (16..32).contains(&p))
                || (o == 192 && p == 168)
                || (o == 192 && p == 0 && (q == 0 || q == 2))
                || (o == 192 && p == 88 && q == 99)
                || (o == 198 && (p == 18 || p == 19))
                || (o == 198 && p == 51 && q == 100)
                || (o == 203 && p == 0 && q == 113)
                || o >= 224)
        }
        IpAddr::V6(a) => {
            if let Some(a) = inner_ip(a) {
                return is_public_ip(IpAddr::V4(a));
            }
            let s = a.segments();
            // Global unicast is 2000::/3; the rest is local, multicast or
            // unassigned. Inside it: 2001::/23 (Teredo and other special
            // uses), 2001:db8::/32 and 3fff::/20 (documentation).
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x200)
                && !(s[0] == 0x2001 && s[1] == 0xdb8)
                && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}

/// The IPv4 address that `a` is a form of, if it is one.
fn inner_ip(a: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = a.segments();
    let low = |hi: u16, lo: u16| {
        let ([a, b], [c, d]) = (hi.to_be_bytes(), lo.to_be_bytes());
        Some(Ipv4Addr::new(a, b, c, d))
    };
    let mapped = s[..5] == [0; 5] && s[5] == 0xffff; // ::ffff:a.b.c.d
    if mapped || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        low(s[6], s[7]) // NAT64
    } else if s[0] == 0x2002 {
        low(s[1], s[2]) // 6to4
    } else {
        None
    }
}

/// The addresses of this computer, by what the system says of its networks.
fn own_addresses() -> Vec<IpAddr> {
    let read = |f: &str| fs::read_to_string(f).unwrap_or_default();
    let v4 = read("/proc/net/fib_trie");
    addresses(&v4, &read("/proc/net/if_inet6"))
}

/// Whether it says so at all: every computer has this one.
pub(crate) fn knows_own() -> bool {
    own_addresses().contains(&Ipv4Addr::LOCALHOST.into())
}

fn addresses(v4: &str, v6: &str) -> Vec<IpAddr> {
    let mut all = Vec::new();
    let mut last = None;
    for l in v4.lines().map(str::trim) {
        if let Some(a) = l.strip_prefix("|-- ") {
            last = a.parse().ok();
        } else if l == "/32 host LOCAL" {
            all.extend(last.map(IpAddr::V4));
        }
    }
    all.extend(v6.lines().filter_map(|l| {
        let n = u128::from_str_radix(l.split_whitespace().next()?, 16).ok()?;
        Some(IpAddr::V6(n.into()))
    }));
    all.sort();
    all.dedup();
    all
}

/// The addresses that are closed: all that are not public, and these.
#[derive(Debug, Clone, Default)]
pub struct Closed {
    /// Each of them.
    pub ips: Vec<IpAddr>,
    /// Those that this computer has at that moment, too: it can get another
    /// one at any time.
    pub own: bool,
}

impl Closed {
    /// Why `ip` is, if it is.
    fn why(&self, ip: IpAddr) -> Option<&'static str> {
        self.why_here(ip, &if self.own { own_addresses() } else { vec![] })
    }

    /// The same on a computer that has the addresses `own`.
    fn why_here(&self, ip: IpAddr, own: &[IpAddr]) -> Option<&'static str> {
        if !is_public_ip(ip) {
            return Some("which is not on the public internet");
        }
        // However an IPv6 address carries it.
        let plain = |ip| match ip {
            IpAddr::V6(a) => inner_ip(a).map_or(ip, IpAddr::V4),
            _ => ip,
        };
        let is = |all: &[IpAddr]| all.iter().any(|c| plain(*c) == plain(ip));
        (is(&self.ips) || is(own)).then_some("which is closed to agents here (`deny-ip`)")
    }

    fn any(&self, all: &[SocketAddr]) -> Option<(IpAddr, &'static str)> {
        all.iter().find_map(|a| Some((a.ip(), self.why(a.ip())?)))
    }
}

/// Resolves names and refuses any that lead to an address that is closed.
/// The configured proxy itself is exempt: the user chose it.
#[derive(Debug)]
struct Guarded {
    inner: DefaultResolver,
    closed: Closed,
    proxy: Option<(String, u16)>,
}

impl Resolver for Guarded {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        let addrs = self.inner.resolve(uri, config, timeout)?;
        // Through a proxy only the proxy is looked up here. A page address
        // that names the proxy was refused before (`check_address`).
        let is_proxy = self
            .proxy
            .as_ref()
            .is_some_and(|(h, p)| uri.host() == Some(h) && uri.port_u16().is_none_or(|u| u == *p));
        if !is_proxy && let Some(a) = self.closed.any(&addrs) {
            let e = Internal(uri.host().unwrap_or("").into(), a.0, a.1);
            return Err(ureq::Error::Io(std::io::Error::other(e)));
        }
        Ok(addrs)
    }
}

/// A name that leads inside, found while connecting: nothing was sent. A type
/// of its own, so no words a site sends can pass for it.
#[derive(Debug, thiserror::Error)]
#[error("{0} leads to {1}, {2}")]
struct Internal(String, IpAddr, &'static str);

/// The first lines of a message up to the empty one, and nothing after it.
pub(crate) fn head(from: &mut impl Read) -> io::Result<String> {
    let mut v = vec![];
    let mut b = [0u8];
    while !v.ends_with(b"\r\n\r\n") {
        if v.len() >= 16 << 10 {
            return Err(io::Error::other("an endless answer"));
        }
        from.read_exact(&mut b)?;
        v.push(b[0]);
    }
    String::from_utf8(v).map_err(io::Error::other)
}

/// A finished reply.
#[derive(Debug)]
pub struct Reply {
    /// HTTP status.
    pub status: u16,
    /// Where it came from after redirects.
    pub url: Url,
    /// `Content-Type`, lower case, without parameters.
    pub mime: String,
    /// `charset` of the content type, lower case, or empty.
    pub charset: String,
    /// All headers, names in lower case.
    pub headers: Vec<(String, String)>,
    /// The contents.
    pub body: Vec<u8>,
    /// The contents were longer than the limit and were cut (only with
    /// [`Req::cut`]).
    pub cut: bool,
}

impl Reply {
    /// A header's value.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// One request.
#[derive(Default)]
pub struct Req<'a> {
    /// Sent to the first host only, never after a redirect to another.
    pub headers: Vec<(&'a str, String)>,
    /// A body makes it a POST.
    pub body: Option<Vec<u8>>,
    /// Most bytes to read (0: 16 MiB).
    pub limit: u64,
    /// Longer contents: keep the first `limit` bytes instead of refusing.
    pub cut: bool,
    /// Longest the whole request may take, redirects included (default:
    /// five minutes, and more for a large `limit`).
    pub time: Option<Duration>,
    /// The address is one a site gave for this request, and may be signed
    /// with a key of its own: not a secret of ours leaving.
    pub given: bool,
}

/// Where a fetch is, for whoever limits and records it.
#[derive(Debug)]
pub enum Step<'a> {
    /// This address comes next: may it be asked?
    Ask(&'a Url),
    /// It is allowed and public; the request goes out now.
    Send(&'a Url),
    /// It answered with this status and another address.
    Moved(&'a Url, u16),
}

/// The HTTPS client.
#[derive(Debug, Clone)]
pub struct Client {
    agent: ureq::Agent,
    closed: Closed,
    proxied: bool,
    proxy: Option<ureq::Proxy>,
}

impl Client {
    /// Trusts the operating system's certificate roots and uses the proxy
    /// in `HTTPS_PROXY`, if one is set.
    pub fn new() -> Result<Client> {
        Client::without(Closed::default())
    }

    /// The same, and never to one of these addresses.
    pub fn without(closed: Closed) -> Result<Client> {
        Client::through(ureq::Proxy::try_from_env(), closed)
    }

    fn through(proxy: Option<ureq::Proxy>, closed: Closed) -> Result<Client> {
        let certs = rustls_native_certs::load_native_certs();
        if certs.certs.is_empty() {
            return Err(NetError::Failed(
                "no trusted certificates found on this computer, so no site can be checked".into(),
            ));
        }
        let roots: Vec<ureq::tls::Certificate<'static>> = certs
            .certs
            .iter()
            .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
            .collect();
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::new_with_certs(&roots))
            .unversioned_rustls_crypto_provider(crate::transport::crypto_provider())
            .build();
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .user_agent(USER_AGENT)
            .tls_config(tls)
            .proxy(proxy.clone())
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .timeout_per_read(Some(Duration::from_secs(60)))
            .max_response_header_size(64 << 10)
            .build();
        let guard = Guarded {
            inner: DefaultResolver::default(),
            closed: closed.clone(),
            proxy: proxy.as_ref().map(|p| (p.host().to_string(), p.port())),
        };
        Ok(Client {
            agent: ureq::Agent::with_parts(config, DefaultConnector::default(), guard),
            closed,
            proxied: proxy.is_some(),
            proxy,
        })
    }

    /// A connection to `u`'s host, for a program in a sandbox that speaks TLS
    /// over it by itself. The same guard as for a fetch: https only, and to
    /// the public addresses that were checked. What passes is not seen here.
    pub fn tunnel(&self, u: &Url) -> Result<TcpStream> {
        let wait = Duration::from_secs(20);
        let site = u.site();
        let fail = |e: io::Error| NetError::Failed(format!("{site}: {e}"));
        check_address(u, &self.closed, self.proxied, &mut look_up)?;
        let uri = u.to_string().parse::<ureq::http::Uri>();
        let by = self.proxy.as_ref();
        let by = by.filter(|p| !uri.is_ok_and(|u| p.is_no_proxy(&u)));
        let connect = |to: Vec<SocketAddr>| {
            let mut last = io::Error::other("it has no address");
            for a in to {
                match TcpStream::connect_timeout(&a, wait) {
                    Ok(s) => return Ok(s),
                    Err(e) => last = e,
                }
            }
            Err(last)
        };
        let Some(p) = by else {
            let host = u.host.trim_matches(['[', ']']);
            let to: Vec<_> = (host, u.port).to_socket_addrs().map_err(fail)?.collect();
            // Looked up once more, so checked once more.
            if let Some(a) = self.closed.any(&to) {
                return Err(NetError::Refused(
                    Internal(host.into(), a.0, a.1).to_string(),
                ));
            }
            return connect(to).map_err(fail);
        };
        if p.protocol() != ureq::ProxyProtocol::Http {
            return Err(NetError::Failed(
                "commands in a sandbox reach the network through an http:// proxy only, and HTTPS_PROXY names another kind".into(),
            ));
        }
        let to = (p.host(), p.port()).to_socket_addrs().map_err(fail)?;
        let mut s = connect(to.collect()).map_err(fail)?;
        let at = format!("{}:{}", u.host, u.port);
        let mut ask = format!("CONNECT {at} HTTP/1.1\r\nHost: {at}\r\n");
        if let Some(name) = p.username() {
            let word = format!("{name}:{}", p.password().unwrap_or(""));
            let word = crate::github::base64(word.as_bytes());
            ask.push_str(&format!("Proxy-Authorization: Basic {word}\r\n"));
        }
        ask.push_str("\r\n");
        s.set_read_timeout(Some(wait)).map_err(fail)?;
        s.write_all(ask.as_bytes()).map_err(fail)?;
        let head = head(&mut s).map_err(fail)?;
        let status = head.split(' ').nth(1).unwrap_or("");
        if !(status.len() == 3 && status.starts_with('2')) {
            return Err(NetError::Failed(format!(
                "{site}: the proxy answered {}",
                crate::access::clean_line(head.lines().next().unwrap_or("nothing"))
            )));
        }
        s.set_read_timeout(None).map_err(fail)?;
        Ok(s)
    }

    /// Fetches `url`, telling `step` before every request, redirects
    /// included, and after every redirect; an error from it stops the fetch.
    pub fn fetch(
        &self,
        url: &Url,
        req: &Req,
        step: &mut dyn FnMut(Step<'_>) -> std::result::Result<(), String>,
    ) -> Result<Reply> {
        let limit = if req.limit == 0 { 16 << 20 } else { req.limit };
        // A slow drip must not hold a command forever: a floor of about
        // 100 KB a second on top of five minutes.
        let time = req
            .time
            .unwrap_or(Duration::from_secs(300 + limit / 100_000));
        let deadline = Instant::now() + time;
        let mut at = url.clone();
        let mut strayed = false;
        for hop in 0..=MAX_HOPS {
            step(Step::Ask(&at)).map_err(NetError::NotAllowed)?;
            check_address(&at, &self.closed, self.proxied, &mut look_up)?;
            step(Step::Send(&at)).map_err(NetError::NotAllowed)?;
            // Once another host was involved, headers never go out again,
            // not even back to the first one.
            strayed |= at.host != url.host || at.port != url.port;
            let mut b = ureq::http::Request::builder().uri(at.to_string());
            if !strayed {
                for (k, v) in &req.headers {
                    b = b.header(*k, v);
                }
            }
            let site = at.site();
            let fail = |e: ureq::Error| failed(&site, e);
            let built = |e: ureq::http::Error| NetError::Failed(format!("{site}: {e}"));
            // The time limit is the library's too, checked at every wait for
            // the network: unpacking can wait many times inside one read.
            let left = Some(deadline.saturating_duration_since(Instant::now()));
            let mut res = match &req.body {
                Some(body) if hop == 0 => {
                    let r = b.method("POST").body(&body[..]).map_err(built)?;
                    let r = self.agent.configure_request(r).timeout_global(left).build();
                    self.agent.run(r).map_err(fail)?
                }
                _ => {
                    let r = b.method("GET").body(()).map_err(built)?;
                    let r = self.agent.configure_request(r).timeout_global(left).build();
                    self.agent.run(r).map_err(fail)?
                }
            };
            let status = res.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308)
                && let Some(to) = res.headers().get("location").and_then(|v| v.to_str().ok())
            {
                step(Step::Moved(&at, status)).map_err(NetError::NotAllowed)?;
                if req.body.is_some() {
                    return Err(NetError::Failed(format!(
                        "{site} redirected a request that sends data; not followed"
                    )));
                }
                at = at.join(to).map_err(|why| {
                    NetError::Refused(format!(
                        "{site} redirects to an address that is refused: {why}"
                    ))
                })?;
                continue;
            }
            let headers: Vec<(String, String)> = res
                .headers()
                .iter()
                .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
                .collect();
            let ct = headers
                .iter()
                .find(|(k, _)| k == "content-type")
                .map(|(_, v)| v.to_ascii_lowercase())
                .unwrap_or_default();
            let mut parts = ct.split(';').map(str::trim);
            let mime = parts.next().unwrap_or("").to_string();
            let charset = parts
                .find_map(|p| p.strip_prefix("charset="))
                .unwrap_or("")
                .trim_matches('"')
                .to_string();
            let mut body = Vec::new();
            let mut r = res.body_mut().with_config().limit(u64::MAX).reader();
            let mut buf = vec![0u8; 64 << 10];
            let mut cut = false;
            loop {
                let n = r
                    .read(&mut buf)
                    .map_err(|e| NetError::Failed(format!("{site}: the reply broke off: {e}")))?;
                if n == 0 {
                    break;
                }
                let room = (limit - body.len() as u64).min(n as u64) as usize;
                body.extend_from_slice(&buf[..room]);
                if room < n {
                    if !req.cut {
                        return Err(NetError::TooLarge { url: site, limit });
                    }
                    cut = true;
                    break;
                }
                if Instant::now() > deadline {
                    return Err(NetError::Failed(format!("{site}: took too long")));
                }
            }
            return Ok(Reply {
                status,
                url: at,
                mime,
                charset,
                headers,
                body,
                cut,
            });
        }
        Err(NetError::Failed(format!(
            "{} redirected more than {MAX_HOPS} times",
            url.site()
        )))
    }
}

/// What this computer says a name's addresses are.
///
/// The tests' stand-in for the internet is a proxy with names that exist, such
/// as `api.github.com`, and some networks have those lead inside. A test says
/// which it answers for, and those are not looked up. Only a build for
/// developers has this, never one that is given out, and what is connected to
/// without a proxy is looked up and checked in either (issue #121).
fn look_up(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    #[cfg(debug_assertions)]
    if std::env::var("SC_TEST_NAMES").is_ok_and(|all| all.split(' ').any(|n| n == host)) {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    Ok((host, port).to_socket_addrs()?.collect())
}

/// Refuses an address that is closed. Without a
/// proxy the resolver checks again what it connects to; through one, the
/// proxy does the connecting, so this is the check: a name this computer
/// cannot resolve is left to the proxy.
fn check_address(
    u: &Url,
    closed: &Closed,
    proxied: bool,
    look_up: &mut dyn FnMut(&str, u16) -> std::io::Result<Vec<SocketAddr>>,
) -> Result<()> {
    let bare = u.host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if let Some(why) = closed.why(ip) {
            return Err(NetError::Refused(format!(
                "{} {}",
                u.site(),
                why.trim_start_matches("which ")
            )));
        }
        return Ok(());
    }
    if u.host == "localhost" || u.host.ends_with(".localhost") || u.host.ends_with(".internal") {
        return Err(NetError::Refused(format!(
            "{} is not on the public internet",
            u.site()
        )));
    }
    if proxied
        && let Ok(addrs) = look_up(&u.host, u.port)
        && let Some(a) = closed.any(&addrs)
    {
        return Err(NetError::Refused(
            Internal(u.host.clone(), a.0, a.1).to_string(),
        ));
    }
    Ok(())
}

fn failed(at: &str, e: ureq::Error) -> NetError {
    match e {
        ureq::Error::ConnectProxyFailed(m) => NetError::Failed(format!(
            "{at}: the proxy this network goes through did not let it pass ({m})"
        )),
        ureq::Error::Io(e) if inside(&e).is_some() => {
            NetError::Refused(inside(&e).expect("just seen").to_string())
        }
        ureq::Error::HostNotFound => NetError::Failed(format!("{at}: no such host")),
        e => NetError::Failed(format!("{at}: {e}")),
    }
}

fn inside(e: &std::io::Error) -> Option<&Internal> {
    e.get_ref()?.downcast_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t466_the_addresses_of_this_computer_are_found() {
        let v4 = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     +-- 192.0.2.0/24 2 0 2\n        |-- 192.0.2.0\n           /24 link UNICAST\n        |-- 192.0.2.7\n           /32 host LOCAL\n        |-- 192.0.2.255\n           /32 link BROADCAST\nLocal:\n        |-- 192.0.2.7\n           /32 host LOCAL\n";
        let v6 = "20010db8000000000000000000000007 02 40 00 80 eth0\n";
        let all: Vec<String> = addresses(v4, v6).iter().map(ToString::to_string).collect();
        assert_eq!(all, ["192.0.2.7", "2001:db8::7"]);
        // A public one of its own is closed, however it is written.
        let own = ["8.8.4.4".parse().unwrap()];
        let closed = Closed::default();
        for ip in ["8.8.4.4", "::ffff:8.8.4.4"] {
            assert!(closed.why_here(ip.parse().unwrap(), &own).is_some());
        }
        assert!(closed.why_here("1.1.1.1".parse().unwrap(), &own).is_none());
        // Asked for anew each time.
        assert!(cfg!(not(target_os = "linux")) || knows_own());
    }

    #[test]
    fn t150_addresses_two_programs_could_read_differently_are_refused() {
        for bad in [
            "http://example.com/",
            "ftp://example.com/",
            "file:///etc/passwd",
            "example.com",
            "https://user@example.com/",
            "https://example.com@127.0.0.1/",
            "https://example.com\\@evil.example/",
            "https://exa mple.com/",
            "https://example.com/a\nb",
            "https://2130706433/",
            "https://0x7f.1/",
            "https://127.1/",
            "https://0177.0.0.1/",
            "https://1.2.3.4.5/",
            "https://localhost/",
            "https://intranet/",
            "https://ex\u{430}mple.com/",
            "https://example.com:0/",
            "https://example.com:99999/",
            "https://example.com:/",
            "https://[::1/",
            "https://",
            "https:///x",
            "https://a..b/",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Url::parse(&format!("https://example.com/{}", "a".repeat(MAX_URL))).is_err());
        let u = Url::parse("HTTPS://Example.COM.?q=1#frag").unwrap();
        assert_eq!(u.to_string(), "https://example.com/?q=1");
        let u = Url::parse("https://example.com:8443/a/é<b>").unwrap();
        assert_eq!(u.to_string(), "https://example.com:8443/a/%C3%A9%3Cb%3E");
    }

    #[test]
    fn t150_only_public_addresses_count_as_public() {
        for bad in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::",
            "2001:0:1::1",
            "2001:db8::1",
            "3fff::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public_ip(bad.parse().unwrap()), "{bad}");
        }
        for ok in [
            "1.1.1.1",
            "140.82.112.3",
            "172.32.0.1",
            "100.128.0.1",
            "192.0.1.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
            "2002:101:101::",
        ] {
            assert!(is_public_ip(ok.parse().unwrap()), "{ok}");
        }
    }

    /// A name is refused by what it leads to, before anything is sent.
    #[test]
    fn t150_a_name_that_leads_inside_is_refused_before_a_proxy_is_asked() {
        let u = Url::parse("https://a.example/").unwrap();
        let to = |ip: &str| {
            let a: SocketAddr = format!("{ip}:443").parse().unwrap();
            let out = "93.184.215.14:443".parse().unwrap();
            check_address(
                &u,
                &Closed {
                    ips: vec!["8.8.4.4".parse().unwrap()],
                    own: false,
                },
                true,
                &mut |_, _| Ok(vec![out, a]),
            )
        };
        assert!(to("93.184.215.15").is_ok());
        let closed = ["8.8.4.4", "[::ffff:8.8.4.4]"];
        for ip in ["127.0.0.1", "10.0.0.8", "169.254.169.254"]
            .iter()
            .chain(&closed)
        {
            assert!(matches!(to(ip), Err(NetError::Refused(_))), "{ip}");
        }
    }

    #[test]
    fn t154_limits_are_asked_before_a_name_is_looked_up() {
        // A refused name never reaches a name server. This one would be
        // refused for where it leads, if that were asked first.
        let c = Client::new().unwrap();
        let u = Url::parse("https://10.0.0.1/").unwrap();
        let r = c.fetch(&u, &Req::default(), &mut |_| Err("not listed".into()));
        assert!(matches!(r, Err(NetError::NotAllowed(_))), "{r:?}");
    }

    #[test]
    fn t150_a_name_that_leads_inside_is_refused() {
        let c = Client::through(None, Closed::default()).unwrap();
        // The address check stops `localhost` by name; this asks the layer
        // below it, which sees only what the name resolves to.
        let e = c.agent.get("https://localhost:9/").call().unwrap_err();
        let u = Url::parse("https://localhost.example/").unwrap();
        assert!(
            matches!(failed(&u.site(), e), NetError::Refused(m) if m.contains("not on the public"))
        );
    }

    #[test]
    fn redirect_targets_are_read_from_where_they_were_sent() {
        let u = Url::parse("https://a.example/x/y?q").unwrap();
        for (to, want) in [
            ("https://b.example/z", "https://b.example/z"),
            ("//b.example/z", "https://b.example/z"),
            ("/z", "https://a.example/z"),
            ("z", "https://a.example/x/z"),
            ("?r=1", "https://a.example/x/y?r=1"),
            (
                "/z?u=https://c.example/",
                "https://a.example/z?u=https://c.example/",
            ),
        ] {
            assert_eq!(u.join(to).unwrap().to_string(), want, "{to}");
        }
        assert!(u.join("http://b.example/").is_err());
        assert!(u.join("file:///etc/passwd").is_err());
        assert!(u.join("javascript:x()").is_err());
        assert!(u.join("data:text/html,x").is_err());
    }

    #[test]
    fn a_query_is_not_kept_in_logs() {
        let u = Url::parse("https://a.example/x?secret=1").unwrap();
        assert_eq!(u.without_query(), "https://a.example/x?(8 bytes)");
    }
}
