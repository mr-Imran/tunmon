//! Runs the probes for one route and collects plain facts. Interpreting
//! them is `diagnose`'s job.

use crate::config::Config;
use crate::diagnose;
use crate::model::{Connector, Report, Route};
use crate::util;
use serde::Deserialize;
use std::error::Error as StdError;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const USER_AGENT: &str = concat!("tunmon/", env!("CARGO_PKG_VERSION"), " (tunnel health check)");
/// Start of an error response kept for the diagnosis.
const BODY_LIMIT: usize = 4096;
/// Enough of a 2xx page to see its title and spot an error page.
const SNIFF_LIMIT: usize = 16 * 1024;
/// How much is read when the config expects some text or JSON.
const EXPECT_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, Default, PartialEq)]
pub enum ConnectorFact {
    /// Manual targets have no local connector to inspect.
    #[default]
    NotApplicable,
    Ready(u32),
    NoEdge,
    NotRunning,
    /// Running, but its status endpoint could not be read.
    Opaque,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PublicDns {
    Ips(Vec<IpAddr>),
    NxDomain,
    NoRecords,
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub struct DnsFact {
    pub system: Result<Vec<IpAddr>, String>,
    pub public: Option<PublicDns>,
    pub ms: u64,
}

impl DnsFact {
    /// What the outside world resolves, falling back to the local answer.
    pub fn authoritative_ips(&self) -> &[IpAddr] {
        match (&self.public, &self.system) {
            (Some(PublicDns::Ips(ips)), _) => ips,
            (_, Ok(ips)) => ips,
            _ => &[],
        }
    }
}

#[derive(Debug, Clone)]
pub struct TcpOk {
    pub addr: SocketAddr,
    pub ms: u64,
}

#[derive(Debug, Clone)]
pub struct TlsOk {
    pub days_left: Option<i64>,
    pub issuer: Option<String>,
    pub ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TlsErrKind {
    Expired,
    NameMismatch,
    UnknownIssuer,
    Handshake,
}

#[derive(Debug, Clone)]
pub struct TlsErr {
    pub kind: TlsErrKind,
    pub msg: String,
}

#[derive(Debug, Clone, Default)]
pub struct HttpOk {
    pub status: u16,
    pub ms: u64,
    pub cf_ray: bool,
    pub cf_mitigated: Option<String>,
    pub location: Option<String>,
    pub ngrok_error: Option<String>,
    /// Start of the body: for error responses, and for 2xx ones when their
    /// content is checked.
    pub body: String,
    /// Only the start of the body was read.
    pub body_truncated: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum OriginErrKind {
    Refused,
    Timeout,
    Dns,
    Tls,
    Other,
}

#[derive(Debug, Clone)]
pub struct OriginErr {
    pub kind: OriginErrKind,
    pub msg: String,
    /// For refused connections: what is (not) listening on that port.
    pub listening: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub enum OriginFact {
    #[default]
    Unchecked,
    Skipped(String),
    /// `http_status:N`, `hello_world`: served by the connector itself.
    Builtin(String),
    Http {
        target: String,
        res: Result<(u16, u64), OriginErr>,
    },
    Tcp {
        target: String,
        res: Result<u64, OriginErr>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub connector: ConnectorFact,
    pub edge_skipped: Option<String>,
    pub dns: Option<DnsFact>,
    pub tcp: Option<Result<TcpOk, String>>,
    pub tls: Option<Result<TlsOk, TlsErr>>,
    pub http: Option<Result<HttpOk, String>>,
    pub origin: OriginFact,
    /// The origin's 2xx body, read when the public side was not probed
    /// but its content is checked; with whether it was cut short.
    pub origin_body: Option<(String, bool)>,
}

/// Bytes to text, undoing gzip, the one encoding servers send unasked.
fn decode(buf: &[u8], encoding: Option<&str>) -> String {
    if encoding.is_some_and(|e| e.eq_ignore_ascii_case("gzip")) {
        use std::io::Read;
        let mut out = Vec::new();
        // A body cut short still decodes up to where it stops.
        let _ = flate2::read::GzDecoder::new(buf).read_to_end(&mut out);
        return String::from_utf8_lossy(&out).into_owned();
    }
    String::from_utf8_lossy(buf).into_owned()
}

/// What a route's `service` string points at.
#[derive(Debug, Clone, PartialEq)]
pub enum Origin {
    None,
    Http(reqwest::Url),
    Tcp { host: String, port: u16 },
    Unix(String),
    Builtin(String),
    Unknown(String),
}

impl Origin {
    pub fn parse(service: &str) -> Origin {
        let s = service.trim();
        if s.is_empty() {
            return Origin::None;
        }
        if s.starts_with("http_status:") || matches!(s, "hello_world" | "hello-world" | "bastion" | "socks-proxy") {
            return Origin::Builtin(s.to_string());
        }
        if let Some(path) = s.strip_prefix("unix+tls:").or_else(|| s.strip_prefix("unix:")) {
            return Origin::Unix(path.to_string());
        }
        let Ok(url) = reqwest::Url::parse(s) else { return Origin::Unknown(s.to_string()) };
        let host = url.host_str().unwrap_or("localhost").trim_matches(|c| c == '[' || c == ']').to_string();
        match url.scheme() {
            "http" | "https" | "ws" | "wss" => {
                let mut url = url;
                let scheme = if matches!(url.scheme(), "https" | "wss") { "https" } else { "http" };
                let _ = url.set_scheme(scheme);
                Origin::Http(url)
            }
            scheme @ ("tcp" | "ssh" | "rdp" | "smb") => {
                let default = match scheme {
                    "ssh" => 22,
                    "rdp" => 3389,
                    "smb" => 445,
                    _ => 0,
                };
                match url.port().unwrap_or(default) {
                    0 => Origin::Unknown(s.to_string()),
                    port => Origin::Tcp { host, port },
                }
            }
            _ => Origin::Unknown(s.to_string()),
        }
    }

    /// Whether an HTTP status from the public side says anything about it.
    pub fn speaks_http(&self) -> bool {
        match self {
            Origin::Http(_) | Origin::Unix(_) | Origin::None | Origin::Unknown(_) => true,
            Origin::Builtin(b) => b.starts_with("http_status:") || b.starts_with("hello"),
            Origin::Tcp { .. } => false,
        }
    }
}

pub struct Checker {
    pub cfg: Arc<Config>,
    tls: TlsConnector,
    doh: reqwest::Client,
    /// Built once and shared; building a client per check costs far more
    /// than the check itself.
    origin: reqwest::Client,
    /// Only for routes with noTLSVerify; most setups never need it.
    origin_insecure: std::sync::OnceLock<reqwest::Client>,
    /// Recent public DNS answers, so a healthy name is not re-queried every round.
    dns_cache: std::sync::Mutex<std::collections::HashMap<String, (Instant, Vec<IpAddr>)>>,
}

/// How long a successful public DNS answer is reused.
const DNS_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Deserialize)]
struct DohResp {
    #[serde(rename = "Status")]
    status: u32,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

#[derive(Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    kind: u16,
    data: String,
}

/// ASCII (punycode) form of a hostname, as DNS, TLS and the Host header
/// need it: `bücher.example` becomes `xn--bcher-kva.example`.
fn ascii_host(host: &str) -> String {
    reqwest::Url::parse(&format!("https://{host}/"))
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| host.to_string())
}

fn ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

/// The whole error chain as one line; reqwest hides the cause otherwise.
fn chain(e: &(dyn StdError + 'static)) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(src) = cur {
        let s = src.to_string();
        if !out.contains(&s) {
            out.push_str(": ");
            out.push_str(&s);
        }
        cur = src.source();
    }
    out
}

fn io_kind(e: &(dyn StdError + 'static)) -> Option<std::io::ErrorKind> {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            return Some(io.kind());
        }
        cur = err.source();
    }
    None
}

fn classify_text(kind: Option<std::io::ErrorKind>, timed_out: bool, text: &str) -> OriginErrKind {
    let lower = text.to_lowercase();
    if timed_out || kind == Some(std::io::ErrorKind::TimedOut) {
        OriginErrKind::Timeout
    } else if kind == Some(std::io::ErrorKind::ConnectionRefused) || lower.contains("connection refused") {
        OriginErrKind::Refused
    } else if lower.contains("dns error") || lower.contains("failed to lookup") || lower.contains("name or service not known") {
        OriginErrKind::Dns
    } else if lower.contains("certificate")
        || lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("invalidcontenttype")
    {
        OriginErrKind::Tls
    } else {
        OriginErrKind::Other
    }
}

/// Explains a refused connection using the kernel's list of listening sockets.
fn listening_note(port: u16) -> String {
    let mut addrs: Vec<String> = util::listeners().into_iter().filter(|l| l.port == port).map(|l| l.addr.to_string()).collect();
    addrs.sort();
    addrs.dedup();
    if addrs.is_empty() {
        format!("nothing is listening on port {port}")
    } else {
        format!("port {port} is only listening on {}", addrs.join(", "))
    }
}

fn origin_client(timeout_secs: u64, insecure: bool) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(USER_AGENT)
        .danger_accept_invalid_certs(insecure)
        .pool_max_idle_per_host(0)
        .no_proxy()
        .build()
}

impl Checker {
    pub fn new(cfg: Arc<Config>) -> anyhow::Result<Checker> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let doh = reqwest::Client::builder().timeout(Duration::from_secs(4)).user_agent(USER_AGENT).build()?;
        // No idle connections are kept, so every check opens a fresh one and
        // a service that has just died is seen as refused straight away.
        Ok(Checker {
            origin: origin_client(cfg.timeout_secs, false)?,
            origin_insecure: Default::default(),
            dns_cache: Default::default(),
            cfg,
            tls: TlsConnector::from(Arc::new(tls_cfg)),
            doh,
        })
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs)
    }

    pub async fn check(&self, route: &Route, connector: Option<&Connector>) -> Report {
        let target = self.cfg.target_for(&route.hostname);
        let path = target.and_then(|t| t.path.as_deref()).unwrap_or("/");
        let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
        let origin = Origin::parse(&route.service);
        let headers: Vec<(String, String)> =
            target.map(|t| t.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default();
        let want = if target.is_some_and(|t| t.wants_body()) {
            EXPECT_LIMIT
        } else if self.cfg.detect_error_pages {
            SNIFF_LIMIT
        } else {
            0
        };

        let mut facts = Facts {
            connector: match connector {
                None => ConnectorFact::NotApplicable,
                Some(c) if !c.running => ConnectorFact::NotRunning,
                Some(c) => match c.ready_connections {
                    Some(0) => ConnectorFact::NoEdge,
                    Some(n) => ConnectorFact::Ready(n),
                    // cloudflared always reports its edge connections; when it
                    // does not, its status endpoint was out of reach. Other
                    // providers have no such count: running is all there is.
                    None if c.provider == "cloudflared" => ConnectorFact::Opaque,
                    None => ConnectorFact::Ready(1),
                },
            },
            edge_skipped: route.edge_skip_reason().map(str::to_string),
            ..Default::default()
        };

        let want_http = route.scheme != "tcp" && origin.speaks_http();
        let edge = async {
            if facts.edge_skipped.is_some() {
                return (None, None, None, None);
            }
            self.edge(route, &path, want_http, &headers, want).await
        };
        // The origin's body only matters when the public side is not probed.
        let origin_want = if facts.edge_skipped.is_some() { want } else { 0 };
        let ((dns, tcp, tls, http), (origin_fact, origin_body)) =
            tokio::join!(edge, self.origin(route, &origin, &path, &headers, origin_want));
        facts.dns = dns;
        facts.tcp = tcp;
        facts.tls = tls;
        facts.http = http;
        facts.origin = origin_fact;
        facts.origin_body = origin_body;

        diagnose::report(route, connector, &facts, &self.cfg, target)
    }

    async fn public_dns(&self, host: &str) -> PublicDns {
        let base = &self.cfg.public_dns;
        let query = |kind: &'static str| async move {
            let resp = self
                .doh
                .get(base)
                .query(&[("name", host), ("type", kind)])
                .header("accept", "application/dns-json")
                .send()
                .await
                .map_err(|e| chain(&e))?;
            resp.json::<DohResp>().await.map_err(|e| chain(&e))
        };
        let (a, aaaa) = tokio::join!(query("A"), query("AAAA"));
        let mut ips = Vec::new();
        let mut any_ok = false;
        let mut last_err = String::new();
        for res in [a, aaaa] {
            match res {
                Ok(r) if r.status == 3 => return PublicDns::NxDomain,
                Ok(r) => {
                    any_ok = true;
                    // 1 = A, 28 = AAAA; CNAMEs in the chain do not parse as addresses.
                    ips.extend(
                        r.answer.iter().filter(|a| a.kind == 1 || a.kind == 28).filter_map(|a| a.data.parse::<IpAddr>().ok()),
                    );
                }
                Err(e) => last_err = e,
            }
        }
        if !any_ok {
            PublicDns::Unavailable(last_err)
        } else if ips.is_empty() {
            PublicDns::NoRecords
        } else {
            PublicDns::Ips(ips)
        }
    }

    #[allow(clippy::type_complexity)]
    async fn edge(
        &self,
        route: &Route,
        path: &str,
        want_http: bool,
        headers: &[(String, String)],
        want: usize,
    ) -> (Option<DnsFact>, Option<Result<TcpOk, String>>, Option<Result<TlsOk, TlsErr>>, Option<Result<HttpOk, String>>) {
        let host = ascii_host(&route.hostname);
        let host = host.as_str();
        let https = route.scheme != "http";
        let port = route.port.unwrap_or(if route.scheme == "http" { 80 } else { 443 });

        let started = Instant::now();
        let system = async {
            match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, port))).await {
                Ok(Ok(addrs)) => {
                    let mut ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
                    ips.dedup();
                    if ips.is_empty() {
                        Err("no addresses returned".to_string())
                    } else {
                        Ok(ips)
                    }
                }
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("resolver timed out".to_string()),
            }
        };
        let cached = self
            .dns_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(host)
            .filter(|(at, _)| at.elapsed() < DNS_CACHE_TTL)
            .map(|(_, ips)| ips.clone());
        let public = async {
            if self.cfg.public_dns.is_empty() {
                None
            } else if let Some(ips) = &cached {
                Some(PublicDns::Ips(ips.clone()))
            } else {
                Some(self.public_dns(host).await)
            }
        };
        let (system, mut public) = tokio::join!(system, public);
        // A cached answer is only trusted while the local resolver agrees
        // the name exists; otherwise ask again.
        if cached.is_some() && system.is_err() {
            public = Some(self.public_dns(host).await);
        }
        {
            let mut cache = self.dns_cache.lock().unwrap_or_else(|e| e.into_inner());
            match &public {
                Some(PublicDns::Ips(ips)) if cached.is_none() || system.is_err() => {
                    cache.insert(host.to_string(), (Instant::now(), ips.clone()));
                }
                Some(PublicDns::Ips(_)) | None => {}
                Some(_) => {
                    cache.remove(host);
                }
            }
        }
        let dns = DnsFact { system, public, ms: ms(started) };

        // Prefer the local answer; fall back to the public one so a broken
        // local resolver does not hide whether the tunnel itself works.
        let mut ips: Vec<IpAddr> = match (&dns.system, &dns.public) {
            (Ok(ips), _) => ips.clone(),
            (Err(_), Some(PublicDns::Ips(ips))) => ips.clone(),
            _ => return (Some(dns), None, None, None),
        };
        ips.sort_by_key(|ip| ip.is_ipv6());

        let started = Instant::now();
        let mut connected = None;
        let mut last_err = String::from("no address to connect to");
        for ip in ips.iter().take(3) {
            let addr = SocketAddr::new(*ip, port);
            match tokio::time::timeout(Duration::from_secs(5).min(self.timeout()), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    connected = Some((stream, addr));
                    break;
                }
                Ok(Err(e)) => last_err = format!("{addr}: {e}"),
                Err(_) => last_err = format!("{addr}: connection timed out"),
            }
        }
        let Some((stream, addr)) = connected else {
            return (Some(dns), Some(Err(last_err)), None, None);
        };
        let tcp = Some(Ok(TcpOk { addr, ms: ms(started) }));

        let default_port = if https { 443 } else { 80 };
        let authority = if port == default_port { host.to_string() } else { format!("{host}:{port}") };

        // The request goes over the connection that was just tested, so the
        // whole check costs one TCP connect and one TLS handshake, and the
        // timing still covers the full path a new visitor would take.
        if https && route.scheme != "tcp" {
            match self.handshake(host, stream).await {
                Err(e) => (Some(dns), tcp, Some(Err(e)), None),
                Ok((ok, _)) if !want_http => (Some(dns), tcp, Some(Ok(ok)), None),
                Ok((ok, secure)) => {
                    let http = self.http_get(secure, &authority, path, started, headers, want).await;
                    (Some(dns), tcp, Some(Ok(ok)), Some(http))
                }
            }
        } else if want_http {
            let http = self.http_get(stream, &authority, path, started, headers, want).await;
            (Some(dns), tcp, None, Some(http))
        } else {
            (Some(dns), tcp, None, None)
        }
    }

    async fn handshake(
        &self,
        host: &str,
        stream: TcpStream,
    ) -> Result<(TlsOk, tokio_rustls::client::TlsStream<TcpStream>), TlsErr> {
        let started = Instant::now();
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| TlsErr { kind: TlsErrKind::Handshake, msg: e.to_string() })?;
        let conn = match tokio::time::timeout(self.timeout(), self.tls.connect(name, stream)).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                let debug = format!("{e:?}");
                let kind = if debug.contains("Expired") {
                    TlsErrKind::Expired
                } else if debug.contains("NotValidForName") {
                    TlsErrKind::NameMismatch
                } else if debug.contains("UnknownIssuer") {
                    TlsErrKind::UnknownIssuer
                } else {
                    TlsErrKind::Handshake
                };
                return Err(TlsErr { kind, msg: e.to_string() });
            }
            Err(_) => return Err(TlsErr { kind: TlsErrKind::Handshake, msg: "handshake timed out".into() }),
        };
        let mut ok = TlsOk { days_left: None, issuer: None, ms: ms(started) };
        if let Some(cert) = conn.get_ref().1.peer_certificates().and_then(|c| c.first()) {
            if let Ok((_, parsed)) = x509_parser::parse_x509_certificate(cert.as_ref()) {
                let left = parsed.validity().not_after.timestamp() - util::now() as i64;
                ok.days_left = Some(left.div_euclid(86_400));
                ok.issuer = parsed.issuer().iter_organization().next().and_then(|o| o.as_str().ok()).map(str::to_string);
            }
        }
        Ok((ok, conn))
    }

    /// One GET over an already-open connection. Only the headers are read,
    /// plus the start of the body for error responses and, up to `want`
    /// bytes, for successful ones; the connection is then dropped instead of
    /// downloading the whole page.
    async fn http_get<S>(
        &self,
        io: S,
        authority: &str,
        path: &str,
        started: Instant,
        headers: &[(String, String)],
        want: usize,
    ) -> Result<HttpOk, String>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        use http_body_util::BodyExt;
        let exchange = async {
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io)).await.map_err(|e| chain(&e))?;
            let driver = tokio::spawn(conn);
            let mut builder = hyper::Request::builder()
                .method("GET")
                .uri(path)
                .header("host", authority)
                .header("user-agent", USER_AGENT)
                .header("accept", "*/*")
                .header("connection", "close");
            for (k, v) in headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            let request = builder.body(http_body_util::Empty::<hyper::body::Bytes>::new()).map_err(|e| e.to_string())?;
            let result = async {
                let resp = sender.send_request(request).await.map_err(|e| chain(&e))?;
                let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
                let mut ok = HttpOk {
                    status: resp.status().as_u16(),
                    ms: ms(started),
                    cf_ray: resp.headers().contains_key("cf-ray"),
                    cf_mitigated: header("cf-mitigated"),
                    location: header("location"),
                    ngrok_error: header("ngrok-error-code"),
                    body: String::new(),
                    body_truncated: false,
                };
                let limit = match ok.status {
                    400.. => BODY_LIMIT,
                    200..=299 => want,
                    _ => 0,
                };
                if limit > 0 {
                    let encoding = header("content-encoding");
                    let mut body = resp.into_body();
                    let mut buf = Vec::new();
                    let mut ended = false;
                    while buf.len() < limit {
                        match body.frame().await {
                            Some(Ok(frame)) => {
                                if let Some(data) = frame.data_ref() {
                                    buf.extend_from_slice(data);
                                }
                            }
                            _ => {
                                ended = true;
                                break;
                            }
                        }
                    }
                    ok.body_truncated = !ended || buf.len() > limit;
                    buf.truncate(limit);
                    ok.body = decode(&buf, encoding.as_deref());
                }
                Ok::<_, String>(ok)
            }
            .await;
            driver.abort();
            result
        };
        match tokio::time::timeout(self.timeout(), exchange).await {
            Ok(res) => res,
            Err(_) => Err(format!("no response within {}s", self.cfg.timeout_secs)),
        }
    }

    async fn origin(
        &self,
        route: &Route,
        origin: &Origin,
        path: &str,
        headers: &[(String, String)],
        want: usize,
    ) -> (OriginFact, Option<(String, bool)>) {
        if let Origin::Http(base) = origin {
            let mut url = base.clone();
            url.set_path(path);
            url.set_query(None);
            let target = format!("{}://{}", base.scheme(), base.authority());
            let mut body = None;
            let res = match self.origin_request(route, &url, headers, want).await {
                Ok((status, ms, b)) => {
                    body = b;
                    Ok((status, ms))
                }
                Err((kind, msg)) => {
                    let listening =
                        (kind == OriginErrKind::Refused).then(|| base.port_or_known_default().map(listening_note)).flatten();
                    Err(OriginErr { kind, msg, listening })
                }
            };
            return (OriginFact::Http { target, res }, body);
        }
        let fact = match origin {
            Origin::None => OriginFact::Skipped("no local origin configured".into()),
            Origin::Unknown(s) => OriginFact::Skipped(format!("don't know how to check `{s}`")),
            Origin::Builtin(b) => OriginFact::Builtin(b.clone()),
            Origin::Unix(p) => {
                let started = Instant::now();
                let res = match tokio::net::UnixStream::connect(p).await {
                    Ok(_) => Ok(ms(started)),
                    Err(e) => Err(OriginErr {
                        kind: classify_text(Some(e.kind()), false, &e.to_string()),
                        msg: e.to_string(),
                        listening: None,
                    }),
                };
                OriginFact::Tcp { target: format!("unix:{p}"), res }
            }
            Origin::Tcp { host, port } => {
                let started = Instant::now();
                let target = format!("{host}:{port}");
                let res = match tokio::time::timeout(self.timeout(), TcpStream::connect((host.as_str(), *port))).await {
                    Ok(Ok(_)) => Ok(ms(started)),
                    Ok(Err(e)) => {
                        let kind = classify_text(Some(e.kind()), false, &e.to_string());
                        let listening = (kind == OriginErrKind::Refused).then(|| listening_note(*port));
                        Err(OriginErr { kind, msg: e.to_string(), listening })
                    }
                    Err(_) => {
                        Err(OriginErr { kind: OriginErrKind::Timeout, msg: "connection timed out".into(), listening: None })
                    }
                };
                OriginFact::Tcp { target, res }
            }
            Origin::Http(_) => unreachable!("handled above"),
        };
        (fact, None)
    }

    /// Asks the local service the same way the connector would: directly,
    /// with the public hostname as the Host header.
    #[allow(clippy::type_complexity)]
    async fn origin_request(
        &self,
        route: &Route,
        url: &reqwest::Url,
        headers: &[(String, String)],
        want: usize,
    ) -> Result<(u16, u64, Option<(String, bool)>), (OriginErrKind, String)> {
        let client = if route.no_tls_verify {
            self.origin_insecure.get_or_init(|| origin_client(self.cfg.timeout_secs, true).unwrap_or_default())
        } else {
            &self.origin
        };
        let mut req = client.get(url.clone());
        let host_header = route
            .host_header
            .clone()
            .or_else(|| (!route.hostname.is_empty() && !route.hostname.contains('*')).then(|| ascii_host(&route.hostname)));
        if let Some(h) = host_header {
            req = req.header("host", h);
        }
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let started = Instant::now();
        match req.send().await {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let took = ms(started);
                let mut body = None;
                if want > 0 && (200..300).contains(&status) {
                    let encoding = resp.headers().get("content-encoding").and_then(|v| v.to_str().ok()).map(str::to_string);
                    let mut buf = Vec::new();
                    let mut ended = false;
                    while buf.len() < want {
                        match resp.chunk().await {
                            Ok(Some(c)) => buf.extend_from_slice(&c),
                            _ => {
                                ended = true;
                                break;
                            }
                        }
                    }
                    let cut = !ended || buf.len() > want;
                    buf.truncate(want);
                    body = Some((decode(&buf, encoding.as_deref()), cut));
                }
                Ok((status, took, body))
            }
            Err(e) => {
                let text = chain(&e);
                Err((classify_text(io_kind(&e), e.is_timeout(), &text), text))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_parsing() {
        assert_eq!(Origin::parse(""), Origin::None);
        assert_eq!(Origin::parse("http_status:404"), Origin::Builtin("http_status:404".into()));
        assert_eq!(Origin::parse("hello_world"), Origin::Builtin("hello_world".into()));
        assert_eq!(Origin::parse("unix:/run/app.sock"), Origin::Unix("/run/app.sock".into()));
        assert_eq!(Origin::parse("ssh://localhost"), Origin::Tcp { host: "localhost".into(), port: 22 });
        assert_eq!(Origin::parse("tcp://10.0.0.5:5432"), Origin::Tcp { host: "10.0.0.5".into(), port: 5432 });
        assert!(matches!(Origin::parse("tcp://nohost"), Origin::Unknown(_)));
        match Origin::parse("http://localhost:3000") {
            Origin::Http(u) => assert_eq!((u.scheme(), u.port()), ("http", Some(3000))),
            other => panic!("{other:?}"),
        }
        match Origin::parse("wss://localhost:9443") {
            Origin::Http(u) => assert_eq!(u.scheme(), "https"),
            other => panic!("{other:?}"),
        }
        assert!(!Origin::parse("ssh://localhost").speaks_http());
        assert!(Origin::parse("http_status:404").speaks_http());
        assert!(!Origin::parse("bastion").speaks_http());
    }

    #[test]
    fn international_hostnames_become_punycode() {
        assert_eq!(ascii_host("bücher.example"), "xn--bcher-kva.example");
        assert_eq!(ascii_host("app.example.com"), "app.example.com");
    }

    #[test]
    fn error_classification() {
        use std::io::ErrorKind::*;
        assert_eq!(classify_text(Some(ConnectionRefused), false, "x"), OriginErrKind::Refused);
        assert_eq!(classify_text(None, true, "x"), OriginErrKind::Timeout);
        assert_eq!(classify_text(None, false, "client error (Connect): dns error: failed to lookup address"), OriginErrKind::Dns);
        assert_eq!(classify_text(None, false, "invalid peer certificate: UnknownIssuer"), OriginErrKind::Tls);
        assert_eq!(classify_text(None, false, "received corrupt message of type InvalidContentType"), OriginErrKind::Tls);
        assert_eq!(classify_text(None, false, "connection reset by peer"), OriginErrKind::Other);
    }

    #[test]
    fn dns_prefers_public_answer_for_judgement() {
        let local: IpAddr = "192.168.1.5".parse().unwrap();
        let public: IpAddr = "104.16.132.229".parse().unwrap();
        let f = DnsFact { system: Ok(vec![local]), public: Some(PublicDns::Ips(vec![public])), ms: 1 };
        assert_eq!(f.authoritative_ips(), &[public]);
        let f = DnsFact { system: Ok(vec![local]), public: Some(PublicDns::Unavailable("x".into())), ms: 1 };
        assert_eq!(f.authoritative_ips(), &[local]);
    }
}
