use crate::config::Config;
use crate::html::Html;
use crate::session::Session;
use crate::validate::Input;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A request, already read off the socket. Header names are lower-case.
#[derive(Default)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub raw_query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    /// The body was larger than the limit and was not read.
    pub too_large: bool,
    pub remote: String,
    pub session: Option<Session>,
}

impl Req {
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map(String::as_str).unwrap_or("")
    }

    pub fn content_type(&self) -> String {
        self.header("content-type").split(';').next().unwrap_or("").trim().to_lowercase()
    }

    /// First value of a query parameter.
    pub fn query(&self, name: &str) -> Option<String> {
        form_urlencoded::parse(self.raw_query.as_bytes()).find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
    }

    pub fn is_unsafe(&self) -> bool {
        matches!(self.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
    }
}

pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn new(status: u16, content_type: &str, body: Vec<u8>) -> Resp {
        Resp { status, headers: vec![("Content-Type".into(), content_type.into()), ("Cache-Control".into(), "no-store".into())], body }
    }

    pub fn html(status: u16, body: Html) -> Resp {
        Resp::new(status, "text/html; charset=utf-8", body.0.into_bytes())
    }

    pub fn json(status: u16, body: &Value) -> Resp {
        Resp::new(status, "application/json; charset=utf-8", body.to_string().into_bytes())
    }

    /// Only same-site relative paths. Never redirects to anything that starts with // or a scheme.
    pub fn redirect(location: &str) -> Resp {
        let mut chars = location.chars();
        let safe = chars.next() == Some('/') && !matches!(chars.next(), Some('/' | '\\'));
        Resp {
            status: 303,
            headers: vec![("Location".into(), if safe { location.into() } else { "/".into() }), ("Cache-Control".into(), "no-store".into())],
            body: Vec::new(),
        }
    }

    pub fn with(mut self, name: &str, value: impl Into<String>) -> Resp {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.headers.push((name.into(), value.into()));
        self
    }
}

pub const SECURITY_HEADERS: [(&str, &str); 8] = [
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    // same-origin so validation errors can bounce back to the form; nothing leaks to other sites.
    ("Referrer-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("X-Permitted-Cross-Domain-Policies", "none"),
];

/// The panel itself never terminates TLS; "secure" means our own proxy said so.
pub fn is_secure(cfg: &Config, req: &Req) -> bool {
    cfg.trust_proxy && req.header("x-forwarded-proto") == "https"
}

pub fn client_ip(cfg: &Config, req: &Req) -> String {
    if cfg.trust_proxy {
        // The right-most entry is the one our own proxy appended.
        if let Some(ip) = req.header("x-forwarded-for").split(',').map(str::trim).filter(|s| !s.is_empty()).last() {
            return ip.to_string();
        }
    }
    if req.remote.is_empty() { "unknown".into() } else { req.remote.clone() }
}

pub fn cookie(req: &Req, name: &str) -> Option<String> {
    req.header("cookie").split(';').find_map(|part| {
        let (k, v) = part.split_once('=')?;
        (k.trim() == name).then(|| v.trim().to_string())
    })
}

/// Parses a urlencoded body. The first value of a repeated key wins.
pub fn parse_form(body: &[u8]) -> Input {
    let mut form = Input::new();
    for (k, v) in form_urlencoded::parse(body) {
        if !form.contains_key(k.as_ref()) {
            form.insert(k.into_owned(), Value::String(v.into_owned()));
        }
    }
    form
}

/// A file sent with a multipart form: (file name as the browser gave it, contents).
pub type Upload = (String, Vec<u8>);

/// Parses multipart/form-data: text fields like a normal form, plus the first file.
pub fn parse_multipart(content_type: &str, body: &[u8]) -> Option<(Input, Option<Upload>)> {
    fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
        hay.windows(needle.len()).position(|w| w == needle)
    }
    fn param(headers: &str, key: &str) -> Option<String> {
        let start = headers.find(&format!(" {key}=\""))? + key.len() + 3;
        Some(headers[start..].split('"').next()?.to_string())
    }
    let boundary = content_type.split("boundary=").nth(1)?.split(';').next()?.trim().trim_matches('"');
    if boundary.is_empty() || boundary.len() > 70 {
        return None;
    }
    let delim = format!("--{boundary}").into_bytes();
    let (mut form, mut upload) = (Input::new(), None);
    let mut rest = &body[find(body, &delim)? + delim.len()..];
    while !rest.starts_with(b"--") {
        let end = find(rest, &delim)?;
        let part = rest[..end].strip_prefix(b"\r\n")?.strip_suffix(b"\r\n")?;
        let split = find(part, b"\r\n\r\n")?;
        let headers = String::from_utf8_lossy(&part[..split]).into_owned();
        let content = &part[split + 4..];
        let name = param(&headers, "name")?;
        match param(&headers, "filename") {
            Some(file) if upload.is_none() => upload = Some((file, content.to_vec())),
            Some(_) => {}
            None if !form.contains_key(&name) => {
                form.insert(name, Value::String(String::from_utf8_lossy(content).into_owned()));
            }
            None => {}
        }
        rest = &rest[end + delim.len()..];
    }
    Some((form, upload))
}

pub fn url_encode(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

// ---- router ---------------------------------------------------------------

pub type Params = HashMap<&'static str, i64>;

pub enum Match<'a, T> {
    None,
    MethodNotAllowed,
    Found(&'a T, Params),
}

/// Patterns are literal segments and `:name` placeholders. Every placeholder
/// is a numeric id (1–12 digits); nothing else from the path reaches a handler.
pub struct Router<T> {
    routes: Vec<(&'static str, &'static str, T)>,
}

impl<T> Default for Router<T> {
    fn default() -> Self {
        Router { routes: Vec::new() }
    }
}

impl<T> Router<T> {
    pub fn add(&mut self, method: &'static str, pattern: &'static str, route: T) {
        self.routes.push((method, pattern, route));
    }

    pub fn find(&self, method: &str, path: &str) -> Match<'_, T> {
        let mut path_matched = false;
        for (m, pattern, route) in &self.routes {
            let Some(params) = match_pattern(pattern, path) else { continue };
            path_matched = true;
            if *m == method || (method == "HEAD" && *m == "GET") {
                return Match::Found(route, params);
            }
        }
        if path_matched { Match::MethodNotAllowed } else { Match::None }
    }
}

fn match_pattern(pattern: &'static str, path: &str) -> Option<Params> {
    let path = if path.len() > 1 { path.strip_suffix('/').unwrap_or(path) } else { path };
    let mut params = Params::new();
    let (mut want, mut got) = (pattern.split('/'), path.split('/'));
    loop {
        match (want.next(), got.next()) {
            (None, None) => return Some(params),
            (Some(w), Some(g)) => match w.strip_prefix(':') {
                Some(name) if (1..=12).contains(&g.len()) && g.bytes().all(|b| b.is_ascii_digit()) => {
                    params.insert(name, g.parse().ok()?);
                }
                None if w == g => {}
                _ => return None,
            },
            _ => return None,
        }
    }
}

// ---- rate limiting (fixed window, in memory) ------------------------------

pub struct RateLimiter {
    limit: u32,
    window: Duration,
    hits: Mutex<HashMap<String, (u32, Instant)>>,
}

impl RateLimiter {
    pub fn new(limit: u32, window: Duration) -> RateLimiter {
        RateLimiter { limit, window, hits: Mutex::new(HashMap::new()) }
    }

    /// Returns true if the action is allowed.
    pub fn take(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if hits.len() > 10_000 {
            hits.retain(|_, (_, reset)| *reset > now);
        }
        let entry = hits.entry(key.to_string()).or_insert((0, now + self.window));
        if entry.1 <= now {
            *entry = (0, now + self.window);
        }
        entry.0 += 1;
        entry.0 <= self.limit
    }
}

impl<T> Router<T> {
    /// Every route as (method, pattern, route), in registration order.
    pub fn routes(&self) -> impl Iterator<Item = (&'static str, &'static str, &T)> {
        self.routes.iter().map(|(method, pattern, route)| (*method, *pattern, route))
    }
}
