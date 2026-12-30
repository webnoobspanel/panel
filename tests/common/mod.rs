// Test harness: a panel on a throwaway data directory, driven through
// `App::handle`, the same function the HTTP listener calls.
#![allow(dead_code)]

use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use webnoobs_panel::config::Config;
use webnoobs_panel::crypto::hash_password;
use webnoobs_panel::http::{Req, Resp};
use webnoobs_panel::sys::now;
use webnoobs_panel::App;

pub const HOST: &str = "127.0.0.1:8443";
pub const BASE: &str = "http://127.0.0.1:8443";

pub struct Site {
    pub app: App,
    pub dir: PathBuf,
}

pub fn site() -> Site {
    site_with(|_| {})
}

pub fn site_with(tweak: impl FnOnce(&mut Config)) -> Site {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("wn-test-{}-{}-{}", std::process::id(), now(), N.fetch_add(1, Ordering::Relaxed)));
    let mut cfg = Config::for_dir(&dir);
    // The suites log in far more often than a person would; the limit has its own test.
    cfg.login_ip_limit = 10_000;
    tweak(&mut cfg);
    Site { app: App::new(cfg).expect("app starts"), dir }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn password_of(username: &str) -> String {
    format!("{username} long password!")
}

impl Site {
    /// Adds a user whose password is "<username> long password!".
    pub fn user(&self, username: &str, role: &str) -> i64 {
        let db = self.app.db();
        db.execute(
            "INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
            rusqlite::params![username, format!("{username}@example.com"), hash_password(&password_of(username)), role, now()],
        )
        .unwrap();
        db.last_insert_rowid()
    }

    pub fn count(&self, sql: &str) -> i64 {
        self.app.db().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    pub fn text(&self, sql: &str) -> String {
        self.app.db().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    pub fn exec(&self, sql: &str) {
        self.app.db().execute(sql, []).unwrap();
    }

    pub fn generated(&self, kind: &str) -> Vec<(String, String)> {
        let dir = self.dir.join("generated").join(kind);
        let mut files: Vec<(String, String)> = std::fs::read_dir(dir)
            .map(|rd| rd.flatten().map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read_to_string(e.path()).unwrap())).collect())
            .unwrap_or_default();
        files.sort();
        files
    }

    pub fn client(&self) -> Client<'_> {
        Client { site: self, cookie: String::new(), csrf: String::new(), lang: String::new() }
    }

    /// A signed-in browser.
    pub fn login(&self, username: &str) -> Client<'_> {
        let mut c = self.client();
        let r = c.post("/login", &[("username", username), ("password", &password_of(username))]);
        assert_eq!(r.status, 303, "login as {username}");
        c.get("/");
        c
    }
}

pub struct Reply {
    pub status: u16,
    pub text: String,
    pub headers: Vec<(String, String)>,
}

impl Reply {
    pub fn from(resp: Resp) -> Reply {
        Reply { status: resp.status, text: String::from_utf8_lossy(&resp.body).into_owned(), headers: resp.headers }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn location(&self) -> &str {
        self.header("location").unwrap_or("")
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
}

/// The text between two markers, e.g. between(page, r#"id="x">"#, "<").
pub fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let len = text[from..].find(end)?;
    Some(&text[from..from + len])
}

pub fn request(method: &str, url: &str) -> Req {
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let mut req = Req { method: method.into(), path: path.into(), raw_query: query.into(), remote: "127.0.0.1".into(), ..Req::default() };
    req.headers.insert("host".into(), HOST.into());
    req
}

pub fn encode(form: &[(&str, &str)]) -> Vec<u8> {
    form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish().into_bytes()
}

/// A browser: keeps the session cookie and the CSRF token of the last page it saw.
pub struct Client<'a> {
    pub site: &'a Site,
    pub cookie: String,
    pub csrf: String,
    /// Sent as Accept-Language when not empty.
    pub lang: String,
}

impl Client<'_> {
    /// `origin`: what the browser would send as Origin (None = no header at all).
    pub fn send(&mut self, method: &str, url: &str, form: Option<&[(&str, &str)]>, origin: Option<&str>, extra: &[(&str, &str)]) -> Reply {
        let mut req = request(method, url);
        if !self.cookie.is_empty() {
            req.headers.insert("cookie".into(), self.cookie.clone());
        }
        if let Some(o) = origin {
            req.headers.insert("origin".into(), o.into());
        }
        if let Some(form) = form {
            req.headers.insert("content-type".into(), "application/x-www-form-urlencoded".into());
            req.body = encode(form);
        }
        if !self.lang.is_empty() {
            req.headers.insert("accept-language".into(), self.lang.clone());
        }
        for (k, v) in extra {
            req.headers.insert(k.to_string(), v.to_string());
        }
        let reply = Reply::from(self.site.app.handle(req));
        if let Some(set) = reply.header("set-cookie").filter(|c| c.contains("wn_session=")) {
            let pair = set.split(';').next().unwrap_or("");
            self.cookie = if pair.ends_with('=') { String::new() } else { pair.to_string() };
        }
        if let Some(token) = between(&reply.text, r#"name="_csrf" value=""#, "\"") {
            self.csrf = token.to_string();
        }
        reply
    }

    /// Posts a multipart form with one file, the way a browser's file input does.
    pub fn upload(&mut self, url: &str, fields: &[(&str, &str)], file_name: &str, contents: &[u8]) -> Reply {
        let mut body = Vec::new();
        let csrf = self.csrf.clone();
        for (k, v) in [("_csrf", csrf.as_str())].iter().chain(fields) {
            body.extend(format!("--XbX\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n").bytes());
        }
        body.extend(format!("--XbX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").bytes());
        body.extend(contents);
        body.extend(b"\r\n--XbX--\r\n");
        let mut req = request("POST", url);
        req.headers.insert("cookie".into(), self.cookie.clone());
        req.headers.insert("origin".into(), BASE.into());
        req.headers.insert("content-type".into(), "multipart/form-data; boundary=XbX".into());
        req.body = body;
        Reply::from(self.site.app.handle(req))
    }

    pub fn get(&mut self, url: &str) -> Reply {
        self.send("GET", url, None, Some(BASE), &[])
    }

    /// Posts a form with the CSRF token of the last page.
    pub fn post(&mut self, url: &str, form: &[(&str, &str)]) -> Reply {
        let csrf = self.csrf.clone();
        let mut fields = vec![("_csrf", csrf.as_str())];
        fields.extend_from_slice(form);
        self.send("POST", url, Some(&fields), Some(BASE), &[])
    }

    /// Creates an API token through the account page, as a user would. None if the form was refused.
    pub fn api_token(&mut self, password: &str, extra: &[(&str, &str)]) -> Option<String> {
        self.get("/account");
        let mut fields = vec![("name", "test"), ("password", password)];
        fields.extend_from_slice(extra);
        let page = self.post("/account/tokens", &fields);
        between(&page.text, r#"id="api-token">"#, "<").map(str::to_string)
    }
}

/// One API call. `body`: a JSON value, or a raw string to send as-is.
pub fn api(site: &Site, token: Option<&str>, method: &str, url: &str, body: Option<Value>, headers: &[(&str, &str)]) -> Reply {
    let mut req = request(method, &format!("/api/v1{url}"));
    if let Some(t) = token {
        req.headers.insert("authorization".into(), format!("Bearer {t}"));
    }
    if let Some(b) = body {
        req.headers.insert("content-type".into(), "application/json".into());
        req.body = match b {
            Value::String(raw) => raw.into_bytes(),
            other => other.to_string().into_bytes(),
        };
    }
    for (k, v) in headers {
        req.headers.insert(k.to_string(), v.to_string());
    }
    Reply::from(site.app.handle(req))
}
