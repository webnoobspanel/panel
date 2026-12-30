//! webnoobs panel: an unprivileged hosting control panel.
//!
//! Request pipeline: headers → host → static → /api (token) | session →
//! origin/CSRF → auth stage → route. See README.md for the security model.

pub mod api;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod files;
pub mod html;
pub mod http;
pub mod i18n;
pub mod provision;
pub mod routes;
pub mod services;
pub mod session;
pub mod sys;
pub mod validate;
pub mod views;

use config::{Config, MFA_PENDING_MS, SESSION_ABSOLUTE_MS, SESSION_IDLE_MS};
use error::{http as fail, Error, Res};
use html::Html;
use http::{client_ip, is_secure, parse_form, Match, Params, RateLimiter, Req, Resp, Router, SECURITY_HEADERS};
use rusqlite::Connection;
use services::Actor;
use session::{Flash, Session, User};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use validate::Input;

pub struct App {
    pub cfg: Config,
    pub key: [u8; 32],
    db: Mutex<Connection>,
    web: Router<WebRoute>,
    pub api: Router<api::ApiRoute>,
    pub login_ip_limiter: RateLimiter,
    pub mfa_limiter: RateLimiter,
    pub api_ip_limiter: RateLimiter,
    pub api_token_limiter: RateLimiter,
}

/// What every service and handler needs: the app and the (locked) database.
#[derive(Clone, Copy)]
pub struct Cx<'a> {
    pub app: &'a App,
    pub db: &'a Connection,
}

/// How far signed in a visitor must be to reach a route.
#[derive(Clone, Copy, PartialEq)]
pub enum Stage {
    /// No session needed, no CSRF token (the login form).
    Public,
    /// Password accepted, second factor pending.
    Mfa,
    /// Any session, half or fully signed in (logout).
    Any,
    Full,
    /// Like Full, but reachable while a password change is still forced.
    PasswordChange,
}

pub type Handler = fn(&Rq) -> Res<Resp>;

pub struct WebRoute {
    pub stage: Stage,
    pub handler: Handler,
}

/// A routed web request.
pub struct Rq<'a> {
    pub cx: Cx<'a>,
    pub req: &'a Req,
    pub params: Params,
    pub form: Input,
    /// The file of a multipart form, if one was sent.
    pub upload: Option<http::Upload>,
    pub flash: Option<Flash>,
}

impl Rq<'_> {
    /// Only call from routes whose stage guarantees a session (everything but Public).
    pub fn session(&self) -> &Session {
        self.req.session.as_ref().expect("route stage guarantees a session")
    }

    pub fn user(&self) -> &User {
        &self.session().user
    }

    pub fn ip(&self) -> String {
        client_ip(&self.cx.app.cfg, self.req)
    }

    pub fn actor(&self) -> Actor {
        Actor { user: self.user().clone(), ip: self.ip(), source: "web", token: None }
    }

    pub fn id(&self, name: &str) -> i64 {
        self.params.get(name).copied().unwrap_or(0)
    }

    /// A form field as text ("" when missing).
    pub fn f(&self, name: &str) -> String {
        validate::s(self.form.get(name))
    }

    pub fn set_flash(&self, kind: &str, message: &str) -> Res<()> {
        session::set_flash(self.cx, &self.session().id_hash, kind, message)
    }

    pub fn page(&self, title: &str, active: &str, body: Html) -> Res<Resp> {
        Ok(Resp::html(200, views::page(self.session(), self.flash.as_ref(), title, active, body)))
    }
}

// ---- static files: compiled into the binary, looked up by exact name -------
// No request path is ever joined onto the filesystem, so there is nothing to traverse.

const STATIC: [(&str, &str, &[u8], bool); 7] = [
    ("/static/app.css", "text/css; charset=utf-8", include_bytes!("../public/app.css"), false),
    ("/static/app.js", "text/javascript; charset=utf-8", include_bytes!("../public/app.js"), false),
    ("/static/favicon.svg", "image/svg+xml", include_bytes!("../public/favicon.svg"), false),
    ("/static/fonts/bricolage-grotesque.woff2", "font/woff2", include_bytes!("../public/fonts/bricolage-grotesque.woff2"), true),
    ("/static/fonts/plex-mono-400.woff2", "font/woff2", include_bytes!("../public/fonts/plex-mono-400.woff2"), true),
    ("/static/fonts/plex-mono-500.woff2", "font/woff2", include_bytes!("../public/fonts/plex-mono-500.woff2"), true),
    ("/static/fonts/plex-mono-600.woff2", "font/woff2", include_bytes!("../public/fonts/plex-mono-600.woff2"), true),
];

fn serve_static(req: &Req) -> Res<Resp> {
    let file = STATIC.iter().find(|f| f.0 == req.path);
    match file {
        Some((_, content_type, body, immutable)) if req.method == "GET" || req.method == "HEAD" => {
            let cache = if *immutable { "public, max-age=31536000, immutable" } else { "public, max-age=300" };
            Ok(Resp::new(200, content_type, body.to_vec()).with("Cache-Control", cache))
        }
        _ => fail(404, "Not found."),
    }
}

// ---- request checks ---------------------------------------------------------

fn expected_origin(cfg: &Config, req: &Req) -> String {
    if !cfg.origin.is_empty() {
        return cfg.origin.clone();
    }
    format!("{}://{}", if is_secure(cfg, req) { "https" } else { "http" }, req.header("host"))
}

/// CSRF layer 1 of 3 (the others are SameSite=Strict cookies and per-session tokens).
fn check_origin(cfg: &Config, req: &Req) -> Res<()> {
    let site = req.header("sec-fetch-site");
    let origin = req.header("origin");
    let cross_site = !site.is_empty() && site != "same-origin";
    let origin_ok = if origin.is_empty() { !site.is_empty() } else { origin == expected_origin(cfg, req) };
    if cross_site || !origin_ok {
        return fail(403, "Cross-site request blocked.");
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let name = ["127.0.0.1", "localhost", "[::1]"].into_iter().find_map(|n| host.strip_prefix(n));
    match name {
        Some("") => true,
        Some(port) => port.strip_prefix(':').is_some_and(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit())),
        None => false,
    }
}

/// Host allow-list. Stops DNS-rebinding pages from talking to a panel bound to
/// localhost: their requests carry the attacker's hostname, not ours.
fn check_host(cfg: &Config, req: &Req) -> Res<()> {
    let host = req.header("host").to_lowercase();
    let ok = match cfg.origin.split_once("://") {
        Some((_, origin_host)) => host == origin_host.to_lowercase(),
        None => is_loopback_host(&host),
    };
    if !ok {
        return fail(421, "Unknown host. Set PANEL_ORIGIN to the address you use to reach the panel.");
    }
    Ok(())
}

/// Where to send someone back to after a failed form: the page they came from, if it is ours.
pub(crate) fn back_path(cfg: &Config, req: &Req) -> String {
    match req.header("referer").strip_prefix(expected_origin(cfg, req).as_str()) {
        Some(path) if path.starts_with('/') => path.to_string(),
        _ => "/".into(),
    }
}

/// Urlencoded forms, and multipart ones for file uploads, up to the size limit.
fn read_form(req: &Req) -> Res<(Input, Option<http::Upload>)> {
    if req.too_large {
        return fail(413, "Request is too large.");
    }
    match req.content_type().as_str() {
        "application/x-www-form-urlencoded" => Ok((parse_form(&req.body), None)),
        "multipart/form-data" => http::parse_multipart(req.header("content-type"), &req.body).ok_or_else(|| Error::new(400, "The upload could not be read.")),
        _ => fail(415, "Unsupported content type."),
    }
}

impl App {
    pub fn new(cfg: Config) -> Res<App> {
        let db = db::open(&cfg.db_file)?;
        let key = crypto::load_key(&cfg)?;
        let mut web = Router::default();
        routes::register(&mut web);
        Ok(App {
            login_ip_limiter: RateLimiter::new(cfg.login_ip_limit, Duration::from_secs(15 * 60)),
            mfa_limiter: RateLimiter::new(5, Duration::from_secs(5 * 60)),
            api_ip_limiter: RateLimiter::new(600, Duration::from_secs(60)),
            api_token_limiter: RateLimiter::new(300, Duration::from_secs(60)),
            cfg,
            key,
            db: Mutex::new(db),
            web,
            api: api::routes(),
        })
    }

    /// The database, locked. Requests are handled one at a time, like the
    /// single-threaded original: simple, and plenty for a control panel.
    pub fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn handle(&self, mut req: Req) -> Resp {
        // The API is for programs and always answers in English.
        let api = req.path == "/api" || req.path.starts_with("/api/");
        i18n::set(if api { "en" } else { i18n::pick(http::cookie(&req, "wn_lang").as_deref(), req.header("accept-language")) });

        let db = self.db();
        let cx = Cx { app: self, db: &db };
        let mut resp = match self.dispatch(cx, &mut req) {
            Ok(resp) => resp,
            Err(e) => self.error_response(cx, &req, e),
        };
        for (name, value) in SECURITY_HEADERS {
            resp.headers.push((name.into(), value.into()));
        }
        if is_secure(&self.cfg, &req) {
            resp.headers.push(("Strict-Transport-Security".into(), "max-age=63072000; includeSubDomains".into()));
        }
        resp
    }

    fn dispatch(&self, cx: Cx, req: &mut Req) -> Res<Resp> {
        check_host(&self.cfg, req)?;
        if req.path.starts_with("/static/") {
            return serve_static(req);
        }
        // The API never looks at cookies, so it skips sessions and CSRF entirely.
        if req.path == "/api" || req.path.starts_with("/api/") {
            return Ok(api::handle(cx, req));
        }

        req.session = session::load(cx, req)?;
        let req: &Req = req;
        let (route, params) = match self.web.find(&req.method, &req.path) {
            Match::None => return fail(404, "That page doesn’t exist."),
            Match::MethodNotAllowed => return fail(405, "Method not allowed."),
            Match::Found(route, params) => (route, params),
        };
        let stage = route.stage;
        let session = req.session.as_ref();

        let (mut form, mut upload) = (Input::new(), None);
        if req.is_unsafe() {
            check_origin(&self.cfg, req)?;
            (form, upload) = read_form(req)?;
            if stage != Stage::Public {
                session::check_csrf(session, &form)?;
            }
        }

        let full = session.is_some_and(Session::is_full);
        let mfa = session.is_some_and(|s| s.stage == "mfa");
        match stage {
            Stage::Full | Stage::PasswordChange if !full => {
                if mfa {
                    return Ok(Resp::redirect("/login/2fa"));
                }
                if req.method == "GET" {
                    return Ok(Resp::redirect("/login"));
                }
                return fail(401, "Your session ended. Sign in again.");
            }
            Stage::Mfa if !mfa => return Ok(Resp::redirect(if session.is_some() { "/" } else { "/login" })),
            Stage::Any if session.is_none() => return Ok(Resp::redirect("/login")),
            Stage::Full if session.is_some_and(|s| s.user.must_change_password) => return Ok(Resp::redirect("/account/password")),
            _ => {}
        }

        let flash = match session {
            Some(s) if req.method == "GET" && s.is_full() => session::take_flash(cx, s)?,
            _ => None,
        };
        (route.handler)(&Rq { cx, req, params, form, upload, flash })
    }

    fn error_response(&self, cx: Cx, req: &Req, e: Error) -> Resp {
        let status = e.status();
        let session = req.session.as_ref();
        if let (Some(message), Some(s)) = (e.exposed(), session) {
            // Validation errors on a form go back to that form with a message.
            if req.is_unsafe() && s.is_full() && status < 500 && status != 403 && session::set_flash(cx, &s.id_hash, "error", message).is_ok() {
                return Resp::redirect(&back_path(&self.cfg, req));
            }
        }
        if status >= 500 {
            eprintln!("{} {} {} {e:?}", sys::iso(sys::now()), req.method, req.path);
        }
        let message = e.exposed().unwrap_or("The error was logged. Try again, and tell your admin if it keeps happening.");
        Resp::html(status, views::error_page(session, status, message))
    }

    /// Writes every domain's generated files again. Run at start, so a new panel
    /// version's vhost template reaches the sites that already exist.
    pub fn resync(&self) {
        let db = self.db();
        let cx = Cx { app: self, db: &db };
        for id in db::all(cx.db, "SELECT id FROM domains", [], |r| r.get::<_, i64>(0)).unwrap_or_default() {
            if let Err(e) = provision::sync_domain(cx, id) {
                eprintln!("resync of domain {id}: {e:?}");
            }
        }
    }

    /// Drops expired sessions and old idempotency keys. Run every few minutes.
    pub fn sweep(&self) {
        let t = sys::now();
        let db = self.db();
        let _ = db::exec(
            &db,
            "DELETE FROM sessions WHERE last_seen < ? OR created_at < ?",
            [t - SESSION_IDLE_MS.max(MFA_PENDING_MS), t - SESSION_ABSOLUTE_MS],
        );
        let _ = db::exec(&db, "DELETE FROM idempotency_keys WHERE created_at < ?", [t - api::IDEMPOTENCY_TTL_MS]);
    }
}
