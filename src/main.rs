// Binary entry point: the HTTP listener and the `create-admin` command.
// Everything interesting lives in the library (src/lib.rs).

use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};
use webnoobs_panel::config::{Config, MAX_BODY_BYTES, MAX_UPLOAD_BYTES};
use webnoobs_panel::http::{Req, Resp};
use webnoobs_panel::{crypto, db, sys, validate, App};

const WORKERS: usize = 8;

fn die(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(1)
}

/// Creates an admin with a random temporary password. There are no default credentials.
fn create_admin(app: &App, username: &str, email: &str) -> Result<(), String> {
    let expose = |e: webnoobs_panel::error::Error| e.exposed().map(str::to_string).unwrap_or_else(|| format!("{e:?}"));
    let username = validate::username(username).map_err(expose)?;
    let email = validate::email(email).map_err(expose)?;
    let conn = app.db();
    if db::exists(&conn, "SELECT 1 FROM users WHERE username = ?", [&username]).map_err(expose)? {
        return Err(format!("User \"{username}\" already exists."));
    }
    let password = crypto::generate_password(20);
    let t = sys::now();
    db::exec(
        &conn,
        "INSERT INTO users (username, email, password_hash, role, must_change_password, created_at) VALUES (?, ?, ?, 'admin', 1, ?)",
        rusqlite::params![username, email, crypto::hash_password(&password), t],
    )
    .map_err(expose)?;
    db::exec(
        &conn,
        "INSERT INTO audit_log (username, action, target, ip, source, created_at) VALUES (NULL, 'user.create', ?, 'local', 'cli', ?)",
        rusqlite::params![format!("{username} (admin)"), t],
    )
    .map_err(expose)?;
    println!("\nAdmin \"{username}\" created.\nTemporary password: {password}\n\nYou'll be asked to replace it at first sign-in. Turn on 2FA right after.\n");
    Ok(())
}

fn read_request(request: &mut tiny_http::Request) -> Req {
    let (path, raw_query) = match request.url().split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (request.url().to_string(), String::new()),
    };
    let mut req = Req {
        method: request.method().as_str().to_uppercase(),
        path,
        raw_query,
        remote: request.remote_addr().map(|a| a.ip().to_string()).unwrap_or_default(),
        ..Req::default()
    };
    for h in request.headers() {
        // The first value wins, as for cookies and form fields.
        req.headers.entry(h.field.as_str().as_str().to_lowercase()).or_insert_with(|| h.value.as_str().to_string());
    }
    // Never buffer more than the limit, whatever Content-Length claims.
    let declared = request.body_length().unwrap_or(0);
    let mut body = Vec::new();
    // Only the file manager's upload may send more than a form's worth.
    let limit = if req.method == "POST" && req.path.ends_with("/files/upload") { MAX_UPLOAD_BYTES + 4096 } else { MAX_BODY_BYTES };
    let read = request.as_reader().take(limit as u64 + 1).read_to_end(&mut body);
    if declared > limit || body.len() > limit || read.is_err() {
        req.too_large = true;
        body.clear();
    }
    req.body = body;
    req
}

fn send(request: tiny_http::Request, resp: Resp) {
    let mut out = tiny_http::Response::from_data(resp.body).with_status_code(resp.status);
    for (name, value) in resp.headers {
        if let Ok(header) = tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()) {
            out.add_header(header);
        }
    }
    let _ = request.respond(out);
}

fn serve(app: Arc<App>) {
    let cfg = &app.cfg;
    let loopback = ["127.0.0.1", "::1", "localhost"].contains(&cfg.host.as_str());
    // The panel does not terminate TLS itself; anything public goes through a TLS proxy.
    if !loopback && !cfg.trust_proxy {
        die("Refusing to serve plain HTTP on a public interface. Bind to 127.0.0.1 and put the panel behind a TLS proxy (see deploy/), or set PANEL_TRUST_PROXY=1 if the proxy reaches it over a private network.");
    }
    if !loopback && cfg.origin.is_empty() {
        die("Set PANEL_ORIGIN (e.g. https://panel.example.com) when listening on a non-loopback address.");
    }
    let server = match tiny_http::Server::http((cfg.host.as_str(), cfg.port)) {
        Ok(s) => Arc::new(s),
        Err(e) => die(&format!("Cannot listen on {}:{}: {e}", cfg.host, cfg.port)),
    };

    println!("webnoobs panel on http://{}:{}", cfg.host, cfg.port);
    if db::count(&app.db(), "SELECT COUNT(*) FROM users", []).unwrap_or(0) == 0 {
        println!("No users yet. Create the first admin with: webnoobs-panel create-admin <username> <email>");
    }

    {
        let app = app.clone();
        std::thread::spawn(move || loop {
            app.sweep();
            std::thread::sleep(Duration::from_secs(5 * 60));
        });
    }

    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            let (app, server) = (app.clone(), server.clone());
            std::thread::spawn(move || {
                while let Ok(mut request) = server.recv() {
                    let started = Instant::now();
                    let req = read_request(&mut request);
                    let (method, path) = (req.method.clone(), req.path.clone());
                    // A panic in one request must not take the worker (or the lock) down with it.
                    let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| app.handle(req)))
                        .unwrap_or_else(|_| Resp::new(500, "text/plain; charset=utf-8", b"Internal error.".to_vec()));
                    if app.cfg.access_log {
                        println!("{} {method} {path} {} {}ms", sys::iso(sys::now()), resp.status, started.elapsed().as_millis());
                    }
                    send(request, resp);
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.join();
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let app = App::new(Config::from_env()).unwrap_or_else(|e| die(&format!("Cannot start: {e:?}")));
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] | ["serve"] => {
            app.resync();
            serve(Arc::new(app))
        }
        ["create-admin", username, email] => {
            if let Err(message) = create_admin(&app, username, email) {
                die(&message);
            }
        }
        _ => die("Usage: webnoobs-panel [serve]\n       webnoobs-panel create-admin <username> <email>"),
    }
}
