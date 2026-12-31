// End-to-end: drives the real request pipeline and attacks it.
mod common;

use common::*;
use std::fs;
use webnoobs_panel::crypto as c;
use webnoobs_panel::sys::now;

#[test]
fn anonymous_users_are_sent_to_the_login_page() {
    let site = site();
    let r = site.client().get("/domains");
    assert_eq!((r.status, r.location()), (303, "/login"));
    assert_eq!(site.client().post("/domains", &[("name", "x.com")]).status, 403, "no session, no CSRF token");
}

#[test]
fn every_response_carries_the_security_headers() {
    let site = site();
    for url in ["/login", "/static/app.css", "/api/v1/me", "/nope"] {
        let r = site.client().get(url);
        let csp = r.header("content-security-policy").unwrap_or_else(|| panic!("{url}"));
        assert!(csp.contains("default-src 'none'") && csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));
        assert_eq!(r.header("x-frame-options"), Some("DENY"));
        assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    }
    let r = site.client().get("/login");
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert!(!r.text.contains("<script>"), "no inline scripts");
    assert!(r.header("strict-transport-security").is_none(), "no HSTS over plain HTTP");
}

#[test]
fn cross_site_and_header_less_posts_are_rejected_before_anything_runs() {
    let site = site();
    site.user("root", "admin");
    let form: &[(&str, &str)] = &[("username", "root"), ("password", "root long password!")];
    let mut c1 = site.client();
    assert_eq!(c1.send("POST", "/login", Some(form), Some("https://evil.example"), &[]).status, 403);
    assert_eq!(c1.send("POST", "/login", Some(form), None, &[]).status, 403);
    assert_eq!(c1.send("POST", "/login", Some(form), Some(BASE), &[("sec-fetch-site", "cross-site")]).status, 403);
    assert_eq!(c1.send("POST", "/login", Some(form), None, &[("sec-fetch-site", "same-origin")]).status, 303);
    assert_eq!(site.count("SELECT COUNT(*) FROM audit_log WHERE action = 'login.success'"), 1);
}

#[test]
fn login_generic_errors_hardened_cookie_session_rotation() {
    let site = site();
    site.user("root", "admin");
    let mut c1 = site.client();
    let bad = c1.post("/login", &[("username", "root"), ("password", "wrong wrong wrong")]);
    let ghost = c1.post("/login", &[("username", "nobody"), ("password", "wrong wrong wrong")]);
    assert_eq!((bad.status, ghost.status), (401, 401));
    let msg = |t: &str| between(t, r#"role="alert">"#, "<").unwrap().to_string();
    assert_eq!(msg(&bad.text), msg(&ghost.text), "unknown user and wrong password look identical");

    let ok = c1.post("/login", &[("username", "root"), ("password", "root long password!")]);
    assert_eq!(ok.status, 303);
    let set = ok.header("set-cookie").unwrap();
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Strict") && set.contains("Path=/"));
    assert!(!site.text("SELECT id_hash FROM sessions").contains(c1.cookie.split('=').nth(1).unwrap()), "only a hash of the session id is stored");
    let first = c1.cookie.clone();
    // Logging in again issues a brand-new id; the old one is dead.
    c1.post("/login", &[("username", "root"), ("password", "root long password!")]);
    assert_ne!(c1.cookie, first);
    let mut stale = site.client();
    stale.cookie = first;
    assert_eq!(stale.get("/").status, 303);
}

#[test]
fn behind_a_tls_proxy_the_cookie_is_host_prefixed_and_secure() {
    let site = site_with(|cfg| {
        cfg.trust_proxy = true;
        cfg.origin = "https://panel.example.com".into();
    });
    site.user("root", "admin");
    let form: &[(&str, &str)] = &[("username", "root"), ("password", "root long password!")];
    let proxy: &[(&str, &str)] = &[("host", "panel.example.com"), ("x-forwarded-proto", "https"), ("x-forwarded-for", "198.51.100.7, 203.0.113.9")];
    let mut c1 = site.client();
    let r = c1.send("POST", "/login", Some(form), Some("https://panel.example.com"), proxy);
    assert_eq!(r.status, 303);
    let set = r.header("set-cookie").unwrap();
    assert!(set.starts_with("__Host-wn_session=") && set.contains("; Secure"));
    assert!(r.header("strict-transport-security").is_some());
    assert_eq!(site.text("SELECT ip FROM sessions"), "203.0.113.9", "the address our own proxy appended, not a client-supplied one");
    // The loopback name is no longer accepted once an origin is configured.
    assert_eq!(site.client().get("/login").status, 421);
}

#[test]
fn state_changing_requests_need_the_session_csrf_token() {
    let site = site();
    site.user("root", "admin");
    let mut c1 = site.login("root");
    let r = c1.send("POST", "/domains", Some(&[("name", "csrf-test.com"), ("php_version", "8.4")]), Some(BASE), &[]);
    assert_eq!(r.status, 403);
    let forged = "x".repeat(43);
    let r2 = c1.send("POST", "/domains", Some(&[("_csrf", &forged), ("name", "csrf-test.com"), ("php_version", "8.4")]), Some(BASE), &[]);
    assert_eq!(r2.status, 403);
    assert_eq!(site.count("SELECT COUNT(*) FROM domains"), 0);
    assert_eq!(c1.post("/domains", &[("name", "csrf-test.com"), ("php_version", "8.4")]).status, 303);
    assert_eq!(site.count("SELECT COUNT(*) FROM domains"), 1);
    // State changes are POST only.
    assert_eq!(c1.get("/domains/1/delete").status, 405);
    assert_eq!(c1.get("/logout").status, 405);
}

#[test]
fn only_urlencoded_bodies_are_accepted_and_they_are_size_capped() {
    let site = site();
    site.user("root", "admin");
    let mut c1 = site.login("root");
    let mut json = request("POST", "/domains");
    json.headers.insert("cookie".into(), c1.cookie.clone());
    json.headers.insert("origin".into(), BASE.into());
    json.headers.insert("content-type".into(), "application/json".into());
    json.body = format!(r#"{{"_csrf":"{}","name":"json.com"}}"#, c1.csrf).into_bytes();
    assert_eq!(site.app.handle(json).status, 303);

    // The listener marks an oversized body instead of buffering it.
    let mut huge = request("POST", "/domains");
    huge.headers.insert("cookie".into(), c1.cookie.clone());
    huge.headers.insert("origin".into(), BASE.into());
    huge.headers.insert("content-type".into(), "application/x-www-form-urlencoded".into());
    huge.too_large = true;
    assert_eq!(site.app.handle(huge).status, 303);
    assert!(c1.get("/domains").text.contains("Request is too large."));
    assert_eq!(site.count("SELECT COUNT(*) FROM domains"), 0);
}

#[test]
fn customers_manage_their_own_domains_and_output_is_escaped() {
    let site = site();
    site.user("alice", "customer");
    let mut alice = site.login("alice");
    let xss = alice.post("/domains", &[("name", "<img src=x onerror=alert(1)>.com"), ("php_version", "8.4")]);
    assert_eq!(xss.status, 303);
    let after = alice.get(xss.location());
    assert!(after.text.contains("role=\"alert\""), "the validation message is shown");
    assert!(!after.text.contains("<img src=x"));

    let r = alice.post("/domains", &[("name", "alice-shop.com"), ("php_version", "8.3")]);
    assert_eq!(r.status, 303);
    let id = r.location().rsplit('/').next().unwrap().to_string();
    let conf = fs::read_to_string(site.dir.join("generated/nginx/alice-shop.com.conf")).unwrap();
    assert!(conf.contains("server_name alice-shop.com www.alice-shop.com;") && conf.contains("php8.3-fpm-alice-shop.com.sock"));
    assert!(site.dir.join("vhosts/alice-shop.com/httpdocs/index.html").exists());
    assert_eq!(alice.get(&format!("/domains/{id}/dns")).status, 404, "the panel does not manage DNS");

    for url in ["/", "/domains", &format!("/domains/{id}"), &format!("/domains/{id}/mail"), &format!("/domains/{id}/files"), "/databases", "/activity", "/account", "/api-reference"] {
        let page = alice.get(url);
        assert_eq!(page.status, 200, "{url}");
        assert!(page.text.contains("</html>"), "{url}");
    }

    // HTTPS settings reach the generated config.
    alice.get(&format!("/domains/{id}"));
    alice.post(&format!("/domains/{id}/settings"), &[("php_version", "8.2"), ("ssl_enabled", "on"), ("force_https", "on")]);
    let conf = fs::read_to_string(site.dir.join("generated/nginx/alice-shop.com.conf")).unwrap();
    assert!(conf.contains("listen 443 ssl;") && conf.contains("return 301 https://") && conf.contains("php8.2-fpm"));

    // Customers cannot suspend, and cannot pick another owner.
    assert_eq!(alice.post(&format!("/domains/{id}/status"), &[("status", "suspended")]).status, 303);
    assert_eq!(site.text("SELECT status FROM domains WHERE name = 'alice-shop.com'"), "active");

    // Deleting removes the config and leaves a marker for the agent to archive the files.
    alice.post(&format!("/domains/{id}/delete"), &[]);
    assert!(!site.dir.join("generated/nginx/alice-shop.com.conf").exists());
    assert!(site.dir.join("generated/removed/alice-shop.com.json").exists());
    assert!(site.dir.join("vhosts/alice-shop.com/httpdocs/index.html").exists(), "the panel itself never deletes web content");
}

/// A site where alice owns alice-shop.com; returns the domain id.
fn with_alice_domain(site: &Site) -> i64 {
    site.user("alice", "customer");
    site.user("mallory", "customer");
    let mut alice = site.login("alice");
    let r = alice.post("/domains", &[("name", "alice-shop.com"), ("php_version", "8.3")]);
    r.location().rsplit('/').next().unwrap().parse().unwrap()
}

#[test]
fn idor_another_customer_cannot_see_or_touch_alices_things() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut mallory = site.login("mallory");
    for url in [format!("/domains/{id}"), format!("/domains/{id}/mail"), format!("/domains/{id}/files"), format!("/domains/{id}/files/edit?path=index.html"), "/users".to_string()] {
        assert_eq!(mallory.get(&url).status, 404, "{url}");
    }
    mallory.post(&format!("/domains/{id}/delete"), &[]);
    mallory.post(&format!("/domains/{id}/mail"), &[("local_part", "pwn"), ("password", "mallory owns this now"), ("quota_mb", "100")]);
    mallory.post(&format!("/domains/{id}/files/save"), &[("path", "index.html"), ("contents", "defaced")]);
    mallory.post(&format!("/domains/{id}/settings"), &[("php_version", "8.1")]);
    mallory.post("/users", &[("username", "evil"), ("email", "e@evil.com"), ("role", "admin")]);
    assert_eq!(site.count("SELECT COUNT(*) FROM domains WHERE name = 'alice-shop.com' AND php_version = '8.3'"), 1, "domain survived unchanged");
    assert_eq!(site.count("SELECT COUNT(*) FROM mailboxes WHERE local_part = 'pwn'"), 0);
    assert_eq!(site.count("SELECT COUNT(*) FROM users WHERE username = 'evil'"), 0);
    assert!(!fs::read_to_string(site.dir.join("vhosts/alice-shop.com/httpdocs/index.html")).unwrap().contains("defaced"));
    assert!(site.generated("mail").is_empty(), "nothing was handed to the agent");

    // Also: mallory can't attach her database to alice's domain.
    mallory.post("/databases", &[("name", "steal"), ("domain_id", &id.to_string())]);
    assert_eq!(site.count("SELECT COUNT(*) FROM databases"), 0);
}

#[test]
fn file_manager_traversal_is_refused_normal_edits_work() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    for p in ["../../secret.key", "..", "../alice-shop.com/httpdocs/index.html", "....//....//secret.key", "a/../../x"] {
        let r = alice.get(&format!("/domains/{id}/files/edit?path={}", webnoobs_panel::http::url_encode(p)));
        assert_eq!(r.status, 400, "{p}");
    }
    fs::write(site.dir.join("canary.txt"), "untouched").unwrap();
    let r = alice.post(&format!("/domains/{id}/files/save"), &[("path", "../../../canary.txt"), ("contents", "x")]);
    assert_eq!(r.status, 303);
    assert_eq!(fs::read_to_string(site.dir.join("canary.txt")).unwrap(), "untouched");

    alice.post(&format!("/domains/{id}/files/new"), &[("dir", ""), ("name", "hello.php")]);
    alice.post(&format!("/domains/{id}/files/save"), &[("path", "hello.php"), ("contents", "<?php echo \"</textarea><script>alert(1)</script>\";\r\n")]);
    let edit = alice.get(&format!("/domains/{id}/files/edit?path=hello.php"));
    assert_eq!(edit.status, 200);
    assert!(edit.text.contains("&lt;/textarea&gt;&lt;script&gt;"));
    assert_eq!(fs::read_to_string(site.dir.join("vhosts/alice-shop.com/httpdocs/hello.php")).unwrap(), "<?php echo \"</textarea><script>alert(1)</script>\";\n");

    alice.post(&format!("/domains/{id}/files/mkdir"), &[("dir", ""), ("name", "assets")]);
    alice.post(&format!("/domains/{id}/files/new"), &[("dir", "assets"), ("name", "site.css")]);
    let listing = alice.get(&format!("/domains/{id}/files?path=assets"));
    assert!(listing.text.contains("site.css"));
    // Rename: inside the folder only, never over something that exists.
    let docroot = site.dir.join("vhosts/alice-shop.com/httpdocs");
    assert!(listing.text.contains(r#"<option value="assets/site.css">"#));
    alice.post(&format!("/domains/{id}/files/rename"), &[("path", "assets/site.css"), ("name", "main.css")]);
    assert!(docroot.join("assets/main.css").exists() && !docroot.join("assets/site.css").exists());
    alice.post(&format!("/domains/{id}/files/rename"), &[("path", "assets"), ("name", "static")]);
    assert!(docroot.join("static/main.css").exists());
    // The editor refuses a file that is not text.
    std::fs::write(docroot.join("logo.bin"), [0x89, 0, 1]).unwrap();
    let bin = alice.get(&format!("/domains/{id}/files/edit?path=logo.bin"));
    assert_eq!(bin.status, 400);
    assert!(bin.text.contains("Binary files cannot be edited"));
    std::fs::remove_file(docroot.join("logo.bin")).unwrap();
    for bad in ["../../escaped", "a/b", "hello.php", ""] {
        alice.post(&format!("/domains/{id}/files/rename"), &[("path", "static"), ("name", bad)]);
        assert!(docroot.join("static/main.css").exists(), "renamed to {bad:?}");
    }
    assert!(fs::read_to_string(docroot.join("hello.php")).unwrap().starts_with("<?php"), "an existing file was replaced");
    // Move: into an existing folder of the same web root only.
    alice.post(&format!("/domains/{id}/files/mkdir"), &[("dir", "static"), ("name", "css")]);
    let mut mv = |path: &str, dir: &str| alice.post(&format!("/domains/{id}/files/move"), &[("path", path), ("dir", dir)]);
    mv("static/main.css", "static/css");
    assert!(docroot.join("static/css/main.css").exists() && !docroot.join("static/main.css").exists());
    for (path, dir) in [("static", "static/css"), ("static", "static"), ("hello.php", "nowhere"), ("hello.php", "../.."), ("hello.php", "static/css/main.css"), ("", "static")] {
        mv(path, dir);
        assert!(docroot.join("hello.php").exists() && docroot.join("static/css/main.css").exists(), "moved {path:?} into {dir:?}");
    }
    assert!(!site.dir.join("vhosts/hello.php").exists() && !site.dir.join("vhosts/alice-shop.com/hello.php").exists());
    mv("static/css/main.css", "");
    assert!(docroot.join("main.css").exists());
    mv("main.css", "static");
    alice.post(&format!("/domains/{id}/files/delete"), &[("path", "static/css")]);
    // Unpack: only an archive that exists in the site becomes a job for the agent.
    std::fs::write(docroot.join("static/site.ZIP"), b"PK").unwrap();
    let page = alice.get(&format!("/domains/{id}/files?path=static")).text;
    assert!(page.contains("Unpack an archive") && !alice.get(&format!("/domains/{id}/files")).text.contains("Unpack an archive"));
    assert_eq!(page.matches(r#"<option value="static/site.ZIP">"#).count() - page.matches(r#"<option value="static/main.css">"#).count(), 1);
    // A folder is offered for renaming and moving, not for copying.
    let root = alice.get(&format!("/domains/{id}/files")).text;
    assert_eq!((root.matches(r#"<option value="static">"#).count(), root.matches(r#"<option value="hello.php">"#).count()), (2, 3));
    for path in ["static/site.ZIP", "static/main.css", "static/gone.zip", "../../x.zip", "static"] {
        alice.post(&format!("/domains/{id}/files/extract"), &[("path", path)]);
    }
    let jobs = site.generated("extract");
    assert!(jobs.len() == 1 && jobs[0].1.contains(r#""domain":"alice-shop.com""#) && jobs[0].1.contains(r#""path":"static/site.ZIP""#), "{jobs:?}");
    std::fs::remove_file(docroot.join("static/site.ZIP")).unwrap();
    // Copy: a file, under a free name in its own folder.
    // A folder holding only folders offers nothing to copy.
    alice.post(&format!("/domains/{id}/files/mkdir"), &[("dir", ""), ("name", "outer")]);
    alice.post(&format!("/domains/{id}/files/mkdir"), &[("dir", "outer"), ("name", "inner")]);
    let outer = alice.get(&format!("/domains/{id}/files?path=outer")).text;
    assert!(outer.contains("<h2>Rename</h2>") && !outer.contains("Copy a file"));
    alice.post(&format!("/domains/{id}/files/delete"), &[("path", "outer")]);
    let mut cp = |path: &str, name: &str| alice.post(&format!("/domains/{id}/files/copy"), &[("path", path), ("name", name)]);
    cp("static/main.css", "main.css.bak");
    assert_eq!(std::fs::read(docroot.join("static/main.css.bak")).unwrap(), std::fs::read(docroot.join("static/main.css")).unwrap());
    cp("hello.php", "../escaped.php");
    cp("static", "static-copy");
    cp("hello.php", "hello.php");
    cp("../../panel.db", "db-copy");
    assert!(!docroot.join("static-copy").exists() && !docroot.join("db-copy").exists() && !docroot.join("../escaped.php").exists());
    assert!(std::fs::read_to_string(docroot.join("hello.php")).unwrap().starts_with("<?php"));
    alice.post(&format!("/domains/{id}/files/delete"), &[("path", "static/main.css.bak")]);
    alice.post(&format!("/domains/{id}/files/rename"), &[("path", ""), ("name", "gone")]);
    alice.post(&format!("/domains/{id}/files/rename"), &[("path", "static"), ("name", "assets")]);
    alice.post(&format!("/domains/{id}/files/delete"), &[("path", "assets")]);
    assert!(!site.dir.join("vhosts/alice-shop.com/httpdocs/assets").exists());
    alice.post(&format!("/domains/{id}/files/delete"), &[("path", "")]);
    assert!(site.dir.join("vhosts/alice-shop.com/httpdocs").exists(), "the web root itself cannot be deleted");
}

#[test]
fn static_files_are_served_from_an_allow_list_only() {
    let site = site();
    let mut c1 = site.client();
    let css = c1.get("/static/app.css");
    assert_eq!(css.status, 200);
    assert_eq!(css.header("content-type"), Some("text/css; charset=utf-8"));
    assert!(c1.get("/static/fonts/plex-mono-400.woff2").header("cache-control").unwrap().contains("immutable"));
    for p in ["/static/../Cargo.toml", "/static/%2e%2e/Cargo.toml", "/static/..%2fsrc%2fconfig.rs", "/static/fonts/../../src/db.rs", "/data/secret.key", "/static/", "/static/app.css/"] {
        assert!([303, 404].contains(&c1.get(p).status), "{p}");
    }
    assert_eq!(c1.send("POST", "/static/app.css", None, Some(BASE), &[]).status, 404);
}

#[test]
fn own_email_address_needs_the_current_password() {
    let site = site();
    site.user("alice", "customer");
    let mut alice = site.login("alice");
    alice.get("/account");
    alice.post("/account/email", &[("email", "new@example.org"), ("password", "wrong password!!")]);
    assert!(alice.get("/account").text.contains("alice@example.com"));
    alice.post("/account/email", &[("email", "not an address"), ("password", &password_of("alice"))]);
    assert!(alice.get("/account").text.contains("alice@example.com"));
    alice.post("/account/email", &[("email", "new@example.org"), ("password", &password_of("alice"))]);
    let page = alice.get("/account").text;
    assert!(page.contains("new@example.org") && !page.contains("alice@example.com"));
}

#[test]
fn account_lockout_after_repeated_failures() {
    let site = site();
    site.user("mallory", "customer");
    let mut c1 = site.client();
    for _ in 0..5 {
        c1.post("/login", &[("username", "mallory"), ("password", "not it at all")]);
    }
    let r = c1.post("/login", &[("username", "mallory"), ("password", "mallory long password!")]);
    assert_eq!(r.status, 401, "correct password is refused while locked");
    assert_eq!(site.count("SELECT COUNT(*) FROM audit_log WHERE action = 'login.lockout'"), 1);
    site.exec("UPDATE users SET locked_until = 0 WHERE username = 'mallory'");
    assert_eq!(c1.post("/login", &[("username", "mallory"), ("password", "mallory long password!")]).status, 303);
}

#[test]
fn two_factor_enrolment_login_challenge_replay_protection_recovery_codes() {
    let site = site();
    site.user("alice", "customer");
    let mut alice = site.login("alice");
    alice.get("/account");
    alice.post("/account/2fa/start", &[]);
    let page = alice.get("/account");
    let secret = between(&page.text, r#"id="totp-secret">"#, "<").unwrap().replace(' ', "");
    let code = || c::hotp(&c::base32_decode(&secret).unwrap(), c::totp_counter(now()) as u64);
    assert_eq!(alice.post("/account/2fa/confirm", &[("code", "000000")]).status, 303, "a wrong code does not enable it");
    alice.get("/account");
    let confirm = alice.post("/account/2fa/confirm", &[("code", &code())]);
    assert_eq!(confirm.status, 200);
    let recovery: Vec<String> = confirm.text.split("<li>").skip(1).map(|s| s[..11].to_string()).collect();
    assert_eq!(recovery.len(), 8);
    assert!(!site.text("SELECT totp_secret FROM users").contains(&secret), "TOTP secret is encrypted at rest");
    assert!(!site.text("SELECT recovery_codes FROM users").contains(&recovery[0]), "recovery codes are hashed");

    // Password alone now only gets you to the second step.
    let mut c2 = site.client();
    let step1 = c2.post("/login", &[("username", "alice"), ("password", "alice long password!")]);
    assert_eq!(step1.location(), "/login/2fa");
    assert_eq!(c2.get("/domains").location(), "/login/2fa");
    c2.get("/login/2fa");
    let reused = c2.post("/login/2fa", &[("code", &code())]);
    assert_eq!(reused.status, 401, "the code used during enrolment cannot be replayed");
    let via_recovery = c2.post("/login/2fa", &[("code", &recovery[0])]);
    assert_eq!(via_recovery.status, 303);
    assert_eq!(c2.get("/domains").status, 200);

    let mut c3 = site.client();
    c3.post("/login", &[("username", "alice"), ("password", "alice long password!")]);
    c3.get("/login/2fa");
    assert_eq!(c3.post("/login/2fa", &[("code", &recovery[0])]).status, 401, "recovery codes are single-use");
    // Too many wrong codes end the half-authenticated session.
    let statuses: Vec<u16> = (0..6).map(|_| c3.post("/login/2fa", &[("code", "123456")]).status).collect();
    assert!(statuses.contains(&429), "{statuses:?}");
    assert_eq!(c3.get("/login/2fa").location(), "/login");
}

#[test]
fn admin_created_users_must_change_their_temporary_password() {
    let site = site();
    site.user("root", "admin");
    let mut admin = site.login("root");
    admin.get("/users");
    let created = admin.post("/users", &[("username", "bob"), ("email", "bob@example.com"), ("role", "customer"), ("max_domains", "1")]);
    let temp = between(&created.text, r#"id="tmp-secret">"#, "<").unwrap().to_string();
    assert_eq!(temp.len(), 20);

    let mut bob = site.client();
    bob.post("/login", &[("username", "bob"), ("password", &temp)]);
    assert_eq!(bob.get("/domains").location(), "/account/password");
    bob.get("/account/password");
    let weak = bob.post("/account/password", &[("current", &temp), ("password", "bob123456789"), ("confirm", "bob123456789")]);
    assert_eq!(weak.status, 303);
    assert_eq!(site.count("SELECT must_change_password FROM users WHERE username = 'bob'"), 1, "password containing the username is refused");
    bob.get("/account/password");
    let changed = bob.post("/account/password", &[("current", &temp), ("password", "a much better phrase"), ("confirm", "a much better phrase")]);
    assert_eq!(changed.location(), "/");
    assert_eq!(site.count("SELECT must_change_password FROM users WHERE username = 'bob'"), 0);
    assert_eq!(bob.get("/domains").status, 200);

    // Plan limits are enforced server-side.
    bob.post("/domains", &[("name", "bob-one.com"), ("php_version", "8.4")]);
    bob.post("/domains", &[("name", "bob-two.com"), ("php_version", "8.4")]);
    assert_eq!(site.count("SELECT COUNT(*) FROM domains"), 1);

    // Suspending a user kills their live sessions and takes the site offline.
    let bob_id = site.count("SELECT id FROM users WHERE username = 'bob'");
    admin.get("/users");
    admin.post(&format!("/users/{bob_id}/suspend"), &[]);
    assert_eq!(bob.get("/domains").status, 303);
    assert!(fs::read_to_string(site.dir.join("generated/nginx/bob-one.com.conf")).unwrap().contains("return 503;"));
    assert_eq!(bob.post("/login", &[("username", "bob"), ("password", "a much better phrase")]).status, 401);

    // Admins cannot lock themselves out through the user list.
    let root_id = site.count("SELECT id FROM users WHERE username = 'root'");
    admin.post(&format!("/users/{root_id}/delete"), &[]);
    admin.post(&format!("/users/{root_id}/suspend"), &[]);
    assert_eq!(site.count("SELECT COUNT(*) FROM users WHERE username = 'root' AND disabled = 0"), 1);

    // Deleting a user removes their sites.
    admin.get("/users");
    admin.post(&format!("/users/{bob_id}/delete"), &[]);
    assert_eq!(site.count("SELECT COUNT(*) FROM domains"), 0);
    assert!(site.dir.join("generated/removed/bob-one.com.json").exists());
}

#[test]
fn database_passwords_are_shown_once_and_never_stored_in_plain_text() {
    let site = site();
    site.user("root", "admin");
    let mut root = site.login("root");
    root.get("/databases");
    let r = root.post("/databases", &[("name", "shop")]);
    let pw = between(&r.text, r#"id="db-secret">"#, "<").unwrap().to_string();
    assert_eq!(pw.len(), 24);
    assert!(!root.get("/databases").text.contains(&pw));

    let jobs = site.generated("databases");
    let (name, job) = &jobs[0];
    assert!(name.ends_with("-create-root_shop.json"));
    assert!(!job.contains(&pw));

    // The size is the agent's hourly figure; another database's figure is not shown for this one.
    fs::create_dir_all(site.dir.join("status")).unwrap();
    fs::write(site.dir.join("status/usage.json"), r#"{"at":1,"kb":{},"db_kb":{"root_shop":3072,"other_db":999}}"#).unwrap();
    let page = root.get("/databases").text;
    assert!(page.contains("3.0 MB") && !page.contains("999"), "{page}");
    let token = root.api_token(&password_of("root"), &[]).unwrap();
    assert!(api(&site, Some(&token), "GET", "/databases", None, &[]).text.contains(r#""size_bytes":3145728"#));
    let job: serde_json::Value = serde_json::from_str(job).unwrap();
    assert_eq!((job["action"].as_str(), job["name"].as_str(), job["user"].as_str()), (Some("create"), Some("root_shop"), Some("root_shop")));
    assert_eq!(c::decrypt_secret(&site.app.key, job["password"].as_str().unwrap()).unwrap(), pw);

    let id = site.count("SELECT id FROM databases");
    root.post(&format!("/databases/{id}/delete"), &[]);
    let jobs = site.generated("databases");
    assert_eq!(jobs.len(), 2);
    assert!(jobs[1].0.ends_with("-drop-root_shop.json") && jobs[1].1.contains(r#""password":null"#), "jobs sort in the order they were issued");
}

#[test]
fn mailbox_passwords_reach_the_agent_sealed() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    alice.get(&format!("/domains/{id}/mail"));
    let r = alice.post(&format!("/domains/{id}/mail"), &[("local_part", "Hello"), ("password", "a good mailbox pass"), ("quota_mb", "500")]);
    assert_eq!(r.status, 303);
    assert!(alice.get(r.location()).text.contains("hello@alice-shop.com"));
    assert!(site.text("SELECT password_hash FROM mailboxes").starts_with("scrypt$"));

    let jobs = site.generated("mail");
    assert!(!jobs[0].1.contains("a good mailbox pass"));
    let job: serde_json::Value = serde_json::from_str(&jobs[0].1).unwrap();
    assert_eq!((job["action"].as_str(), job["address"].as_str(), job["quota_mb"].as_i64()), (Some("set"), Some("hello@alice-shop.com"), Some(500)));
    assert_eq!(c::decrypt_secret(&site.app.key, job["password"].as_str().unwrap()).unwrap(), "a good mailbox pass");

    // Weak passwords and bad names never produce a job.
    alice.post(&format!("/domains/{id}/mail"), &[("local_part", "x"), ("password", "short"), ("quota_mb", "500")]);
    alice.post(&format!("/domains/{id}/mail"), &[("local_part", "a b"), ("password", "a good mailbox pass"), ("quota_mb", "500")]);
    alice.post(&format!("/domains/{id}/mail"), &[("local_part", "hello"), ("password", "a good mailbox pass")]);
    assert_eq!(site.generated("mail").len(), 1);

    // Deleting the domain tells the agent to drop its mailboxes too.
    alice.get(&format!("/domains/{id}"));
    alice.post(&format!("/domains/{id}/delete"), &[]);
    let jobs = site.generated("mail");
    assert_eq!(jobs.len(), 2);
    assert!(jobs[1].1.contains(r#""action":"delete""#) && jobs[1].1.contains("hello@alice-shop.com"));
    assert_eq!(site.count("SELECT COUNT(*) FROM mailboxes"), 0);
}

#[test]
fn per_ip_login_rate_limit_kicks_in() {
    let site = site_with(|cfg| cfg.login_ip_limit = 20);
    let mut c1 = site.client();
    for i in 0..25 {
        let r = c1.post("/login", &[("username", &format!("ghost{i}")), ("password", "whatever whatever")]);
        assert_eq!(r.status, 401);
    }
    assert_eq!(site.count("SELECT COUNT(*) FROM audit_log WHERE action = 'login.rate_limited'"), 5);
}

#[test]
fn requests_for_a_foreign_host_are_refused_dns_rebinding() {
    let site = site();
    for host in ["attacker.example", "127.0.0.1.attacker.example", "localhost.attacker.example:8443", "127.0.0.1:99999999", ""] {
        let mut req = request("GET", "/login");
        req.headers.insert("host".into(), host.into());
        assert_eq!(site.app.handle(req).status, 421, "{host}");
    }
    for host in ["localhost", "localhost:8443", "[::1]:8443", "127.0.0.1"] {
        let mut req = request("GET", "/login");
        req.headers.insert("host".into(), host.into());
        assert_eq!(site.app.handle(req).status, 200, "{host}");
    }
}

#[test]
fn sessions_can_be_listed_and_revoked() {
    let site = site();
    site.user("alice", "customer");
    let mut laptop = site.login("alice");
    let mut phone = site.login("alice");
    let page = laptop.get("/account");
    assert!(page.text.contains("this device") && page.text.contains("Sign out everywhere else"));
    laptop.post("/account/sessions/revoke-others", &[]);
    assert_eq!(phone.get("/").status, 303);
    assert_eq!(laptop.get("/").status, 200);
    let out = laptop.post("/logout", &[]);
    assert_eq!(out.location(), "/login");
    assert_eq!(laptop.get("/").status, 303);
    assert_eq!(site.count("SELECT COUNT(*) FROM sessions"), 0);
}

#[test]
fn scheduled_tasks_are_validated_scoped_and_written_for_the_agent() {
    let site = site();
    let id = with_alice_domain(&site);
    site.user("root", "admin");
    let file = site.dir.join("generated/cron/alice-shop.com.json");
    let mut alice = site.login("alice");
    alice.get(&format!("/domains/{id}/cron"));
    assert_eq!(alice.post(&format!("/domains/{id}/cron"), &[("schedule", " */5  * * * * "), ("command", "php cron.php")]).status, 303);
    let page = alice.get(&format!("/domains/{id}/cron"));
    assert!(page.text.contains("*/5 * * * *") && page.text.contains("php cron.php"));
    assert_eq!(fs::read_to_string(&file).unwrap().trim(), r#"{"jobs":[{"command":"php cron.php","schedule":"*/5 * * * *"}]}"#);

    // Nothing that could become a second cron line, another user or a cron special gets stored.
    for (schedule, command) in [("* * * * * root", "id"), ("@reboot", "id"), ("* * * *", "id"), ("* * * * *", "date +%H"), ("* * * * *", "a\nroot b"), ("* * * * *", " "), ("*/5 * * * x", "id")] {
        alice.post(&format!("/domains/{id}/cron"), &[("schedule", schedule), ("command", command)]);
    }
    assert_eq!(site.count("SELECT COUNT(*) FROM cron_jobs"), 1);

    // Another customer can neither see nor add nor delete.
    let mut mallory = site.login("mallory");
    assert_eq!(mallory.get(&format!("/domains/{id}/cron")).status, 404);
    mallory.post(&format!("/domains/{id}/cron"), &[("schedule", "* * * * *"), ("command", "id")]);
    mallory.post(&format!("/domains/{id}/cron/1/delete"), &[]);
    assert_eq!(site.count("SELECT COUNT(*) FROM cron_jobs"), 1);

    // A suspended site runs nothing; unsuspending brings the tasks back.
    let mut root = site.login("root");
    root.get(&format!("/domains/{id}"));
    root.post(&format!("/domains/{id}/status"), &[("status", "suspended")]);
    assert!(!file.exists());
    root.post(&format!("/domains/{id}/status"), &[("status", "active")]);
    assert!(file.exists());

    alice.get(&format!("/domains/{id}/cron"));
    alice.post(&format!("/domains/{id}/cron/1/delete"), &[]);
    assert!(!file.exists(), "no tasks, no file");
    alice.post(&format!("/domains/{id}/cron"), &[("schedule", "0 3 * * *"), ("command", "sh backup.sh")]);
    alice.post(&format!("/domains/{id}/delete"), &[]);
    assert!(!file.exists(), "deleting the domain removes its tasks");
    assert_eq!(site.count("SELECT COUNT(*) FROM cron_jobs"), 0);
}

#[test]
fn the_domain_page_shows_what_the_agent_reported() {
    let site = site();
    let id = with_alice_domain(&site);
    site.user("root", "admin");
    let mut alice = site.login("alice");
    let mut root = site.login("root");
    let url = format!("/domains/{id}");
    assert!(alice.get(&url).text.contains("waiting for the agent"), "nothing reported yet");

    let conf = fs::read_to_string(site.dir.join("generated/nginx/alice-shop.com.conf")).unwrap();
    let report = |state: &str, config: &str| {
        fs::create_dir_all(site.dir.join("status")).unwrap();
        let body = serde_json::json!({ "state": state, "config": config, "message": "certbot: <b>/etc/letsencrypt</b> failed" });
        fs::write(site.dir.join("status/alice-shop.com.json"), body.to_string()).unwrap();
    };
    report("applied", &c::sha256(&conf));
    assert!(alice.get(&url).text.contains(r#"<em class="pill lime">live</em>"#));

    report("failed", &c::sha256(&conf));
    let customer = alice.get(&url).text;
    assert!(customer.contains("not applied") && customer.contains("DNS") && !customer.contains("letsencrypt"), "customers do not see server details");
    let admin = root.get(&url).text;
    assert!(admin.contains("certbot: &lt;b&gt;/etc/letsencrypt&lt;/b&gt; failed"), "admins see the reason, escaped");

    // A report about an older config does not count for the new one.
    alice.post(&format!("{url}/settings"), &[("php_version", "8.2")]);
    assert!(alice.get(&url).text.contains("waiting for the agent"));
    fs::write(site.dir.join("status/alice-shop.com.json"), "not json").unwrap();
    assert_eq!(alice.get(&url).status, 200);
}

#[test]
fn backups_are_listed_from_the_agents_report_and_only_real_ones_can_be_restored() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/backups");
    assert!(alice.get(&url).text.contains("No backups yet."));

    fs::create_dir_all(site.dir.join("status/backups")).unwrap();
    fs::write(site.dir.join("status/backups/alice-shop.com.json"), r#"["2026-01-02","2026-01-03","../../etc","<b>x</b>"]"#).unwrap();
    let page = alice.get(&url).text;
    assert!(page.find("2026-01-03").unwrap() < page.find("2026-01-02").unwrap(), "newest first");
    assert!(!page.contains("etc") && !page.contains("<b>x"), "only real days are shown");

    for day in ["2026-01-01", "../../etc", ""] {
        alice.post(&format!("{url}/restore"), &[("day", day)]);
    }
    let mut mallory = site.login("mallory");
    assert_eq!(mallory.get(&url).status, 404);
    mallory.post(&format!("{url}/restore"), &[("day", "2026-01-03")]);
    assert!(site.generated("restore").is_empty(), "nothing was requested yet");

    alice.get(&url);
    assert_eq!(alice.post(&format!("{url}/restore"), &[("day", "2026-01-03")]).status, 303);
    let jobs = site.generated("restore");
    let job: serde_json::Value = serde_json::from_str(&jobs[0].1).unwrap();
    assert_eq!((jobs.len(), job["domain"].as_str(), job["day"].as_str()), (1, Some("alice-shop.com"), Some("2026-01-03")));
    assert_eq!(site.count("SELECT COUNT(*) FROM audit_log WHERE action = 'backup.restore'"), 1);
}

#[test]
fn sftp_passwords_are_shown_once_and_reach_the_agent_sealed() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let page = alice.get(&format!("/domains/{id}"));
    let user = format!("wn-{}", &c::sha256("alice-shop.com")[..12]);
    assert!(page.text.contains(&user) && page.text.contains("Turn on SFTP"));

    let shown = alice.post(&format!("/domains/{id}/sftp"), &[]);
    let password = between(&shown.text, r#"id="sftp-secret">"#, "<").unwrap().to_string();
    assert_eq!(password.len(), 24);
    let jobs = site.generated("sftp");
    assert!(!jobs[0].1.contains(&password));
    let job: serde_json::Value = serde_json::from_str(&jobs[0].1).unwrap();
    assert_eq!((job["action"].as_str(), job["domain"].as_str()), (Some("set"), Some("alice-shop.com")));
    assert_eq!(c::decrypt_secret(&site.app.key, job["password"].as_str().unwrap()).unwrap(), password);
    let page = alice.get(&format!("/domains/{id}")).text;
    assert!(!page.contains(&password) && page.contains("New SFTP password") && page.contains("Turn off SFTP"));

    // Someone else's site: nothing happens.
    let mut mallory = site.login("mallory");
    mallory.post(&format!("/domains/{id}/sftp"), &[]);
    mallory.post(&format!("/domains/{id}/sftp/disable"), &[]);
    assert_eq!(site.generated("sftp").len(), 1);

    // Public keys: only whole, plain key lines reach the agent, and only from the owner.
    let key = format!("ssh-ed25519 {} alice@laptop", "A".repeat(68));
    let keys = format!("/domains/{id}/sftp/keys");
    mallory.post(&keys, &[("keys", &key)]);
    for bad in [format!("command=\"sh\" {key}"), "-----BEGIN OPENSSH PRIVATE KEY-----".to_string(), format!("{key}\nssh-dss {}", "A".repeat(68)), format!("{key} two words")] {
        alice.post(&keys, &[("keys", &bad)]);
    }
    assert_eq!(site.generated("sftp").len(), 1);
    alice.post(&keys, &[("keys", &format!("\n  {key}  \n\n"))]);
    let job = &site.generated("sftp")[1].1;
    assert!(job.contains(r#""action":"keys""#) && job.contains(&format!(r#""keys":["{key}"]"#)), "{job}");
    assert!(alice.get(&format!("/domains/{id}")).text.contains(&key));
    alice.post(&keys, &[("keys", "")]);
    assert!(site.generated("sftp")[2].1.contains(r#""keys":[]"#));
    for (name, _) in site.generated("sftp").iter().skip(1) {
        fs::remove_file(site.dir.join("generated/sftp").join(name)).unwrap();
    }

    alice.post(&format!("/domains/{id}/sftp/disable"), &[]);
    let jobs = site.generated("sftp");
    assert!(jobs[1].1.contains(r#""action":"disable""#) && jobs[1].1.contains(r#""password":null"#));
    assert_eq!(site.count("SELECT sftp_enabled FROM domains"), 0);

    // Suspending the account locks the SFTP login too, and it stays off afterwards.
    alice.get(&format!("/domains/{id}"));
    alice.post(&format!("/domains/{id}/sftp"), &[]);
    site.user("root", "admin");
    let mut root = site.login("root");
    root.get("/users");
    let alice_id = site.count("SELECT id FROM users WHERE username = 'alice'");
    root.post(&format!("/users/{alice_id}/suspend"), &[]);
    let jobs = site.generated("sftp");
    assert_eq!(jobs.len(), 4);
    assert!(jobs[3].1.contains(r#""action":"disable""#));
    root.post(&format!("/users/{alice_id}/unsuspend"), &[]);
    assert_eq!((site.count("SELECT sftp_enabled FROM domains"), site.generated("sftp").len()), (0, 4));
}

#[test]
fn the_mail_page_shows_the_dkim_record_the_agent_published() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/mail");
    let page = alice.get(&url).text;
    assert!(page.contains("10 mail.alice-shop.com.") && page.contains("Appears here a minute after"));

    fs::create_dir_all(site.dir.join("status/dkim")).unwrap();
    let record = format!("v=DKIM1; k=rsa; p={}", "MIIBIjANBgkqhkiG9w0BAQEF+/".repeat(15));
    fs::write(site.dir.join("status/dkim/alice-shop.com.txt"), &record).unwrap();
    // (the page escapes "=" and "/", so look for the part of the key without them)
    assert!(alice.get(&url).text.contains("MIIBIjANBgkqhkiG9w0BAQEF"));
    // Anything that is not a key is not shown.
    fs::write(site.dir.join("status/dkim/alice-shop.com.txt"), "v=DKIM1; k=rsa; p=<script>alert(1)</script>").unwrap();
    let page = alice.get(&url).text;
    assert!(!page.contains("alert(1)") && page.contains("Appears here a minute after"));
}

#[test]
fn mail_forwards_are_published_as_one_list_per_domain() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/forwards");
    alice.get(&format!("/domains/{id}/mail"));
    alice.post(&url, &[("local_part", "info"), ("destination", "Alice@Example.org")]);
    alice.post(&url, &[("local_part", "info"), ("destination", "bob+shop@example.org")]);
    let list = site.generated("forwards");
    assert_eq!(list[0].0, "alice-shop.com.json");
    assert_eq!(list[0].1.trim(), r#"{"forwards":[{"from":"info","to":"alice@example.org"},{"from":"info","to":"bob+shop@example.org"}]}"#);
    assert!(alice.get(&format!("/domains/{id}/mail")).text.contains("info@alice-shop.com → alice@example.org"));

    // A catch-all is the address "*".
    alice.post(&url, &[("local_part", "*"), ("destination", "all@example.org")]);
    assert!(site.generated("forwards")[0].1.contains(r#"{"from":"*","to":"all@example.org"}"#));
    assert!(alice.get(&format!("/domains/{id}/mail")).text.contains("*@alice-shop.com → all@example.org"));
    alice.post(&format!("{url}/3/delete"), &[]);

    // Refused: a loop, a duplicate, and anything that is not one plain address.
    for to in ["info@alice-shop.com", "alice@example.org", "a@example.org, b@example.org", "a b@example.org", "|sh@example.org", "nope"] {
        alice.post(&url, &[("local_part", "info"), ("destination", to)]);
    }
    assert_eq!(site.count("SELECT COUNT(*) FROM mail_forwards"), 2);

    // Someone else's domain: nothing happens, and ids do not cross domains.
    let mut mallory = site.login("mallory");
    mallory.get("/dashboard");
    mallory.post(&url, &[("local_part", "info"), ("destination", "mallory@example.org")]);
    mallory.post(&format!("{url}/1/delete"), &[]);
    let other: i64 = mallory.post("/domains", &[("name", "mallory.com"), ("php_version", "8.3")]).location().rsplit('/').next().unwrap().parse().unwrap();
    mallory.post(&format!("/domains/{other}/forwards/1/delete"), &[]);
    assert_eq!(site.count("SELECT COUNT(*) FROM mail_forwards"), 2);

    alice.post(&format!("{url}/1/delete"), &[]);
    alice.post(&format!("{url}/2/delete"), &[]);
    assert!(site.generated("forwards").is_empty());
}

#[test]
fn database_backups_are_listed_and_restored_only_by_their_owner() {
    let site = site();
    with_alice_domain(&site);
    let mut alice = site.login("alice");
    alice.get("/databases");
    alice.post("/databases", &[("name", "shop")]);
    let name = site.text("SELECT name FROM databases");
    assert!(alice.get("/databases").text.contains(r#"href="/databases/1/backups""#));
    assert!(alice.get("/databases/1/backups").text.contains("No backups yet."));

    fs::create_dir_all(site.dir.join("status/backups/db")).unwrap();
    fs::write(site.dir.join(format!("status/backups/db/{name}.json")), r#"["2026-01-02","2026-01-03","../../etc"]"#).unwrap();
    let page = alice.get("/databases/1/backups").text;
    assert!(page.contains("2026-01-03") && !page.contains("etc"));

    let mut mallory = site.login("mallory");
    assert_eq!(mallory.get("/databases/1/backups").status, 404);
    mallory.post("/databases/1/backups/restore", &[("day", "2026-01-03")]);
    alice.post("/databases/1/backups/restore", &[("day", "2026-01-09")]);
    assert!(site.generated("restore").is_empty());

    alice.post("/databases/1/backups/restore", &[("day", "2026-01-03")]);
    let jobs = site.generated("restore");
    assert_eq!(jobs.len(), 1);
    assert!(jobs[0].1.contains(&format!(r#""database":"{name}""#)) && jobs[0].1.contains(r#""day":"2026-01-03""#));
}

#[test]
fn a_removed_domain_cannot_be_taken_over_before_the_agent_cleared_it() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    alice.get(&format!("/domains/{id}"));
    alice.post(&format!("/domains/{id}/delete"), &[]);
    let mut mallory = site.login("mallory");
    mallory.get("/domains");
    mallory.post("/domains", &[("name", "alice-shop.com"), ("php_version", "8.3")]);
    assert_eq!(site.count("SELECT COUNT(*) FROM domains"), 0);
    // The agent is done: the marker is gone, the name is free again.
    fs::remove_file(site.dir.join("generated/removed/alice-shop.com.json")).unwrap();
    mallory.post("/domains", &[("name", "alice-shop.com"), ("php_version", "8.3")]);
    assert_eq!(site.count("SELECT COUNT(*) FROM domains"), 1);
}

#[test]
fn files_can_be_uploaded_and_downloaded_byte_for_byte() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let base = format!("/domains/{id}/files");
    assert!(alice.get(&base).text.contains(r#"enctype="multipart/form-data""#));
    // Binary on purpose, with line breaks and almost-a-boundary inside.
    let logo: Vec<u8> = [&[0u8, 255, 13, 10][..], b"--Xb\r\n\r\nnot a part\r\n", &[0, 1, 2]].concat();
    alice.post(&format!("{base}/mkdir"), &[("dir", ""), ("name", "img")]);
    let r = alice.upload(&format!("{base}/upload"), &[("dir", "img")], "C:\\fakepath\\logo.png", &[1, 2, 3]);
    assert_eq!((r.status, r.location()), (303, format!("{base}?path=img").as_str()));
    alice.upload(&format!("{base}/upload"), &[("dir", "img")], "logo.png", &logo);
    assert_eq!(fs::read(site.dir.join("vhosts/alice-shop.com/httpdocs/img/logo.png")).unwrap(), logo);
    assert!(alice.get(&format!("{base}?path=img")).text.contains("download?path=img%2Flogo.png"));

    let got = site.app.handle({
        let mut req = request("GET", &format!("{base}/download?path=img/logo.png"));
        req.headers.insert("cookie".into(), alice.cookie.clone());
        req
    });
    assert_eq!((got.status, &got.body), (200, &logo));
    assert!(got.headers.iter().any(|(k, v)| k == "Content-Disposition" && v == r#"attachment; filename="logo.png""#));

    // Outside the site, bad names, no CSRF token, someone else's site: nothing is written.
    alice.upload(&format!("{base}/upload"), &[("dir", "../..")], "x.txt", b"x");
    alice.upload(&format!("{base}/upload"), &[("dir", "")], "..", b"x");
    alice.upload(&format!("{base}/upload"), &[("dir", "")], "a<b>.php", b"x");
    alice.csrf = "wrong".into();
    assert_eq!(alice.upload(&format!("{base}/upload"), &[("dir", "")], "nocsrf.txt", b"x").status, 403);
    let mut mallory = site.login("mallory");
    mallory.get("/domains");
    mallory.upload(&format!("{base}/upload"), &[("dir", "")], "evil.php", b"x");
    assert_eq!(mallory.get(&format!("{base}/download?path=img/logo.png")).status, 404);
    let root = site.dir.join("vhosts/alice-shop.com/httpdocs");
    assert!(!root.join("evil.php").exists() && !root.join("nocsrf.txt").exists() && !site.dir.join("vhosts/x.txt").exists());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 2, "only index.html and img/");
}

#[test]
fn admins_see_whether_the_agent_is_alive_and_which_services_run() {
    let site = site();
    site.user("root", "admin");
    site.user("alice", "customer");
    let mut root = site.login("root");
    assert!(root.get("/").text.contains("The agent has never reported."));

    let report = |at: i64| fs::write(site.dir.join("status/server.json"), format!(r#"{{"at":{at},"services":{{"nginx":"active","postfix":"failed","<b>":"active","x":"<i>"}}}}"#)).unwrap();
    fs::create_dir_all(site.dir.join("status")).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    report(now);
    let page = root.get("/").text;
    assert!(page.contains("nginx · active") && page.contains("postfix · failed") && !page.contains("<b>") && !page.contains("<i>"));
    assert!(!page.contains("The agent"));

    report(now - 600);
    assert!(root.get("/").text.contains("The agent stopped reporting."));

    // Waiting package updates and a pending restart are the admin's to know.
    assert!(!root.get("/").text.contains("system updates"));
    fs::write(site.dir.join("status/usage.json"), r#"{"at":1,"kb":{},"mail_kb":{"hello@alice-shop.com":3072},"updates":7,"reboot_required":true}"#).unwrap();
    let page = root.get("/").text;
    assert!(page.contains("7 system updates are waiting.") && page.contains("The server needs a restart"), "{page}");
    assert!(!site.login("alice").get("/").text.contains("system updates"));
    // So is an SSH server that takes keys from a site's own folder.
    assert!(!page.contains("Match User wn-*"));
    fs::write(site.dir.join("status/usage.json"), r#"{"at":1,"kb":{},"ssh_keys_open":true}"#).unwrap();
    assert!(root.get("/").text.contains("Match User wn-*") && !site.login("alice").get("/").text.contains("Match User wn-*"));

    // A change the agent gave up on shows up with its reason, for the admin only, until cleared.
    fs::create_dir_all(site.dir.join("generated/mail")).unwrap();
    fs::write(site.dir.join("generated/mail/1798700000000-000007-autoreply-hello@alice-shop.com.json.failed"), r#"{"password":"v1.sealed"}"#).unwrap();
    fs::write(site.dir.join("generated/mail/1798700000000-000007-autoreply-hello@alice-shop.com.json.failed.reason"), "chown: <b>no</b> such user").unwrap();
    // The owner of the site learns that it failed, not why; the owner of a similarly named site learns nothing.
    let shop: i64 = site.login("alice").post("/domains", &[("name", "alice-shop.com"), ("php_version", "8.3")]).location().rsplit('/').next().unwrap().parse().unwrap();
    let page = site.login("alice").get(&format!("/domains/{shop}")).text;
    assert!(page.contains("could not apply 1 changes to this site") && page.contains(">mail<") && !page.contains("such user"), "{page}");
    // Jobs named after an action on the site count as well (certificate, SFTP, WordPress ...).
    fs::create_dir_all(site.dir.join("generated/certs")).unwrap();
    fs::write(site.dir.join("generated/certs/1798700000001-000008-set-alice-shop.com.json.failed"), "{}").unwrap();
    assert!(site.login("alice").get(&format!("/domains/{shop}")).text.contains("could not apply 2 changes to this site"));
    fs::remove_file(site.dir.join("generated/certs/1798700000001-000008-set-alice-shop.com.json.failed")).unwrap();
    // An archive the server could not unpack shows up the same way.
    fs::create_dir_all(site.dir.join("generated/extract")).unwrap();
    fs::write(site.dir.join("generated/extract/1798700000002-000009-extract-alice-shop.com.json.failed"), "{}").unwrap();
    assert!(site.login("alice").get(&format!("/domains/{shop}")).text.contains("could not apply 2 changes to this site"));
    assert!(site.login("alice").get(&format!("/domains/{shop}/files")).text.contains("could not unpack an archive"));
    fs::remove_file(site.dir.join("generated/extract/1798700000002-000009-extract-alice-shop.com.json.failed")).unwrap();
    fs::rename(site.dir.join("generated/mail/1798700000000-000007-autoreply-hello@alice-shop.com.json.failed"), site.dir.join("generated/mail/1798700000000-000007-autoreply-hello@my-alice-shop.com.json.failed")).unwrap();
    assert!(!site.login("alice").get(&format!("/domains/{shop}")).text.contains("could not apply"));
    fs::rename(site.dir.join("generated/mail/1798700000000-000007-autoreply-hello@my-alice-shop.com.json.failed"), site.dir.join("generated/mail/1798700000000-000007-autoreply-hello@alice-shop.com.json.failed")).unwrap();
    let page = root.get("/").text;
    assert!(page.contains("could not apply 1 changes") && page.contains("mail · autoreply-hello@alice-shop.com") && page.contains("chown: &lt;b&gt;no&lt;/b&gt; such user") && !page.contains("v1.sealed"), "{page}");
    assert!(!site.login("alice").get("/").text.contains("could not apply"));
    site.login("alice").post("/jobs/failed/clear", &[]);
    assert!(site.dir.join("generated/mail/1798700000000-000007-autoreply-hello@alice-shop.com.json.failed").exists());
    root.post("/jobs/failed/clear", &[]);
    assert!(!root.get("/").text.contains("could not apply") && fs::read_dir(site.dir.join("generated/mail")).unwrap().count() == 0);

    // An admin can restart a service the agent reported, and nothing else.
    root.post("/services/restart", &[("service", "postfix")]);
    root.post("/services/restart", &[("service", "sshd; reboot")]);
    root.post("/services/restart", &[("service", "x")]);
    let jobs = site.generated("services");
    assert!(jobs.len() == 1 && jobs[0].1.contains(r#""action":"restart""#) && jobs[0].1.contains(r#""service":"postfix""#), "{jobs:?}");

    // None of this is a customer's business.
    let mut alice = site.login("alice");
    let page = alice.get("/").text;
    assert!(!page.contains("The agent") && !page.contains("nginx · active"));
    alice.post("/services/restart", &[("service", "postfix")]);
    assert_eq!(site.generated("services").len(), 1);
}

#[test]
fn the_domain_page_shows_the_disk_usage_the_agent_measured() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    assert!(alice.get(&format!("/domains/{id}")).text.contains("Disk usage"));
    fs::create_dir_all(site.dir.join("status")).unwrap();
    fs::write(site.dir.join("status/usage.json"), r#"{"at":1767135600,"kb":{"alice-shop.com":2048,"other.com":999999}}"#).unwrap();
    assert!(alice.get(&format!("/domains/{id}")).text.contains("2.0 MB"));
}

#[test]
fn site_logs_are_shown_to_the_owner_only_and_never_as_markup() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/logs");
    assert!(alice.get(&url).text.contains("Nothing logged yet."));
    fs::create_dir_all(site.dir.join("status/logs")).unwrap();
    fs::write(site.dir.join("status/logs/alice-shop.com.access.log"), "203.0.113.9 \"GET /<script>alert(1)</script>\" 404\n").unwrap();
    fs::write(site.dir.join("status/logs/alice-shop.com.error.log"), "[error] primary script unknown\n").unwrap();
    let page = alice.get(&url).text;
    assert!(page.contains("primary script unknown") && page.contains("203.0.113.9") && !page.contains("<script>alert(1)"));
    assert_eq!(site.login("mallory").get(&url).status, 404);
    // A vhost written by an older panel is brought up to date at start.
    let conf = site.dir.join("generated/nginx/alice-shop.com.conf");
    fs::write(&conf, "# old template\n").unwrap();
    site.app.resync();
    // The vhost names exactly the files the agent reads.
    assert!(site.generated("nginx")[0].1.contains("access_log /var/log/nginx/wn-alice-shop.com.access.log;"));
}

#[test]
fn php_limits_are_one_of_the_offered_choices_and_reach_the_vhost() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let page = alice.get(&format!("/domains/{id}")).text;
    assert!(page.contains(r#"<option value="32" selected>32 MB</option>"#) && page.contains(r#"<option value="256" selected>256 MB</option>"#));
    let save = |alice: &mut Client, upload: &str, memory: &str| alice.post(&format!("/domains/{id}/settings"), &[("php_version", "8.3"), ("upload_mb", upload), ("php_memory_mb", memory)]);
    save(&mut alice, "128", "512");
    let conf = &site.generated("nginx")[0].1;
    assert!(conf.contains("client_max_body_size 128m;") && conf.contains(r#"fastcgi_param PHP_ADMIN_VALUE "memory_limit=512M";"#));
    for (upload, memory) in [("9999", "512"), ("128", "-1"), ("128m; evil", "512"), ("", "512")] {
        save(&mut alice, upload, memory);
    }
    assert_eq!((site.count("SELECT upload_mb FROM domains"), site.count("SELECT php_memory_mb FROM domains")), (128, 512));
}

#[test]
fn protected_folders_send_a_sealed_login_to_the_agent() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/protected");
    alice.get(&format!("/domains/{id}"));
    alice.post(&url, &[("path", "/shop/admin/"), ("username", "bob"), ("password", "a good folder pass")]);
    alice.post(&url, &[("path", ""), ("username", "all"), ("password", "a good folder pass")]);
    let jobs = site.generated("protect");
    assert_eq!(jobs.len(), 2);
    assert!(jobs[0].1.contains(r#""action":"set""#) && jobs[0].1.contains(r#""domain":"alice-shop.com""#) && jobs[0].1.contains(r#""path":"shop/admin""#) && jobs[0].1.contains(r#""user":"bob""#));
    assert!(jobs[0].1.contains(r#""password":"v1."#) && !jobs[0].1.contains("a good folder pass"), "the password must be sealed");
    assert!(jobs[1].1.contains(r#""path":"""#));
    let page = alice.get(&format!("/domains/{id}")).text;
    assert!(page.contains(">/shop/admin<") && page.contains(">bob<"), "{page}");

    // "protected" only once the agent says nginx does it.
    assert!(page.contains("waiting for the agent") && !page.contains(">protected<"));
    std::fs::create_dir_all(site.dir.join("status")).unwrap();
    std::fs::write(site.dir.join("status/protect.json"), r#"{"alice-shop.com":["shop/admin"]}"#).unwrap();
    assert_eq!(alice.get(&format!("/domains/{id}")).text.matches(">protected<").count(), 1);

    // Protecting the folder again replaces its login instead of adding a second one.
    alice.post(&url, &[("path", "shop/admin"), ("username", "eve"), ("password", "another folder pass")]);
    assert_eq!(site.count("SELECT COUNT(*) FROM protected_dirs WHERE username = 'eve'"), 1);
    assert_eq!(site.count("SELECT COUNT(*) FROM protected_dirs"), 2);

    // Refused: paths that leave the site or need quoting, odd user names, weak passwords.
    for (path, user, pass) in [("../etc", "bob", "a good folder pass"), ("a b", "bob", "a good folder pass"), (".git", "bob", "a good folder pass"), ("x", "bob:x", "a good folder pass"), ("x", "", "a good folder pass"), ("x", "bob", "short")] {
        alice.post(&url, &[("path", path), ("username", user), ("password", pass)]);
    }
    assert_eq!(site.count("SELECT COUNT(*) FROM protected_dirs"), 2);
    assert_eq!(site.generated("protect").len(), 3);

    // Someone else's domain: nothing happens.
    let mut mallory = site.login("mallory");
    mallory.get("/dashboard");
    mallory.post(&url, &[("path", "x"), ("username", "mallory"), ("password", "a good folder pass")]);
    mallory.post(&format!("{url}/1/delete"), &[]);
    assert_eq!(site.count("SELECT COUNT(*) FROM protected_dirs"), 2);

    alice.post(&format!("{url}/1/delete"), &[]);
    let jobs = site.generated("protect");
    assert!(jobs[3].1.contains(r#""action":"delete""#) && jobs[3].1.contains(r#""path":"shop/admin""#) && jobs[3].1.contains(r#""password":null"#), "{}", jobs[3].1);
    assert_eq!(site.count("SELECT COUNT(*) FROM protected_dirs"), 1);
}

#[test]
fn aliases_add_names_to_the_vhost_and_stay_unique_on_the_server() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/aliases");
    alice.get(&format!("/domains/{id}"));
    alice.post(&url, &[("name", "Alice-Shop.net")]);
    alice.post(&url, &[("name", "a-second-name.org")]);
    let conf = site.generated("nginx").into_iter().find(|f| f.0 == "alice-shop.com.conf").unwrap().1;
    assert!(conf.contains("server_name alice-shop.com www.alice-shop.com a-second-name.org www.a-second-name.org alice-shop.net www.alice-shop.net;"), "{conf}");
    assert!(alice.get(&format!("/domains/{id}")).text.contains(">alice-shop.net<"));

    // Refused: a name that is taken (as a site or as an alias), the site itself, www, and nonsense.
    for name in ["alice-shop.net", "alice-shop.com", "www.other.com", "no spaces.com", "x.com; include /etc/passwd"] {
        alice.post(&url, &[("name", name)]);
    }
    assert_eq!(site.count("SELECT COUNT(*) FROM domain_aliases"), 2);

    // Nobody can add an alias as a site of their own, or touch someone else's aliases.
    let mut mallory = site.login("mallory");
    mallory.get("/domains");
    mallory.post("/domains", &[("name", "alice-shop.net"), ("php_version", "8.3")]);
    assert_eq!(site.count("SELECT COUNT(*) FROM domains WHERE name = 'alice-shop.net'"), 0);
    mallory.post(&url, &[("name", "mallory.net")]);
    mallory.post(&format!("{url}/1/delete"), &[]);
    assert_eq!(site.count("SELECT COUNT(*) FROM domain_aliases"), 2);

    alice.post(&format!("{url}/1/delete"), &[]);
    let conf = site.generated("nginx").into_iter().find(|f| f.0 == "alice-shop.com.conf").unwrap().1;
    assert!(conf.contains("server_name alice-shop.com www.alice-shop.com a-second-name.org www.a-second-name.org;"), "{conf}");
}

#[test]
fn the_panels_own_address_cannot_become_a_site_or_an_alias() {
    let site = site_with(|cfg| {
        cfg.trust_proxy = true;
        cfg.origin = "https://panel.example.com".into();
    });
    site.user("root", "admin");
    let origin = Some("https://panel.example.com");
    let proxy: &[(&str, &str)] = &[("host", "panel.example.com"), ("x-forwarded-proto", "https")];
    let mut root = site.client();
    assert_eq!(root.send("POST", "/login", Some(&[("username", "root"), ("password", "root long password!")]), origin, proxy).status, 303);
    root.send("GET", "/domains", None, None, proxy);
    let csrf = root.csrf.clone();
    for (url, name) in [("/domains", "panel.example.com"), ("/domains", "shop.example.com"), ("/domains/1/aliases", "panel.example.com"), ("/domains/1/aliases", "fine.example.com")] {
        root.send("POST", url, Some(&[("_csrf", &csrf), ("name", name), ("php_version", "8.3")]), origin, proxy);
    }
    assert_eq!(site.count("SELECT COUNT(*) FROM domains WHERE name = 'shop.example.com'"), 1);
    assert_eq!(site.count("SELECT COUNT(*) FROM domains"), 1);
    assert_eq!(site.count("SELECT COUNT(*) FROM domain_aliases WHERE name = 'fine.example.com'"), 1);
    assert_eq!(site.count("SELECT COUNT(*) FROM domain_aliases"), 1);
}

#[test]
fn wordpress_install_creates_the_database_and_hands_the_agent_sealed_logins() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/wordpress");
    alice.get(&format!("/domains/{id}"));
    // Refused before anything is created: odd user names, no title.
    for (title, user) in [("", "boss"), ("Shop", "x'; system('id'); //"), ("Shop", "ab")] {
        alice.post(&url, &[("title", title), ("admin_user", user), ("admin_email", "boss@example.org")]);
    }
    assert_eq!(site.count("SELECT COUNT(*) FROM databases"), 0);

    let page = alice.post(&url, &[("title", "Alice's <Shop>"), ("admin_user", "boss"), ("admin_email", "Boss@Example.org")]);
    assert_eq!(page.status, 200);
    let password = between(&page.text, r#"id="wp-secret">"#, "<").unwrap().to_string();
    assert_eq!(password.len(), 24);
    assert_eq!(site.count(&format!("SELECT COUNT(*) FROM databases WHERE name = 'alice_wp{id}' AND domain_id = {id}")), 1);
    let job = &site.generated("apps")[0].1;
    for part in [r#""action":"wordpress""#, r#""domain":"alice-shop.com""#, r#""title":"Alice's <Shop>""#, r#""admin_user":"boss""#, r#""admin_email":"boss@example.org""#, r#""admin_password":"v1."#, r#""db_password":"v1."#] {
        assert!(job.contains(part), "{part} missing in {job}");
    }
    assert!(job.contains(&format!(r#""db_name":"alice_wp{id}""#)) && !job.contains(&password), "{job}");
    assert_eq!(site.generated("databases").len(), 1);

    // The agent's verdict shows on the site's page; the reason only to admins.
    std::fs::create_dir_all(site.dir.join("status/apps")).unwrap();
    std::fs::write(site.dir.join("status/apps/alice-shop.com.json"), r#"{"app":"wordpress","state":"failed","message":"curl: /var/www secret path"}"#).unwrap();
    let page = alice.get(&format!("/domains/{id}")).text;
    assert!(page.contains(">failed<") && !page.contains("secret path"));
    std::fs::write(site.dir.join("status/apps/alice-shop.com.json"), r#"{"app":"wordpress","state":"installed"}"#).unwrap();
    assert!(alice.get(&format!("/domains/{id}")).text.contains(">installed<"));

    // After a failed install the next try reuses the database with a new password.
    let again = alice.post(&url, &[("title", "Second try"), ("admin_user", "boss"), ("admin_email", "boss@example.org")]);
    assert_eq!(again.status, 200);
    assert_eq!(site.count("SELECT COUNT(*) FROM databases"), 1);
    assert!(site.generated("databases")[1].1.contains(r#""action":"password""#));
    assert_eq!(site.generated("apps").len(), 2);

    // A site with files of its own is not overwritten, and nobody installs into someone else's site.
    std::fs::write(site.dir.join("vhosts/alice-shop.com/httpdocs/shop.php"), "<?php").unwrap();
    alice.post(&url, &[("title", "Again"), ("admin_user", "boss"), ("admin_email", "boss@example.org")]);
    let mut mallory = site.login("mallory");
    mallory.get("/dashboard");
    mallory.post(&url, &[("title", "Mine"), ("admin_user", "mallory"), ("admin_email", "m@example.org")]);
    assert_eq!(site.generated("apps").len(), 2);
    assert_eq!(site.count("SELECT COUNT(*) FROM databases"), 1);
}

#[test]
fn the_logs_page_shows_the_visitors_the_agent_counted() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    assert!(alice.get(&format!("/domains/{id}/logs")).text.contains("No visits counted yet."));
    std::fs::create_dir_all(site.dir.join("status/logs")).unwrap();
    std::fs::write(site.dir.join("status/logs/alice-shop.com.stats.json"), r#"{"offset":9,"days":{"2026-12-29":{"hits":7,"bytes":2048,"visitors":3},"2026-12-30":{"hits":41,"bytes":5,"visitors":12}},"seen":["ab12"]}"#).unwrap();
    let page = alice.get(&format!("/domains/{id}/logs")).text;
    let (newer, older) = (page.find("2026-12-30").unwrap(), page.find("2026-12-29").unwrap());
    assert!(newer < older && page.contains(r#"<td class="mono">12</td><td class="mono">41</td>"#) && page.contains("2.0 KB") && !page.contains("ab12"), "{page}");
    // Nobody reads another customer's numbers.
    let mut mallory = site.login("mallory");
    assert_eq!(mallory.get(&format!("/domains/{id}/logs")).status, 404);
}

#[test]
fn a_customers_plan_limits_mailboxes_databases_and_web_space() {
    let site = site();
    let id = with_alice_domain(&site);
    let alice_id = site.count("SELECT id FROM users WHERE username = 'alice'");
    site.user("root", "admin");
    let mut root = site.login("root");
    let mut alice = site.login("alice");

    // Only an admin changes a plan, and nonsense is refused.
    let plan = format!("/users/{alice_id}/plan");
    assert_eq!(alice.get(&plan).status, 404);
    alice.post(&plan, &[("max_domains", "99"), ("max_mailboxes", "99"), ("max_databases", "99"), ("disk_mb", "0")]);
    assert!(root.get(&plan).text.contains(r#"name="max_mailboxes" value="100""#));
    root.post(&plan, &[("max_domains", "5"), ("max_mailboxes", "-1"), ("max_databases", "1"), ("disk_mb", "1")]);
    assert_eq!(site.count("SELECT max_mailboxes * 1000 + max_databases FROM users WHERE username = 'alice'"), 100_020);
    root.post(&plan, &[("max_domains", "5"), ("max_mailboxes", "1"), ("max_databases", "1"), ("disk_mb", "1")]);
    assert_eq!(site.count("SELECT max_mailboxes * 1000 + max_databases * 10 + disk_mb FROM users WHERE username = 'alice'"), 1011);
    // A refused form goes back with a message.
    fn said(c: &mut Client, r: Reply) -> String {
        c.get(r.location()).text
    }

    let mail = format!("/domains/{id}/mail");
    assert_eq!(alice.post(&mail, &[("local_part", "one"), ("password", "a long enough pass phrase")]).status, 303);
    let r = alice.post(&mail, &[("local_part", "two"), ("password", "a long enough pass phrase")]);
    assert!(said(&mut alice, r).contains("This plan allows 1 mailboxes."));
    assert_eq!(alice.post("/databases", &[("name", "one")]).status, 200);
    let r = alice.post("/databases", &[("name", "two")]);
    assert!(said(&mut alice, r).contains("This plan allows 1 databases."));
    assert_eq!((site.count("SELECT COUNT(*) FROM mailboxes"), site.count("SELECT COUNT(*) FROM databases")), (1, 1));

    // The dashboard shows what is used. Below the limit files can be added; at the limit they cannot,
    // but deleting still works. Another customer's sites do not count.
    std::fs::create_dir_all(site.dir.join("status")).unwrap();
    let usage = |kb: u32| std::fs::write(site.dir.join("status/usage.json"), format!(r#"{{"at":1,"kb":{{"alice-shop.com":{kb},"other.com":999999}}}}"#)).unwrap();
    usage(512);
    let home = alice.get("/").text;
    assert!(home.contains("1 / 1") && home.contains("512 KB / 1.0 MB"), "{home}");
    assert_eq!(alice.post(&format!("/domains/{id}/files/new"), &[("dir", ""), ("name", "a.txt")]).status, 303);
    usage(1024);
    let r = alice.post(&format!("/domains/{id}/files/new"), &[("dir", ""), ("name", "b.txt")]);
    assert!(said(&mut alice, r).contains("web space are used up"));
    let r = alice.upload(&format!("/domains/{id}/files/upload"), &[("dir", "")], "c.png", &[1]);
    assert!(said(&mut alice, r).contains("web space are used up"));
    let r = alice.post("/domains", &[("name", "alice-two.com"), ("php_version", "8.3")]);
    assert!(said(&mut alice, r).contains("web space are used up"));
    assert_eq!(site.count("SELECT COUNT(*) FROM domains"), 1);
    let r = alice.post(&format!("/domains/{id}/files/save"), &[("path", "a.txt"), ("contents", "still editable")]);
    assert!(!said(&mut alice, r).contains("used up"));
    assert_eq!(alice.post(&format!("/domains/{id}/files/delete"), &[("path", "a.txt")]).status, 303);

    // Admins have no plan.
    assert!(!root.get("/").text.contains(" / "));
}

#[test]
fn an_own_certificate_reaches_the_agent_with_the_key_sealed() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/certificate");
    let cert = "-----BEGIN CERTIFICATE-----\r\nMIIB\r\n-----END CERTIFICATE-----";
    let key = "-----BEGIN PRIVATE KEY-----\nMIIEtopsecret\n-----END PRIVATE KEY-----";
    // Refused before anything reaches the agent: not PEM, a key with a password, someone else's site.
    alice.post(&url, &[("certificate", "hello"), ("private_key", key)]);
    alice.post(&url, &[("certificate", cert), ("private_key", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n-----END ENCRYPTED PRIVATE KEY-----")]);
    alice.post(&url, &[("certificate", cert), ("private_key", cert)]);
    site.login("mallory").post(&url, &[("certificate", cert), ("private_key", key)]);
    assert!(site.generated("certs").is_empty());

    assert_eq!(alice.post(&url, &[("certificate", cert), ("private_key", key)]).status, 303);
    let job = &site.generated("certs")[0].1;
    assert!(job.contains(r#""action":"set""#) && job.contains(r#""domain":"alice-shop.com""#) && job.contains(r#"-----BEGIN CERTIFICATE-----\nMIIB\n"#), "{job}");
    assert!(!job.contains("topsecret") && job.contains(r#""key":"v1."#), "the key must be sealed: {job}");

    // The page shows what the agent reported, including why it refused.
    let page = alice.get(&format!("/domains/{id}")).text;
    assert!(!page.contains("Remove my certificate"));
    fs::create_dir_all(site.dir.join("status/certs")).unwrap();
    fs::write(site.dir.join("status/certs/alice-shop.com.json"), r#"{"state":"installed","names":["alice-shop.com","<b>x"],"not_after":"2027-05-01T12:00:00Z","issuer":"Some CA","error":"the certificate is not for alice-shop.com"}"#).unwrap();
    let page = alice.get(&format!("/domains/{id}")).text;
    assert!(page.contains("2027-05-01<") && page.contains("Some CA") && page.contains("the certificate is not for alice-shop.com") && page.contains("&lt;b&gt;x") && page.contains("Remove my certificate"), "{page}");
    assert!(page.contains("HTTPS is off for this site") && !page.contains(r#"<em class="pill red">expired</em>"#) && !page.contains("runs out soon"));
    // Names the site answers to but the certificate does not cover; a wildcard covers one level.
    assert!(page.contains(r#"not valid for <span class="mono" translate="no">www.alice-shop.com</span>"#), "{page}");
    alice.post(&format!("/domains/{id}/aliases"), &[("name", "alice-store.com")]);
    let soon = webnoobs_panel::sys::iso(webnoobs_panel::sys::now() + 5 * 86_400_000);
    fs::write(site.dir.join("status/certs/alice-shop.com.json"), format!(r#"{{"state":"installed","names":["alice-shop.com","*.alice-shop.com","*.com"],"not_after":"{soon}","issuer":"Some CA"}}"#)).unwrap();
    let page = alice.get(&format!("/domains/{id}")).text;
    assert!(page.contains(r#"not valid for <span class="mono" translate="no">www.alice-store.com</span>"#) && page.contains("runs out soon"), "{page}");
    // The dashboard says so too, to the owner and nobody else's customer.
    assert!(alice.get("/").text.contains("A site’s own certificate runs out"));
    site.user("carol", "customer");
    assert!(!site.login("carol").get("/").text.contains("A site’s own certificate runs out"));
    fs::write(site.dir.join("status/certs/alice-shop.com.json"), r#"{"state":"installed","names":["alice-shop.com"],"not_after":"2020-05-01T12:00:00Z","issuer":"Some CA"}"#).unwrap();
    assert!(alice.get(&format!("/domains/{id}")).text.contains(r#"<em class="pill red">expired</em>"#));

    assert_eq!(alice.post(&format!("{url}/delete"), &[]).status, 303);
    assert!(site.generated("certs")[1].1.contains(r#""action":"delete""#));
}

#[test]
fn a_site_can_send_its_visitors_to_another_address() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let settings = format!("/domains/{id}/settings");
    let conf = || fs::read_to_string(site.dir.join("generated/nginx/alice-shop.com.conf")).unwrap();
    // Nothing that nginx could read as more than an address, and no loop.
    for bad in ["example.org", "ftp://example.org", "https://example.org/a b", "https://example.org/$host", "https://example.org/x;}", "https://example.org/?q=1", "https://exa mple.org", "https://example.org:99999", "https://alice-shop.com", "https://www.alice-shop.com/shop"] {
        alice.post(&settings, &[("php_version", "8.3"), ("redirect_to", bad)]);
        assert_eq!(site.text("SELECT redirect_to FROM domains"), "", "{bad}");
    }
    assert!(!conf().contains("return 301"));

    alice.post(&settings, &[("php_version", "8.3"), ("redirect_to", "https://Example.org:8443/shop/")]);
    assert_eq!(site.text("SELECT redirect_to FROM domains"), "https://example.org:8443/shop");
    assert!(conf().contains("location / { return 301 https://example.org:8443/shop$request_uri; }") && !conf().contains("fastcgi_pass"), "{}", conf());
    assert!(alice.get(&format!("/domains/{id}")).text.contains(r#"name="redirect_to" value="https://example.org:8443/shop""#));
    // The site cannot also answer to the name it redirects to.
    alice.post(&format!("/domains/{id}/aliases"), &[("name", "example.org")]);
    assert_eq!(site.count("SELECT COUNT(*) FROM domain_aliases"), 0);

    alice.post(&settings, &[("php_version", "8.3"), ("redirect_to", "")]);
    assert!(conf().contains("fastcgi_pass") && !conf().contains("return 301"));
}

#[test]
fn php_run_time_and_error_display_are_per_site_settings() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let settings = format!("/domains/{id}/settings");
    let conf = || fs::read_to_string(site.dir.join("generated/nginx/alice-shop.com.conf")).unwrap();
    assert!(!conf().contains("fastcgi_read_timeout") && !conf().contains("display_errors"));
    alice.post(&settings, &[("php_version", "8.3"), ("php_seconds", "45")]);
    assert_eq!(site.count("SELECT php_seconds FROM domains"), 30, "only the offered choices");
    alice.post(&settings, &[("php_version", "8.3"), ("php_seconds", "300"), ("php_display_errors", "on")]);
    assert!(conf().contains("fastcgi_read_timeout 300s;") && conf().contains(r#"fastcgi_param PHP_VALUE "display_errors=1";"#), "{}", conf());
    let page = alice.get(&format!("/domains/{id}")).text;
    assert!(page.contains(r#"<option value="300" selected>"#) && page.contains(r#"name="php_display_errors" checked"#));
    alice.post(&settings, &[("php_version", "8.3"), ("error_pages", "on")]);
    assert!(conf().contains("    error_page 404 /404.html;\n    error_page 500 502 503 504 /50x.html;\n") && alice.get(&format!("/domains/{id}")).text.contains(r#"name="error_pages" checked"#));
    // Unticking the box turns it off again; the run time stays.
    alice.post(&settings, &[("php_version", "8.3")]);
    assert!(conf().contains("fastcgi_read_timeout 300s;") && !conf().contains("display_errors") && !conf().contains("error_page"));
}

#[test]
fn a_backup_can_be_asked_for_now_but_only_one_at_a_time() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/backups/now");
    assert!(alice.get(&format!("/domains/{id}/backups")).text.contains("Back up now"));
    site.login("mallory").post(&url, &[]);
    assert!(site.generated("backup").is_empty());
    alice.post(&url, &[]);
    alice.post(&url, &[]);
    let jobs = site.generated("backup");
    assert!(jobs.len() == 1 && jobs[0].1.contains(r#""domain":"alice-shop.com""#), "{jobs:?}");
    // Once the agent has taken the job, the next one is accepted.
    fs::remove_file(site.dir.join("generated/backup").join(&jobs[0].0)).unwrap();
    alice.post(&url, &[]);
    assert_eq!(site.generated("backup").len(), 1);

    // The same for a database, and not for somebody else's.
    alice.post("/databases", &[("name", "shop")]);
    let db = site.count("SELECT id FROM databases");
    assert!(alice.get(&format!("/databases/{db}/backups")).text.contains("Back up now"));
    site.login("mallory").post(&format!("/databases/{db}/backups/now"), &[]);
    assert_eq!(site.generated("backup").len(), 1);
    alice.post(&format!("/databases/{db}/backups/now"), &[]);
    alice.post(&format!("/databases/{db}/backups/now"), &[]);
    let jobs = site.generated("backup");
    assert!(jobs.len() == 2 && jobs.iter().any(|j| j.1.contains(r#""database":"alice_shop""#)), "{jobs:?}");

    // A dump the agent could not make shows on the owner's list of databases, and on nobody else's.
    assert!(!alice.get("/databases").text.contains("could not apply"));
    fs::write(site.dir.join("generated/backup/1798700000000-000009-alice_shop.json.failed"), "{}").unwrap();
    assert!(alice.get("/databases").text.contains("could not apply a change to"));
    assert!(!site.login("mallory").get("/databases").text.contains("could not apply"));
}

#[test]
fn a_mailbox_can_answer_by_itself_while_its_owner_is_away() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    alice.post(&format!("/domains/{id}/mail"), &[("local_part", "hello"), ("password", "a good mailbox pass")]);
    let mailbox = site.count("SELECT id FROM mailboxes");
    let url = format!("/domains/{id}/mail/{mailbox}/autoreply");
    let before = site.generated("mail").len();
    // Not somebody else's mailbox, and a reply needs a subject.
    site.login("mallory").post(&url, &[("subject", "x"), ("text", "x")]);
    alice.post(&url, &[("subject", ""), ("text", "Back on Monday.")]);
    assert_eq!(site.generated("mail").len(), before);

    alice.post(&url, &[("subject", "Away"), ("text", "Back on Monday.\r\n</textarea><script>x</script>")]);
    let jobs = site.generated("mail");
    let job = &jobs.last().unwrap().1;
    assert!(job.contains(r#""action":"autoreply""#) && job.contains(r#""address":"hello@alice-shop.com""#) && job.contains(r#"Back on Monday.\n</textarea>"#), "{job}");
    let page = alice.get(&format!("/domains/{id}/mail")).text;
    assert!(page.contains(r#"Automatic reply <em class="pill lime">on</em>"#) && page.contains("&lt;/textarea&gt;&lt;script&gt;") && !page.contains("<script>x"), "{page}");

    alice.post(&url, &[("subject", "Away"), ("text", "")]);
    assert_eq!(site.text("SELECT autoreply_subject || autoreply_text FROM mailboxes"), "");

    // The quota can be changed from the page too, within the limits, and only by the owner.
    let quota = format!("/domains/{id}/mail/{mailbox}/quota");
    site.login("mallory").post(&quota, &[("quota_mb", "2048")]);
    alice.post(&quota, &[("quota_mb", "1")]);
    assert_eq!(site.count("SELECT quota_mb FROM mailboxes"), 1024);
    alice.post(&quota, &[("quota_mb", "2048")]);
    assert_eq!(site.count("SELECT quota_mb FROM mailboxes"), 2048);
    // What the agent measured shows next to the quota, with a warning from 90 % on.
    fs::create_dir_all(site.dir.join("status")).unwrap();
    fs::write(site.dir.join("status/usage.json"), r#"{"at":1,"kb":{},"mail_kb":{"hello@alice-shop.com":1048576}}"#).unwrap();
    let page = alice.get(&format!("/domains/{id}/mail")).text;
    assert!(page.contains("1.0 GB") && !page.contains("almost full"), "{page}");
    fs::write(site.dir.join("status/usage.json"), r#"{"at":1,"kb":{},"mail_kb":{"hello@alice-shop.com":1900000}}"#).unwrap();
    assert!(alice.get(&format!("/domains/{id}/mail")).text.contains("almost full"));
    let token = alice.api_token(&password_of("alice"), &[]).unwrap();
    assert!(api(&site, Some(&token), "GET", &format!("/domains/{id}/mailboxes"), None, &[]).text.contains(r#""used_bytes":1945600000"#));
    assert!(site.generated("mail").iter().any(|j| j.1.contains(r#""action":"set""#) && j.1.contains(r#""quota_mb":2048"#) && j.1.contains(r#""password":null"#)));
    assert!(site.generated("mail").iter().any(|j| j.1.contains(r#""action":"autoreply""#) && j.1.contains(r#""text":"""#)));
}

#[test]
fn a_backup_can_be_copied_into_the_site_folder_to_fetch_it() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let url = format!("/domains/{id}/backups/copy");
    fs::create_dir_all(site.dir.join("status/backups")).unwrap();
    fs::write(site.dir.join("status/backups/alice-shop.com.json"), r#"["2026-12-30"]"#).unwrap();
    assert!(alice.get(&format!("/domains/{id}/backups")).text.contains("Copy to site folder"));
    // Only a day there is a backup for, and only the owner.
    alice.post(&url, &[("day", "2026-12-29")]);
    alice.post(&url, &[("day", "../../etc")]);
    site.login("mallory").post(&url, &[("day", "2026-12-30")]);
    assert!(site.generated("backup").is_empty());
    // Another site's pending job whose name ends the same way does not block this one.
    fs::create_dir_all(site.dir.join("generated/backup")).unwrap();
    fs::write(site.dir.join("generated/backup/1-000001-my-alice-shop.com.json"), "{}").unwrap();
    alice.post(&url, &[("day", "2026-12-30")]);
    assert_eq!(site.generated("backup").len(), 2);
    fs::remove_file(site.dir.join("generated/backup/1-000001-my-alice-shop.com.json")).unwrap();
    alice.post(&url, &[("day", "2026-12-30")]); // one at a time
    let jobs = site.generated("backup");
    assert_eq!(jobs.len(), 1);
    assert!(jobs[0].1.contains(r#""domain":"alice-shop.com""#) && jobs[0].1.contains(r#""day":"2026-12-30""#), "{}", jobs[0].1);
}

#[test]
fn a_database_dump_can_be_copied_into_the_folder_of_its_site() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let id_text = id.to_string();
    alice.post("/databases", &[("name", "loose")]);
    alice.post("/databases", &[("name", "shop"), ("domain_id", id_text.as_str())]);
    let loose = site.count("SELECT id FROM databases WHERE name = 'alice_loose'");
    let shop = site.count("SELECT id FROM databases WHERE name = 'alice_shop'");
    fs::create_dir_all(site.dir.join("status/backups/db")).unwrap();
    for name in ["alice_loose", "alice_shop"] {
        fs::write(site.dir.join(format!("status/backups/db/{name}.json")), r#"["2026-12-30"]"#).unwrap();
    }
    // A database without a site has no folder to go to; nobody else's dump; only a day that exists.
    assert!(!alice.get(&format!("/databases/{loose}/backups")).text.contains("Copy to site folder"));
    alice.post(&format!("/databases/{loose}/backups/copy"), &[("day", "2026-12-30")]);
    site.login("mallory").post(&format!("/databases/{shop}/backups/copy"), &[("day", "2026-12-30")]);
    alice.post(&format!("/databases/{shop}/backups/copy"), &[("day", "2026-12-29")]);
    assert!(site.generated("backup").is_empty());
    assert!(alice.get(&format!("/databases/{shop}/backups")).text.contains("Copy to site folder"));
    alice.post(&format!("/databases/{shop}/backups/copy"), &[("day", "2026-12-30")]);
    let jobs = site.generated("backup");
    assert!(jobs.len() == 1 && jobs[0].1.contains(r#""database":"alice_shop""#) && jobs[0].1.contains(r#""domain":"alice-shop.com""#) && jobs[0].1.contains(r#""day":"2026-12-30""#), "{jobs:?}");
}

#[test]
fn a_site_can_turn_away_visitors_by_address() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let settings = format!("/domains/{id}/settings");
    let conf = || fs::read_to_string(site.dir.join("generated/nginx/alice-shop.com.conf")).unwrap();
    // Nothing but addresses reaches the vhost.
    for bad in ["all", "203.0.113.7; allow all", "203.0.113.0/33", "example.org"] {
        alice.post(&settings, &[("php_version", "8.3"), ("blocked_ips", bad)]);
        assert!(!conf().contains("deny 2") && !conf().contains("allow"), "{bad}");
    }
    alice.post(&settings, &[("php_version", "8.3"), ("blocked_ips", "203.0.113.7\r\n2001:DB8::/32, 203.0.113.7")]);
    assert!(conf().contains("    client_max_body_size 32m;\n    deny 203.0.113.7;\n    deny 2001:db8::/32;\n"), "{}", conf());
    assert!(alice.get(&format!("/domains/{id}")).text.contains("203.0.113.7\n2001:db8::/32</textarea>"));
    // Saving the form with the field emptied lifts the block.
    alice.post(&settings, &[("php_version", "8.3"), ("blocked_ips", "")]);
    assert!(!conf().contains("deny 2"));

    // The preferred name: one of three words, and the other of the site's two names is sent to it.
    assert!(!conf().contains("if ("));
    alice.post(&settings, &[("php_version", "8.3"), ("preferred_name", "evil.example")]);
    assert!(!conf().contains("if ("));
    alice.post(&settings, &[("php_version", "8.3"), ("preferred_name", "bare")]);
    assert!(conf().contains("    if ($host = www.alice-shop.com) { return 301 $scheme://alice-shop.com$request_uri; }\n"), "{}", conf());
    assert!(alice.get(&format!("/domains/{id}")).text.contains(r#"<option value="bare" selected"#));
    alice.post(&settings, &[("php_version", "8.3"), ("preferred_name", "both")]);
    assert!(!conf().contains("if ("));
}

#[test]
fn an_owner_can_take_their_site_offline_and_back() {
    let site = site();
    let id = with_alice_domain(&site);
    let mut alice = site.login("alice");
    let settings = format!("/domains/{id}/settings");
    let conf = || fs::read_to_string(site.dir.join("generated/nginx/alice-shop.com.conf")).unwrap();
    assert!(conf().contains("fastcgi_pass"));
    site.login("mallory").post(&settings, &[("php_version", "8.3"), ("offline", "on")]);
    assert!(conf().contains("fastcgi_pass"));
    alice.post(&settings, &[("php_version", "8.3"), ("offline", "on")]);
    assert!(conf().contains("    return 503;\n") && !conf().contains("fastcgi_pass"), "{}", conf());
    // Unlike a suspension by the admin, the owner keeps full control and can undo it.
    let page = alice.get(&format!("/domains/{id}")).text;
    assert!(page.contains(r#"<em class="pill big">offline</em>"#) && page.contains(r#"name="offline" checked"#) && !page.contains("fieldset disabled"), "{page}");
    alice.post(&settings, &[("php_version", "8.3")]);
    assert!(conf().contains("fastcgi_pass") && !conf().contains("return 503"));
}
