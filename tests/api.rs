// End-to-end tests for the JSON API, written the way a billing system would call it.
mod common;

use common::*;
use serde_json::{json, Value};
use std::fs;
use webnoobs_panel::crypto::sha256;
use webnoobs_panel::sys::now;

/// A site with an admin (root), a customer (carol) and an admin API token.
fn setup() -> (Site, String) {
    let site = site();
    site.user("root", "admin");
    site.user("carol", "customer");
    let token = site.login("root").api_token(&password_of("root"), &[]).expect("admin token");
    (site, token)
}

fn token_for(site: &Site, username: &str, extra: &[(&str, &str)]) -> Option<String> {
    site.login(username).api_token(&password_of(username), extra)
}

fn call(site: &Site, token: &str, method: &str, url: &str, body: Option<Value>) -> Reply {
    api(site, Some(token), method, url, body, &[])
}

/// Creates customer dave with the domain dave-shop.com; returns (user id, domain id).
fn dave(site: &Site, admin: &str) -> (i64, i64) {
    let user = call(site, admin, "POST", "/users", Some(json!({ "username": "dave", "email": "dave@example.com", "max_domains": 2 })));
    assert_eq!(user.status, 201, "{}", user.text);
    let user_id = user.json()["data"]["id"].as_i64().unwrap();
    let domain = call(site, admin, "POST", "/domains", Some(json!({ "name": "dave-shop.com", "owner_id": user_id, "php_version": "8.3" })));
    assert_eq!(domain.status, 201, "{}", domain.text);
    (user_id, domain.json()["data"]["id"].as_i64().unwrap())
}

#[test]
fn creating_a_token_needs_the_account_password_and_shows_it_once() {
    let (site, admin) = setup();
    let mut browser = site.login("root");
    assert_eq!(browser.api_token("not my password", &[]), None);
    assert_eq!(site.count("SELECT COUNT(*) FROM api_tokens"), 1);

    assert!(admin.starts_with("wn_") && admin.len() == 46);
    let stored = site.text("SELECT token_hash || prefix || name FROM api_tokens");
    assert!(!stored.contains(&admin[10..]), "only a hash is stored");
    assert!(!browser.get("/account").text.contains(&admin), "the account page never shows it again");
}

#[test]
fn no_token_bad_token_or_a_browser_cookie_gives_401_with_a_json_error() {
    let (site, admin) = setup();
    for auth in [None, Some("Bearer nope".to_string()), Some(format!("Bearer {admin}x")), Some(format!("Basic {admin}")), Some(format!("bearer {admin}"))] {
        let headers: Vec<(&str, &str)> = auth.iter().map(|a| ("authorization", a.as_str())).collect();
        let r = api(&site, None, "GET", "/me", None, &headers);
        assert_eq!(r.status, 401, "{auth:?}");
        assert_eq!(r.header("www-authenticate"), Some("Bearer"));
        assert_eq!(r.json()["error"]["code"], "unauthorized");
    }
    // A logged-in browser session gets nothing from the API (no CSRF surface).
    let browser = site.login("root");
    assert_eq!(api(&site, None, "GET", "/me", None, &[("cookie", &browser.cookie)]).status, 401);
    assert_eq!(call(&site, &admin, "GET", "/me", None).json()["data"]["username"], "root");
}

#[test]
fn no_cors_cross_origin_browsers_cannot_read_responses() {
    let (site, admin) = setup();
    let preflight = api(&site, None, "OPTIONS", "/me", None, &[("origin", "https://evil.example"), ("access-control-request-method", "GET")]);
    assert!(preflight.header("access-control-allow-origin").is_none());
    let me = api(&site, Some(&admin), "GET", "/me", None, &[("origin", "https://evil.example")]);
    assert_eq!(me.status, 200);
    assert!(me.header("access-control-allow-origin").is_none());
}

#[test]
fn billing_flow_create_customer_create_domain_idempotent_retries() {
    let (site, admin) = setup();
    let body = json!({ "username": "dave", "email": "dave@example.com", "max_domains": 2 });
    let key: &[(&str, &str)] = &[("idempotency-key", "order-1-user")];
    let user = api(&site, Some(&admin), "POST", "/users", Some(body.clone()), key);
    assert_eq!(user.status, 201);
    let data = &user.json()["data"];
    let customer = data["id"].as_i64().unwrap();
    assert_eq!(data["status"], "active");
    assert_eq!(data["must_change_password"], true);
    assert_eq!(data["temporary_password"].as_str().unwrap().len(), 20);
    assert!(data.get("password_hash").is_none());

    // A retry with the same key replays the first answer instead of failing or duplicating.
    let retry = api(&site, Some(&admin), "POST", "/users", Some(body), key);
    assert_eq!(retry.status, 201);
    assert_eq!(retry.header("idempotent-replayed"), Some("true"));
    assert_eq!(retry.json(), user.json());
    assert_eq!(site.count("SELECT COUNT(*) FROM users WHERE username = 'dave'"), 1);
    let stored = site.text("SELECT response FROM idempotency_keys WHERE key = 'order-1-user'");
    assert!(!stored.contains(data["temporary_password"].as_str().unwrap()), "replayed responses are encrypted at rest");

    let misuse = api(&site, Some(&admin), "POST", "/users", Some(json!({ "username": "erin", "email": "erin@example.com" })), key);
    assert_eq!(misuse.status, 422);
    assert_eq!(misuse.json()["error"]["code"], "idempotency_key_reused");

    let domain = api(&site, Some(&admin), "POST", "/domains", Some(json!({ "name": "dave-shop.com", "owner_id": customer, "php_version": "8.3" })), &[("idempotency-key", "order-1-domain")]);
    assert_eq!(domain.status, 201);
    let domain_id = domain.json()["data"]["id"].as_i64().unwrap();
    assert_eq!(domain.json()["data"]["owner"], "dave");
    assert_eq!(domain.json()["data"]["ssl_enabled"], false);

    let patched = call(&site, &admin, "PATCH", &format!("/domains/{domain_id}"), Some(json!({ "ssl_enabled": true, "force_https": true })));
    assert_eq!(patched.json()["data"]["ssl_enabled"], true);
    assert_eq!(patched.json()["data"]["php_version"], "8.3", "PATCH leaves other fields alone");

    let listed = call(&site, &admin, "GET", &format!("/domains?owner_id={customer}"), None);
    assert_eq!(listed.json()["data"].as_array().unwrap().iter().map(|d| d["name"].as_str().unwrap()).collect::<Vec<_>>(), ["dave-shop.com"]);

    let dup = call(&site, &admin, "POST", "/domains", Some(json!({ "name": "dave-shop.com", "owner_id": customer })));
    assert_eq!(dup.status, 409);
    assert_eq!(dup.json()["error"]["code"], "conflict");

    assert_eq!(site.text("SELECT source FROM audit_log WHERE action = 'domain.create' AND target = 'dave-shop.com'"), "api");
    assert_eq!(call(&site, &admin, "GET", "/activity?limit=2", None).json()["data"].as_array().unwrap().len(), 2);
}

#[test]
fn suspending_an_account_takes_its_sites_offline_and_blocks_its_tokens() {
    let (site, admin) = setup();
    let (customer, domain_id) = dave(&site, &admin);
    // Dave signs in once, sets his own password, and makes a token for himself.
    let temp = call(&site, &admin, "POST", &format!("/users/{customer}/reset-password"), None).json()["data"]["temporary_password"].as_str().unwrap().to_string();
    let mut browser = site.client();
    browser.post("/login", &[("username", "dave"), ("password", &temp)]);
    browser.get("/account/password");
    browser.post("/account/password", &[("current", &temp), ("password", "a sturdy pass phrase"), ("confirm", "a sturdy pass phrase")]);
    let dave_token = browser.api_token("a sturdy pass phrase", &[]).expect("dave's token");
    assert_eq!(call(&site, &dave_token, "GET", "/me", None).json()["data"]["username"], "dave");

    let conf = || fs::read_to_string(site.dir.join("generated/nginx/dave-shop.com.conf")).unwrap();
    assert!(!conf().contains("return 503"));
    let s = call(&site, &admin, "POST", &format!("/users/{customer}/suspend"), None);
    assert_eq!(s.json()["data"]["status"], "suspended");
    assert!(conf().contains("return 503"), "site is offline");
    assert_eq!(call(&site, &dave_token, "GET", "/me", None).status, 401, "token stops working");
    assert_eq!(call(&site, &admin, "GET", &format!("/domains/{domain_id}"), None).json()["data"]["status"], "active", "domain keeps its own status");

    call(&site, &admin, "POST", &format!("/users/{customer}/unsuspend"), None);
    assert!(!conf().contains("return 503"), "site is back");
    assert_eq!(call(&site, &dave_token, "GET", "/me", None).status, 200);

    // Deleting the customer removes everything and tells the agent.
    assert_eq!(call(&site, &admin, "DELETE", &format!("/users/{customer}"), None).status, 200);
    assert_eq!(call(&site, &dave_token, "GET", "/me", None).status, 401);
    assert!(site.dir.join("generated/removed/dave-shop.com.json").exists());
    let me = call(&site, &admin, "GET", "/me", None).json()["data"]["id"].as_i64().unwrap();
    assert_eq!(call(&site, &admin, "DELETE", &format!("/users/{me}"), None).status, 422, "admins cannot delete themselves");
}

#[test]
fn customer_tokens_only_reach_the_customers_own_things() {
    let (site, admin) = setup();
    let (customer, domain_id) = dave(&site, &admin);
    let carol = token_for(&site, "carol", &[]).unwrap();
    for (method, url) in [
        ("GET", "/users".to_string()),
        ("GET", format!("/users/{customer}")),
        ("GET", "/server".to_string()),
        ("GET", format!("/domains/{domain_id}")),
        ("DELETE", format!("/domains/{domain_id}")),
        ("GET", format!("/domains/{domain_id}/files")),
        ("POST", format!("/users/{customer}/suspend")),
    ] {
        assert_eq!(call(&site, &carol, method, &url, None).status, 404, "{method} {url}");
    }
    assert_eq!(call(&site, &carol, "POST", &format!("/domains/{domain_id}/mailboxes"), Some(json!({ "local_part": "x", "password": "carol was here ok" }))).status, 404);
    assert_eq!(call(&site, &carol, "POST", "/domains", Some(json!({ "name": "carol-steals.com", "owner_id": customer }))).status, 403);
    assert_eq!(call(&site, &carol, "GET", &format!("/domains?owner_id={customer}"), None).json()["data"], json!([]));
    let own = call(&site, &carol, "POST", "/domains", Some(json!({ "name": "carol.dev" })));
    assert_eq!(own.status, 201);
    assert_eq!(call(&site, &carol, "POST", &format!("/domains/{}/suspend", own.json()["data"]["id"]), None).status, 404, "only admins suspend");
    assert_eq!(call(&site, &admin, "GET", "/server", None).status, 200);
}

#[test]
fn input_errors_come_back_as_structured_json() {
    let (site, admin) = setup();
    let bad = call(&site, &admin, "POST", "/domains", Some(json!({ "name": "not a domain" })));
    assert_eq!(bad.status, 422);
    assert_eq!(bad.json()["error"]["code"], "validation_failed");
    assert!(bad.json()["error"]["message"].as_str().unwrap().len() > 5);
    assert_eq!(api(&site, Some(&admin), "POST", "/domains", Some(json!("name=x.com")), &[("content-type", "application/x-www-form-urlencoded")]).status, 415);
    assert_eq!(call(&site, &admin, "POST", "/domains", Some(json!("{\"name\": "))).status, 400);
    assert_eq!(call(&site, &admin, "POST", "/domains", Some(json!("[1,2]"))).status, 400);
    assert_eq!(call(&site, &admin, "POST", "/domains", Some(json!({ "name": { "$gt": "" } }))).status, 422);
    assert_eq!(call(&site, &admin, "POST", "/domains", Some(json!({ "name": ["a.com"] }))).status, 422);
    assert_eq!(call(&site, &admin, "POST", "/domains", Some(json!("{\"__proto__\": {\"isAdmin\": true}, \"name\": \"proto.com\"}"))).status, 201);
    assert_eq!(call(&site, &admin, "GET", "/nope", None).status, 404);
    assert_eq!(call(&site, &admin, "PUT", "/domains", None).status, 405);
    assert_eq!(call(&site, &admin, "GET", "/domains/abc", None).status, 404);

    let mut huge = request("POST", "/api/v1/domains");
    huge.headers.insert("authorization".into(), format!("Bearer {admin}"));
    huge.headers.insert("content-type".into(), "application/json".into());
    huge.too_large = true;
    let r = Reply::from(site.app.handle(huge));
    assert_eq!((r.status, r.json()["error"]["code"].as_str()), (413, Some("payload_too_large")));
}

#[test]
fn files_over_the_api_stay_inside_the_docroot() {
    let (site, admin) = setup();
    let (_, id) = dave(&site, &admin);
    let content = format!("/domains/{id}/files/content");
    let put = call(&site, &admin, "PUT", &content, Some(json!({ "path": "hello.php", "contents": "<?php echo 1;", "create": true })));
    assert_eq!(put.status, 200, "{}", put.text);
    assert_eq!(call(&site, &admin, "GET", &format!("{content}?path=hello.php"), None).json()["data"]["contents"], "<?php echo 1;");
    assert_eq!(call(&site, &admin, "PUT", &content, Some(json!({ "path": "hello.php", "contents": "x", "create": true }))).status, 409);
    assert_eq!(call(&site, &admin, "PUT", &content, Some(json!({ "path": "hello.php", "contents": 5 }))).status, 422);
    for p in ["../../secret.key", "..", "a/../../b"] {
        assert_eq!(call(&site, &admin, "GET", &format!("{content}?path={}", webnoobs_panel::http::url_encode(p)), None).status, 400, "{p}");
        assert_eq!(call(&site, &admin, "PUT", &content, Some(json!({ "path": p, "contents": "x" }))).status, 400, "{p}");
    }
    let dirs = format!("/domains/{id}/files/directories");
    assert_eq!(call(&site, &admin, "POST", &dirs, Some(json!({ "path": "assets/img" }))).status, 404, "parent must exist");
    assert_eq!(call(&site, &admin, "POST", &dirs, Some(json!({ "path": "assets" }))).status, 201);
    let listing = call(&site, &admin, "GET", &format!("/domains/{id}/files"), None).json();
    let entries = listing["data"]["entries"].as_array().unwrap();
    assert_eq!(entries.iter().map(|e| e["name"].as_str().unwrap()).collect::<Vec<_>>(), ["assets", "hello.php", "index.html"], "folders first");
    assert_eq!((entries[0]["type"].as_str(), entries[0]["size"].is_null(), entries[1]["size"].as_i64()), (Some("dir"), true, Some(13)));
    assert_eq!(call(&site, &admin, "DELETE", &format!("/domains/{id}/files?path=assets"), None).status, 200);
    assert_eq!(call(&site, &admin, "DELETE", &format!("/domains/{id}/files?path="), None).status, 400);
    assert_eq!(call(&site, &admin, "DELETE", &format!("/domains/{id}/files?path=gone.txt"), None).status, 404);
}

#[test]
fn databases_and_mailboxes_one_time_passwords_no_hashes_in_output() {
    let (site, admin) = setup();
    let (customer, domain_id) = dave(&site, &admin);
    let db = call(&site, &admin, "POST", "/databases", Some(json!({ "name": "shop", "owner_id": customer, "domain_id": domain_id })));
    assert_eq!(db.status, 201, "{}", db.text);
    let data = &db.json()["data"];
    assert_eq!(data["name"], "dave_shop");
    assert_eq!(data["domain"], "dave-shop.com");
    assert_eq!(data["password"].as_str().unwrap().len(), 24);
    assert!(call(&site, &admin, "GET", &format!("/databases/{}", data["id"]), None).json()["data"].get("password").is_none());
    let reset = call(&site, &admin, "POST", &format!("/databases/{}/reset-password", data["id"]), None);
    assert_ne!(reset.json()["data"]["password"], data["password"]);

    let boxes = format!("/domains/{domain_id}/mailboxes");
    let mailbox = call(&site, &admin, "POST", &boxes, Some(json!({ "local_part": "hello", "password": "a good mailbox pass", "quota_mb": 500 })));
    assert_eq!(mailbox.status, 201, "{}", mailbox.text);
    assert_eq!(mailbox.json()["data"]["address"], "hello@dave-shop.com");
    assert_eq!(call(&site, &admin, "POST", &boxes, Some(json!({ "local_part": "hello", "password": "a good mailbox pass" }))).status, 409);
    let one = format!("{boxes}/{}", mailbox.json()["data"]["id"]);
    let changed = call(&site, &admin, "PATCH", &one, Some(json!({ "quota_mb": 2000 })));
    assert_eq!(changed.json()["data"]["quota_mb"], 2000);
    assert!(!changed.text.contains("scrypt"));
    assert_eq!(call(&site, &admin, "PATCH", &one, Some(json!({ "quota_mb": 5 }))).status, 422);
    // The quota change reached the agent without a password: it keeps the current one.
    let jobs = site.generated("mail");
    assert_eq!(jobs.len(), 2);
    assert!(jobs[1].1.contains(r#""password":null"#) && jobs[1].1.contains(r#""quota_mb":2000"#));
    assert_eq!(call(&site, &admin, "DELETE", &one, None).status, 200);
    assert_eq!(call(&site, &admin, "GET", &one, None).status, 404);

    // Scheduled tasks.
    let tasks = format!("/domains/{domain_id}/cron");
    let task = call(&site, &admin, "POST", &tasks, Some(json!({ "schedule": "*/10 * * * *", "command": "php artisan schedule:run" })));
    assert_eq!(task.status, 201, "{}", task.text);
    assert_eq!(call(&site, &admin, "POST", &tasks, Some(json!({ "schedule": "@daily", "command": "id" }))).status, 422);
    assert_eq!(call(&site, &admin, "GET", &tasks, None).json()["data"][0]["command"], "php artisan schedule:run");
    assert_eq!(call(&site, &admin, "DELETE", &format!("{tasks}/{}", task.json()["data"]["id"]), None).status, 200);
    assert_eq!(call(&site, &admin, "GET", &tasks, None).json()["data"], json!([]));

    let users = call(&site, &admin, "GET", "/users", None);
    assert!(!users.text.contains("scrypt") && !users.text.contains("totp_secret") && !users.text.contains("password_hash"));
}

#[test]
fn ip_allow_lists_expiry_and_revocation() {
    let (site, _) = setup();
    let locked = token_for(&site, "root", &[("allowed_ips", "192.0.2.10, 198.51.100.0/24")]).unwrap();
    assert_eq!(call(&site, &locked, "GET", "/me", None).status, 401);
    assert_eq!(site.count("SELECT COUNT(*) FROM audit_log WHERE action = 'api.ip_denied'"), 1);
    let local = token_for(&site, "root", &[("allowed_ips", "127.0.0.1, ::1")]).unwrap();
    assert_eq!(call(&site, &local, "GET", "/me", None).status, 200);
    let range = token_for(&site, "root", &[("allowed_ips", "127.0.0.0/8")]).unwrap();
    assert_eq!(call(&site, &range, "GET", "/me", None).status, 200);

    for bad in ["10.0.0.0/99", "not-an-ip", "10.0.0.1/8/8", "::1/129"] {
        assert_eq!(token_for(&site, "root", &[("allowed_ips", bad)]), None, "{bad}");
    }

    let expiring = token_for(&site, "root", &[("expires_in_days", "1")]).unwrap();
    assert_eq!(call(&site, &expiring, "GET", "/me", None).status, 200);
    site.exec(&format!("UPDATE api_tokens SET expires_at = {} WHERE token_hash = '{}'", now() - 1, sha256(&expiring)));
    assert_eq!(call(&site, &expiring, "GET", "/me", None).status, 401);

    let id = site.count(&format!("SELECT id FROM api_tokens WHERE token_hash = '{}'", sha256(&local)));
    let mut browser = site.login("root");
    browser.get("/account");
    browser.post(&format!("/account/tokens/{id}/revoke"), &[]);
    assert_eq!(call(&site, &local, "GET", "/me", None).status, 401);
}

#[test]
fn the_api_reference_page_is_generated_from_the_route_table() {
    let (site, _) = setup();
    let page = site.login("carol").get("/api-reference");
    assert_eq!(page.status, 200);
    assert!(page.text.contains("/api/v1/domains/:id/mailboxes"));
    assert!(page.text.contains("domains \\\n  -H \"Authorization"), "curl example keeps its line breaks");
    assert!(page.text.contains(r#"{"data": …}"#));
    assert!(!page.text.contains("/api/v1/users/:id/suspend"), "customers only see endpoints they can use");
    assert!(site.login("root").get("/api-reference").text.contains("/api/v1/users/:id/suspend"));
}

#[test]
fn a_plan_change_over_the_api_takes_effect_at_once() {
    let (site, admin) = setup();
    let (user_id, domain_id) = dave(&site, &admin);
    let user = format!("/users/{user_id}");
    assert_eq!(call(&site, &admin, "PATCH", &user, Some(json!({ "max_databases": 5000 }))).status, 422);
    let patched = call(&site, &admin, "PATCH", &user, Some(json!({ "max_databases": 0, "disk_mb": 250 })));
    let data = &patched.json()["data"];
    assert_eq!((data["max_domains"].as_i64(), data["max_mailboxes"].as_i64(), data["max_databases"].as_i64(), data["disk_mb"].as_i64()), (Some(2), Some(100), Some(0), Some(250)), "PATCH leaves other limits alone");
    let refused = call(&site, &admin, "POST", "/databases", Some(json!({ "name": "shop", "owner_id": user_id, "domain_id": domain_id })));
    assert_eq!(refused.status, 422, "{}", refused.text);
    assert_eq!(site.count("SELECT COUNT(*) FROM databases"), 0);
}
