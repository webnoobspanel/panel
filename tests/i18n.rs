// Every page, in German: nothing may be left untranslated.
mod common;

use common::*;
use webnoobs_panel::sys::now;
use webnoobs_panel::{crypto, i18n};

/// Visits every page as an admin with some content on it, in the given language.
fn tour(site: &Site, lang: &str) -> Vec<Reply> {
    site.user("root", "admin");
    let mut pages = Vec::new();
    let mut anon = site.client();
    anon.lang = lang.into();
    pages.push(anon.get("/login"));
    pages.push(anon.post("/login", &[("username", "root"), ("password", "wrong wrong wrong")]));
    pages.push(anon.get("/nope"));

    let mut c = site.login("root");
    c.lang = lang.into();
    c.get("/domains");
    c.post("/domains", &[("name", "example.com"), ("php_version", "8.4")]);
    c.post("/domains", &[("name", "not a domain"), ("php_version", "8.4")]);
    pages.push(c.get("/domains"));
    c.post("/domains/1/mail", &[("local_part", "hello"), ("password", "a good mailbox pass"), ("quota_mb", "500")]);
    std::fs::create_dir_all(site.dir.join("status")).unwrap();
    std::fs::write(site.dir.join("status/example.com.json"), "{}").unwrap();
    std::fs::create_dir_all(site.dir.join("status/backups")).unwrap();
    std::fs::write(site.dir.join("status/backups/example.com.json"), r#"["2026-01-03"]"#).unwrap();
    c.post("/domains/1/backups/restore", &[("day", "2026-01-03")]);
    c.post("/domains/1/backups/restore", &[("day", "2026-01-01")]);
    c.post("/domains/1/forwards", &[("local_part", "info"), ("destination", "someone@example.org")]);
    pages.push(c.get("/domains/1/mail"));
    c.post("/domains/1/forwards/1/delete", &[]);
    pages.push(c.get("/domains/1/mail"));
    pages.push(c.get("/domains/1/logs"));
    pages.push(c.post("/domains/1/sftp", &[]));
    c.get("/domains/1");
    c.post("/domains/1/sftp/disable", &[]);
    c.post("/domains/1/sftp", &[]);
    c.post("/domains/1/files/mkdir", &[("dir", ""), ("name", "assets")]);
    c.post("/domains/1/cron", &[("schedule", "*/5 * * * *"), ("command", "php cron.php")]);
    c.post("/domains/1/cron", &[("schedule", "nope"), ("command", "php cron.php")]);
    c.post("/domains/1/settings", &[("php_version", "8.3"), ("ssl_enabled", "on")]);
    c.get("/databases");
    pages.push(c.post("/databases", &[("name", "shop"), ("domain_id", "1")]));
    c.get("/users");
    let created = c.post("/users", &[("username", "bob"), ("email", "bob@example.com"), ("role", "customer"), ("max_domains", "1")]);
    // Bob's first sign-in: the forced password change, then a customer's view.
    let temp = between(&created.text, r#"id="tmp-secret">"#, "<").unwrap().to_string();
    pages.push(created);
    let mut bob = site.client();
    bob.lang = lang.into();
    bob.post("/login", &[("username", "bob"), ("password", &temp)]);
    pages.push(bob.get("/account/password"));
    bob.post("/account/password", &[("current", &temp), ("password", "short"), ("confirm", "short")]);
    pages.push(bob.get("/account/password"));
    bob.post("/account/password", &[("current", &temp), ("password", "a much better phrase"), ("confirm", "a much better phrase")]);
    for url in ["/", "/domains", "/databases", "/activity", "/account", "/api-reference"] {
        pages.push(bob.get(url));
    }
    c.post("/users/2/suspend", &[]);
    c.get("/account");
    pages.push(c.post("/account/tokens", &[("name", "billing"), ("password", &password_of("root"))]));
    c.post("/account/2fa/start", &[]);
    let setup = c.get("/account");
    let secret = between(&setup.text, r#"id="totp-secret">"#, "<").unwrap().replace(' ', "");
    pages.push(setup);
    pages.push(c.post("/account/2fa/confirm", &[("code", "000000")]));
    c.get("/account");
    let code = crypto::hotp(&crypto::base32_decode(&secret).unwrap(), crypto::totp_counter(now()) as u64);
    pages.push(c.post("/account/2fa/confirm", &[("code", &code)]));
    // The second step of signing in, with a wrong code.
    anon.post("/login", &[("username", "root"), ("password", &password_of("root"))]);
    pages.push(anon.get("/login/2fa"));
    pages.push(anon.post("/login/2fa", &[("code", "000000")]));
    for url in ["/", "/domains", "/domains/1", "/domains/1/mail", "/domains/1/files", "/domains/1/files/edit?path=index.html", "/domains/1/cron", "/domains/1/backups", "/databases", "/users", "/activity", "/account", "/account/password", "/api-reference", "/nope"] {
        let page = c.get(url);
        assert!(page.status == 200 || url == "/nope", "{url}: {}", page.status);
        pages.push(page);
    }
    pages
}

#[test]
fn i18n_german_is_complete_and_english_is_untouched() {
    let german = tour(&site(), "de-DE,de;q=0.9");
    let missing = i18n::missing("de");
    assert!(missing.is_empty(), "locales/de.json lacks {} strings:\n{}", missing.len(), missing.iter().map(|m| format!("  {m:?}: \"\",")).collect::<Vec<_>>().join("\n"));
    assert!(german[0].text.contains(r#"<html lang="de">"#) && german[0].text.contains("Anmelden"));
    assert!(german.iter().all(|p| !p.text.contains("{}")), "a translation lost its placeholder arguments");

    let english = tour(&site(), "fr");
    assert!(english[0].text.contains(r#"<html lang="en">"#) && english[0].text.contains("Sign in"));
}

#[test]
fn i18n_the_language_switch_sets_a_cookie_that_beats_the_browser_language() {
    let site = site();
    let mut c = site.client();
    let r = c.send("GET", "/lang?set=de", None, None, &[("referer", &format!("{BASE}/login?x=1"))]);
    assert_eq!((r.status, r.location()), (303, "/login?x=1"));
    assert!(r.header("set-cookie").unwrap().starts_with("wn_lang=de; Path=/"));
    assert_eq!(c.send("GET", "/lang?set=xx", None, None, &[]).status, 404);
    assert_eq!(c.send("GET", "/lang?set=de", None, None, &[("referer", "https://evil.example/x")]).location(), "/", "never redirects off-site");

    let page = c.send("GET", "/login", None, None, &[("cookie", "wn_lang=de"), ("accept-language", "en")]);
    assert!(page.text.contains(r#"<html lang="de">"#));
    assert!(page.text.contains(r#"href="/lang?set=en""#) && !page.text.contains(r#"href="/lang?set=de""#));
    // The API always speaks English.
    let api = c.send("GET", "/api/v1/me", None, None, &[("cookie", "wn_lang=de")]);
    assert!(api.text.contains("Missing or invalid API token."));
}
