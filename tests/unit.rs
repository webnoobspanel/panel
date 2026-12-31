mod common;

use std::fs;
use webnoobs_panel::config::Config;
use webnoobs_panel::crypto as c;
use webnoobs_panel::error::Error;
use webnoobs_panel::files;
use webnoobs_panel::html::raw;
use webnoobs_panel::provision::{nginx_config, Vhost};
use webnoobs_panel::validate as v;
use webnoobs_panel::{html, sys};

#[test]
fn html_macro_escapes_every_argument() {
    let evil = r#""><script>alert(1)</script><a href='x' onclick=y>"#;
    let out = html!(r#"<p title="{}">{}</p>"#, evil, evil).0;
    assert!(!out.contains("<script>"));
    assert!(!out.contains("\"><"));
    assert!(!out.contains("onclick=y"));
    assert_eq!(html!("{}", vec![html!("<b>{}</b>", "<i>"), html!("{}", "<u>")]).0, "<b>&lt;i&gt;</b>&lt;u&gt;");
    assert_eq!(html!("{}", raw("<br>")).0, "<br>");
    assert_eq!(html!("{}{}{}", None::<String>, Some("a&b"), 0).0, "a&amp;b0");
}

#[test]
fn hostname_validation_rejects_anything_that_could_break_a_config_file() {
    assert_eq!(v::domain_name("Example.COM").unwrap(), "example.com");
    assert_eq!(v::domain_name("xn--bcher-kva.example").unwrap(), "xn--bcher-kva.example");
    for bad in ["example", "exa mple.com", "ex;ample.com", "example.com\nserver{", "-bad.com", "bad-.com", "../etc.com", "a..com", "example.c0m", "www.example.com", "<b>.com", "exämple.com"] {
        assert!(matches!(v::domain_name(bad), Err(Error::Validation(_))), "{bad}");
    }
}

#[test]
fn other_validators() {
    assert_eq!(v::username(" Alice_1 ").unwrap(), "alice_1");
    for bad in ["ab", "1abc", "a b c", "root;", &"a".repeat(33)] {
        assert!(v::username(bad).is_err(), "{bad}");
    }
    assert!(v::email("ops@acme.example").is_ok());
    for bad in ["nope", "a@b", "a b@c.de", "a@b@c.de", "<a>@c.de", "a@c.d3"] {
        assert!(v::email(bad).is_err(), "{bad}");
    }
    assert_eq!(v::int("42", 1, 100, "limit").unwrap(), 42);
    for bad in ["", "-1", "1.5", "1e3", "101", "99999999999"] {
        assert!(v::int(bad, 1, 100, "limit").is_err(), "{bad}");
    }
    assert!(v::mail_local_part("first.last").is_ok());
    for bad in ["", ".a", "a.", "a..b", "a@b", "a b"] {
        assert!(v::mail_local_part(bad).is_err(), "{bad}");
    }
    assert!(v::db_identifier("shop_2").is_ok());
    for bad in ["s", "2shop", "shop-1", "shop`", &"s".repeat(17)] {
        assert!(v::db_identifier(bad).is_err(), "{bad}");
    }
    for bad in ["", ".", "..", "a/b", "a\\b", "trailing.", "x\0y"] {
        assert!(v::file_name(bad).is_err(), "{bad:?}");
    }
}

fn vhost_config(name: &str, php: &str, ssl: bool, force: bool, suspended: bool) -> Result<String, Error> {
    vhost_with_aliases(name, php, ssl, force, suspended, &[])
}

fn vhost_with_aliases(name: &str, php: &str, ssl: bool, force: bool, suspended: bool, aliases: &[String]) -> Result<String, Error> {
    let mut cfg = Config::for_dir(std::path::Path::new("unused"));
    cfg.vhosts_root = "/var/www/vhosts".into();
    let conf = nginx_config(&cfg, &Vhost { name, php_version: php, ssl_enabled: ssl, force_https: force, suspended, upload_mb: 32, php_memory_mb: 256, php_seconds: 30, php_display_errors: false, error_pages: false, preferred: "", blocked_ips: "", aliases, redirect_to: "" })?;
    // Path separators differ when the tests run on Windows.
    Ok(conf.replace("vhosts\\example.com\\httpdocs", "vhosts/example.com/httpdocs"))
}

#[test]
fn nginx_config_matches_what_the_agent_accepts() {
    // agent/testdata holds the files the agent's validator is tested against.
    for (file, php, ssl, force, suspended) in
        [("plain.conf", "8.3", false, false, false), ("ssl.conf", "8.2", true, false, false), ("force-https.conf", "8.4", true, true, false), ("suspended.conf", "8.3", false, false, true), ("suspended-ssl.conf", "8.3", true, true, true)]
    {
        let golden = fs::read_to_string(format!("agent/testdata/{file}")).unwrap().replace("\r\n", "\n");
        assert_eq!(vhost_config("example.com", php, ssl, force, suspended).unwrap(), golden, "{file}");
    }
    let aliases = ["example.net".to_string(), "shop.example.org".to_string()];
    let golden = fs::read_to_string("agent/testdata/aliases.conf").unwrap().replace("\r\n", "\n");
    assert_eq!(vhost_with_aliases("example.com", "8.3", false, false, false, &aliases).unwrap(), golden);
    // Both server blocks of an HTTPS site answer to the aliases, and a bad name never reaches the file.
    assert_eq!(vhost_with_aliases("example.com", "8.3", true, false, false, &aliases).unwrap().matches("www.example.com example.net www.example.net shop.example.org www.shop.example.org;").count(), 2);
    assert!(vhost_with_aliases("example.com", "8.3", false, false, false, &["x.com; include /etc/passwd".to_string()]).is_err());

    let mut cfg = Config::for_dir(std::path::Path::new("unused"));
    cfg.vhosts_root = "/var/www/vhosts".into();
    let redirect = Vhost { name: "example.com", php_version: "8.3", ssl_enabled: true, force_https: false, suspended: false, upload_mb: 32, php_memory_mb: 256, php_seconds: 30, php_display_errors: false, error_pages: false, preferred: "", blocked_ips: "", aliases: &[], redirect_to: "https://example.org/shop" };
    let golden = fs::read_to_string("agent/testdata/redirect.conf").unwrap().replace("\r\n", "\n");
    assert_eq!(nginx_config(&cfg, &redirect).unwrap().replace("vhosts\\example.com\\httpdocs", "vhosts/example.com/httpdocs"), golden);

    // The PHP settings beyond the defaults add exactly the two lines the agent's test adds to plain.conf.
    let tuned = Vhost { name: "example.com", php_version: "8.3", ssl_enabled: false, force_https: false, suspended: false, upload_mb: 32, php_memory_mb: 256, php_seconds: 120, php_display_errors: true, error_pages: true, preferred: "www", blocked_ips: "203.0.113.7 2001:db8::/32 not-an-address 10.0.0.0/33", aliases: &[], redirect_to: "" };
    let plain = fs::read_to_string("agent/testdata/plain.conf").unwrap().replace("\r\n", "\n");
    let memory = "        fastcgi_param PHP_ADMIN_VALUE \"memory_limit=256M\";\n";
    let want = plain.replace(memory, &format!("{memory}        fastcgi_read_timeout 120s;\n        fastcgi_param PHP_VALUE \"display_errors=1\";\n"));
    let want = want.replace("    client_max_body_size 32m;\n", "    client_max_body_size 32m;\n    if ($host = example.com) { return 301 $scheme://www.example.com$request_uri; }\n    error_page 404 /404.html;\n    error_page 500 502 503 504 /50x.html;\n    deny 203.0.113.7;\n    deny 2001:db8::/32;\n");
    assert_ne!(want, plain);
    assert_eq!(nginx_config(&cfg, &tuned).unwrap().replace("vhosts\\example.com\\httpdocs", "vhosts/example.com/httpdocs"), want);
    let odd = Vhost { php_seconds: 99999, php_display_errors: false, error_pages: false, preferred: "example.org", blocked_ips: "", ..tuned };
    assert_eq!(nginx_config(&cfg, &odd).unwrap().replace("vhosts\\example.com\\httpdocs", "vhosts/example.com/httpdocs"), plain);
}

#[test]
fn nginx_config_refuses_a_domain_name_that_did_not_pass_validation() {
    assert!(vhost_config("evil.com; include /etc/passwd", "8.3", false, false, false).is_err());
    let conf = vhost_config("example.com", "9.9", true, true, false).unwrap();
    assert!(conf.contains("php8.4-fpm"), "unknown PHP versions fall back to a known one");
    assert!(conf.contains("return 301 https://"));
}

#[test]
fn passwords_policy_hashing_verification() {
    assert!(v::password("short", None).is_err());
    assert!(v::password("aaaaaaaaaaaaaaaa", None).is_err());
    assert!(v::password("password123", None).is_err());
    assert!(v::password("alice-is-my-name", Some("alice")).is_err());
    let hash = c::hash_password("correct horse battery");
    assert!(hash.starts_with("scrypt$32768$8$1$"));
    assert!(c::verify_password("correct horse battery", &hash));
    assert!(!c::verify_password("correct horse batterz", &hash));
    assert!(!c::verify_password("anything", "garbage"));
    assert!(!c::verify_password("anything", "scrypt$1073741824$8$1$AAAA$AAAA"), "absurd parameters are refused, not computed");
}

#[test]
fn hashes_and_secrets_from_the_node_panel_still_work() {
    // Produced by the previous (Node.js) implementation.
    let node_hash = "scrypt$32768$8$1$hnNJQoou/clEQOeVa8qu+Q==$4PGr8QyP+vDZLFXdpKeTmMyv3zBsYq6zB3nUfP+elkrNghP6frAYRT4lIwA1E99LxQ0+vCTjEi2pZIMk9CPcLA==";
    assert!(c::verify_password("correct horse battery", node_hash));
    assert!(!c::verify_password("correct horse batterz", node_hash));

    let mut cfg = Config::for_dir(std::path::Path::new("unused"));
    cfg.secret = Some("test".into());
    let key = c::load_key(&cfg).unwrap();
    assert_eq!(c::decrypt_secret(&key, "v1.IEcX7qdy1-pSp2wZ.XB-5yFujNh2v7sx0JZai3Q.zPcn6Ezp6CLHjLQ").unwrap(), "Abc-123_x.Y");
}

#[test]
fn passwords_are_unicode_normalised() {
    let hash = c::hash_password("pässword ﬁ long enough");
    assert!(c::verify_password("pässword fi long enough", &hash), "NFKC: the ligature and the two letters are the same password");
}

#[test]
fn totp_matches_the_rfc_6238_test_vector_and_rejects_replays() {
    let secret = c::base32_encode(b"12345678901234567890");
    assert_eq!(c::base32_decode(&secret).unwrap(), b"12345678901234567890");
    assert_eq!(c::hotp(&c::base32_decode(&secret).unwrap(), c::totp_counter(59_000) as u64), "287082");
    let counter = c::verify_totp(&secret, "287082", 0, 59_000);
    assert_eq!(counter, Some(1));
    assert_eq!(c::verify_totp(&secret, "287082", 1, 59_000), None, "same code cannot be used twice");
    assert_eq!(c::verify_totp(&secret, "000000", 0, 59_000), None);
    assert_eq!(c::verify_totp(&secret, "28708", 0, 59_000), None);
}

#[test]
fn secrets_at_rest_round_trip_and_detect_tampering() {
    let key = c::random_bytes::<32>();
    let blob = c::encrypt_secret(&key, "JBSWY3DPEHPK3PXP");
    assert!(!blob.contains("JBSWY3DPEHPK3PXP"));
    assert_eq!(c::decrypt_secret(&key, &blob).unwrap(), "JBSWY3DPEHPK3PXP");
    let mut parts: Vec<&str> = blob.split('.').collect();
    parts[3] = "dGFtcGVyZWQ";
    assert!(c::decrypt_secret(&key, &parts.join(".")).is_err());
    assert!(c::decrypt_secret(&c::random_bytes::<32>(), &blob).is_err(), "wrong key");
}

#[test]
fn generated_passwords_use_only_characters_the_agent_accepts() {
    let p = c::generate_password(24);
    assert_eq!(p.len(), 24);
    assert!(p.chars().all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch)));
    assert_ne!(p, c::generate_password(24));
}

#[test]
fn dates() {
    assert_eq!(sys::iso(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(sys::iso(1_798_664_597_123), "2026-12-30T21:03:17.123Z");
    assert_eq!(sys::iso(951_782_400_000), "2000-02-29T00:00:00.000Z");
    assert_eq!(sys::format_date(1_798_664_597_123), "2026-12-30 21:03 UTC");
    assert_eq!(sys::format_bytes(1023), "1023 B");
    assert_eq!(sys::format_bytes(1536), "1.5 KB");
    assert_eq!(sys::format_bytes(50 * 1024 * 1024), "50 MB");
}

#[test]
fn file_manager_cannot_leave_the_docroot() {
    let base = std::env::temp_dir().join(format!("wn-files-{}-{}", std::process::id(), sys::now()));
    let (root, outside) = (base.join("root"), base.join("outside"));
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), "nope").unwrap();

    for bad in ["../secret.txt", "sub/../../x", "..", "a\\..\\..\\x", "x\0y", "/etc/passwd/../..", "sub/./x"] {
        assert!(files::resolve_inside(&root, bad).is_err(), "{bad:?}");
    }
    assert_eq!(files::resolve_inside(&root, "/sub/").unwrap(), std::path::absolute(root.join("sub")).unwrap());

    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&outside, root.join("escape")).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_dir(&outside, root.join("escape")).is_ok();
    if linked {
        assert!(files::resolve_inside(&root, "escape/secret.txt").is_err());
        assert!(files::read_text(&root, "escape/secret.txt").is_err());
        assert!(files::write_text(&root, "escape/new.txt", "x", true).is_err());
        assert_eq!(files::list_dir(&root, "").unwrap().iter().find(|e| e.name == "escape").unwrap().kind, "link");
        // Deleting a link removes the link, never what it points to.
        files::remove(&root, "escape").unwrap();
        assert_eq!(fs::read_to_string(outside.join("secret.txt")).unwrap(), "nope");
    } else {
        eprintln!("note: could not create a symlink here; the symlink checks were skipped");
    }

    files::write_text(&root, "sub/index.php", "<?php echo 1;", true).unwrap();
    assert_eq!(files::read_text(&root, "sub/index.php").unwrap(), "<?php echo 1;");
    assert_eq!(files::write_text(&root, "sub/index.php", "x", true).unwrap_err().status(), 409);
    files::write_text(&root, "sub/index.php", "shorter", false).unwrap();
    assert_eq!(files::read_text(&root, "sub/index.php").unwrap(), "shorter");
    assert_eq!(files::read_text(&root, "sub/missing.php").unwrap_err().status(), 404);
    fs::write(root.join("bin"), [1u8, 0, 2]).unwrap();
    assert!(files::read_text(&root, "bin").unwrap_err().exposed().unwrap().contains("Binary"));
    assert!(files::remove(&root, "").unwrap_err().exposed().unwrap().contains("cannot be deleted"));
    files::remove(&root, "sub").unwrap();
    assert!(!root.join("sub").exists());
    let _ = fs::remove_dir_all(base);
}
