// The panel and the agent are two programs in two languages that only share files.
// This runs both for real: the panel produces its files, the agent binary applies them,
// with stand-ins for nginx, certbot, mysql and friends that record how they were called.
//
//   cd agent && go build -o /tmp/webnoobs-agent . && cd .. && WN_AGENT=/tmp/webnoobs-agent cargo test --test agent
#![cfg(unix)]
mod common;

use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn the_agent_applies_what_the_panel_writes() {
    let Ok(agent) = std::env::var("WN_AGENT") else {
        eprintln!("note: WN_AGENT is not set; the panel-to-agent test was skipped");
        return;
    };
    let site = site();
    site.user("root", "admin");
    let mut root = site.login("root");
    root.get("/domains");
    root.post("/domains", &[("name", "example.com"), ("php_version", "8.3")]);
    root.post("/domains/1/settings", &[("php_version", "8.3"), ("ssl_enabled", "on"), ("force_https", "on")]);
    root.post("/domains", &[("name", "gone.com"), ("php_version", "8.3")]);
    root.post("/domains/1/mail", &[("local_part", "hello"), ("password", "a good mailbox pass"), ("quota_mb", "500")]);
    root.post("/domains/1/cron", &[("schedule", "*/5 * * * *"), ("command", "php cron.php")]);
    root.get("/databases");
    let created = root.post("/databases", &[("name", "shop")]);
    let db_password = between(&created.text, r#"id="db-secret">"#, "<").unwrap().to_string();
    root.post("/domains/1/forwards", &[("local_part", "sales"), ("destination", "boss@example.org")]);
    let sftp = root.post("/domains/1/sftp", &[]);
    let sftp_password = between(&sftp.text, r#"id="sftp-secret">"#, "<").unwrap().to_string();
    root.post("/domains/1/aliases", &[("name", "example.net")]);
    root.post("/domains/1/protected", &[("path", "shop/admin"), ("username", "bob"), ("password", "a good folder pass")]);
    root.post("/domains/2/delete", &[]);

    // A backup from "last night", then the site is defaced and the owner asks for the backup.
    let index = site.dir.join("vhosts/example.com/httpdocs/index.html");
    let original = fs::read_to_string(&index).unwrap();
    fs::create_dir_all(site.dir.join("backups/example.com")).unwrap();
    fs::create_dir_all(site.dir.join("status/backups")).unwrap();
    let packed = Command::new("tar").args(["--acls", "-czf"]).arg(site.dir.join("backups/example.com/2026-01-03.tar.gz")).arg("-C").arg(site.dir.join("vhosts")).args(["--", "example.com"]).status().unwrap();
    assert!(packed.success());
    fs::write(site.dir.join("status/backups/example.com.json"), r#"["2026-01-03"]"#).unwrap();
    fs::write(&index, "defaced").unwrap();
    root.get("/domains/1/backups");
    assert_eq!(root.post("/domains/1/backups/restore", &[("day", "2026-01-03")]).status, 303);

    // Stand-ins: each records its arguments and stdin; certbot also "issues" the certificate.
    let dir = &site.dir;
    let bin = dir.join("bin");
    let log = dir.join("commands.log");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(dir.join("etc/php/8.3/fpm/pool.d")).unwrap();
    let stub = |name: &str, extra: &str| {
        let file = bin.join(name);
        fs::write(&file, format!("#!/bin/sh\necho \"{name} $*\" >> \"$WN_LOG\"\ncat >> \"$WN_LOG\"\n{extra}")).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    };
    // gzip stays real: tar calls it.
    for name in ["nginx", "systemctl", "mysql", "mysqldump", "postmap", "du", "groupadd", "usermod", "chpasswd", "useradd", "userdel", "chown", "chmod", "setfacl"] {
        stub(name, "");
    }
    // The example plugin shipped with the agent, installed the way its header says.
    fs::create_dir_all(dir.join("plugins")).unwrap();
    fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/agent/plugins/on-mail-set"), dir.join("plugins/on-mail-set")).unwrap();
    fs::set_permissions(dir.join("plugins/on-mail-set"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    // No site has an account yet.
    stub("id", "exit 1\n");
    stub("certbot", "while [ $# -gt 0 ]; do case \"$1\" in -d) [ -z \"$d\" ] && d=\"$2\";; --config-dir) c=\"$2\";; esac; shift; done\nmkdir -p \"$c/live/$d\" && touch \"$c/live/$d/fullchain.pem\"\n");

    let path = |p: &str| dir.join(p).to_str().unwrap().to_string();
    let out = Command::new(agent)
        .args(["-once", "-generated", &path("generated"), "-vhosts", &path("vhosts"), "-key", &path("secret.key")])
        .args(["-nginx-dir", &path("etc/nginx"), "-php-dir", &path("etc/php"), "-letsencrypt-dir", &path("etc/letsencrypt")])
        .args(["-archive", &path("archive"), "-plugins", &path("plugins"), "-mail-dir", &path("mail"), "-cron-dir", &path("etc/cron.d"), "-backup-dir", &path("backups"), "-status", &path("status"), "-dkim-user", "", "-dovecot-group", "", "-protect-dir", &path("protect"), "-protect-conf", &path("etc/protect.conf")])
        .env("PATH", format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()))
        .env("WN_LOG", &log)
        .env_remove("PANEL_SECRET")
        .output()
        .unwrap();
    let agent_log = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "{agent_log}");
    let commands = String::from_utf8_lossy(&fs::read(&log).unwrap()).to_string();

    // The vhost passed the agent's line-by-line check and is installed byte for byte.
    let generated = fs::read_to_string(dir.join("generated/nginx/example.com.conf")).unwrap();
    assert_eq!(fs::read_to_string(dir.join("etc/nginx/webnoobs-example.com.conf")).expect(&agent_log), generated);
    assert!(commands.contains("certbot certonly --webroot") && commands.contains("-d example.com -d www.example.com -d example.net -d www.example.net --cert-name example.com"), "{commands}");
    assert!(fs::read_to_string(dir.join("etc/php/8.3/fpm/pool.d/webnoobs-example.com.conf")).unwrap().contains("listen = /run/php/php8.3-fpm-example.com.sock"));

    // Each site got its own Unix account, and the panel user can still reach the files.
    let pool = fs::read_to_string(dir.join("etc/php/8.3/fpm/pool.d/webnoobs-example.com.conf")).unwrap();
    let user = between(&pool, "user = ", "\n").unwrap();
    assert!(user.starts_with("wn-") && commands.contains(&format!("useradd --system --user-group --no-create-home --home-dir {} ", path("vhosts/example.com"))), "{commands}");
    assert!(commands.contains(&format!("chown -hR {user}:{user} {}", path("vhosts/example.com"))) && commands.contains("setfacl -RP -m u:webnoobs:rwX,u:www-data:rX"));
    assert_eq!(commands.matches("userdel wn-").count(), 1, "the deleted site's account is removed");

    // The database password the admin saw is the one the agent sets: sealed by Rust, opened by Go.
    assert!(commands.contains("CREATE DATABASE IF NOT EXISTS `root_shop`"), "{commands}\n{agent_log}");
    assert!(commands.contains(&format!("IDENTIFIED BY '{db_password}'")));

    let passwd = fs::read_to_string(dir.join("mail/passwd")).expect(&agent_log);
    assert!(passwd.starts_with("hello@example.com:{SHA512-CRYPT}$6$") && passwd.contains("storage=500M"), "{passwd}");

    // The SFTP password the owner saw is set for the account the panel named.
    assert!(sftp.text.contains(user) && commands.contains(&format!("{user}:{sftp_password}")) && commands.contains(&format!("usermod -aG webnoobs-sftp {user}")), "{commands}");

    // The protected folder: nginx gets a hash of the password the owner typed, and is told where the folder is.
    let login = fs::read_to_string(dir.join("protect/example.com").join(format!("d{}", "shop/admin".bytes().map(|b| format!("{b:02x}")).collect::<String>()))).expect(&agent_log);
    assert!(login.starts_with("bob:$6$"), "{login}");
    assert!(fs::read_to_string(dir.join("etc/protect.conf")).expect(&agent_log).contains(r#""~^example\.com/shop/admin(/|$)" "Restricted";"#));

    // The mail domain got a DKIM key, and the panel shows its DNS record.
    let dkim = fs::read_to_string(dir.join("status/dkim/example.com.txt")).expect(&agent_log);
    // Every 2048-bit RSA key starts with the same 24 characters, none of which the page escapes.
    assert!(dkim.starts_with("v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEF") && root.get("/domains/1/mail").text.contains("MIIBIjANBgkqhkiG9w0BAQEF"), "{dkim}");
    assert!(fs::read_to_string(dir.join("mail/dkim.signingtable")).unwrap().contains("*@example.com wn._domainkey.example.com"));

    assert!(commands.contains("systemctl reload opendkim"), "the example plugin did not run\n{commands}\n{agent_log}");

    // The admin's dashboard knows the agent is alive.
    assert!(dir.join("status/server.json").exists() && !root.get("/").text.contains("The agent has never reported."));

    // The forward is in the alias table.
    assert_eq!(fs::read_to_string(dir.join("mail/forwards")).expect(&agent_log), "sales@example.com boss@example.org\n");

    // The scheduled task runs as that account, in the site's web root.
    let tab = fs::read_to_string(dir.join("etc/cron.d").join(user)).expect(&agent_log);
    assert!(tab.ends_with(&format!("*/5 * * * * {user} cd {} && php cron.php\n", path("vhosts/example.com/httpdocs"))), "{tab}");

    // The panel now knows its config is live.
    assert!(root.get("/domains/1").text.contains(r#"<em class="pill lime">live</em>"#), "{agent_log}");

    // The restore brought the files back and left nothing behind.
    assert_eq!(fs::read_to_string(&index).unwrap(), original, "{agent_log}");
    assert!(!dir.join("vhosts/example.com.before-restore").exists());

    // The deleted site was archived before its files went away.
    assert!(!dir.join("vhosts/gone.com").exists(), "{agent_log}");
    let archived: Vec<String> = fs::read_dir(dir.join("archive")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
    assert!(archived.len() == 1 && archived[0].starts_with("gone.com-"), "{archived:?}");
    assert!(dir.join("vhosts/example.com/httpdocs/index.html").exists());

    // Every job was consumed and none failed.
    for kind in ["databases", "mail", "removed", "restore", "sftp", "protect"] {
        assert!(site.generated(kind).is_empty(), "{kind}: {agent_log}");
        assert_eq!(fs::read_dir(dir.join("generated").join(kind)).map(|d| d.count()).unwrap_or(0), 0, "{kind}: {agent_log}");
    }
}
