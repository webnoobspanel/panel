use super::{audit, Actor};
use crate::config::{DEFAULT_PHP, PHP_VERSIONS};
use crate::crypto::{generate_password, sha256};
use crate::db;
use crate::error::{http, invalid, Res};
use crate::provision::{create_docroot, docroot, remove_domain_config, sync_domain, write_mail_job, write_sftp_job, write_sftp_keys_job};
use crate::session::User;
use crate::sys::{iso, now};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::{params, Row};
use serde_json::{json, Value};

pub struct Domain {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    pub php_version: String,
    pub ssl_enabled: bool,
    pub force_https: bool,
    pub status: String,
    pub sftp_enabled: bool,
    pub sftp_keys: String,
    pub upload_mb: i64,
    pub php_memory_mb: i64,
    pub php_seconds: i64,
    pub php_display_errors: bool,
    pub error_pages: bool,
    /// Taken offline by its owner: visitors get 503 until it is switched back on.
    pub offline: bool,
    /// Addresses and networks the site turns away, space separated.
    pub blocked_ips: String,
    pub preferred_name: String,
    /// Where visitors are sent instead of seeing the site's files; empty = nowhere.
    pub redirect_to: String,
    pub created_at: i64,
    pub owner: String,
    pub mailbox_count: Option<i64>,
}

impl Domain {
    pub fn suspended(&self) -> bool {
        self.status == "suspended"
    }
}

fn map(r: &Row) -> rusqlite::Result<Domain> {
    Ok(Domain {
        id: r.get("id")?,
        user_id: r.get("user_id")?,
        name: r.get("name")?,
        php_version: r.get("php_version")?,
        ssl_enabled: r.get("ssl_enabled")?,
        force_https: r.get("force_https")?,
        status: r.get("status")?,
        sftp_enabled: r.get("sftp_enabled")?,
        sftp_keys: r.get("sftp_keys")?,
        upload_mb: r.get("upload_mb")?,
        php_memory_mb: r.get("php_memory_mb")?,
        php_seconds: r.get("php_seconds")?,
        php_display_errors: r.get("php_display_errors")?,
        error_pages: r.get("error_pages")?,
        offline: r.get("offline")?,
        blocked_ips: r.get("blocked_ips")?,
        preferred_name: r.get("preferred_name")?,
        redirect_to: r.get("redirect_to")?,
        created_at: r.get("created_at")?,
        owner: r.get("owner")?,
        mailbox_count: r.get("mailbox_count").ok(),
    })
}

// Object-level authorization. Customers only ever see their own rows; anything
// else is a 404 so ids can't be used to probe what exists.

pub fn domain_for(cx: Cx, user: &User, id: i64) -> Res<Domain> {
    match db::one(cx.db, "SELECT d.*, u.username AS owner FROM domains d JOIN users u ON u.id = d.user_id WHERE d.id = ?", [id], map)? {
        Some(d) if user.is_admin || d.user_id == user.id => Ok(d),
        _ => http(404, "Not found."),
    }
}

pub fn writable_domain_for(cx: Cx, user: &User, id: i64) -> Res<Domain> {
    let domain = domain_for(cx, user, id)?;
    if domain.suspended() && !user.is_admin {
        return http(403, "This domain is suspended. Contact your administrator.");
    }
    Ok(domain)
}

pub fn domains_for(cx: Cx, user: &User) -> Res<Vec<Domain>> {
    const SQL: &str = "SELECT d.*, u.username AS owner, (SELECT COUNT(*) FROM mailboxes m WHERE m.domain_id = d.id) AS mailbox_count
                       FROM domains d JOIN users u ON u.id = d.user_id";
    if user.is_admin {
        db::all(cx.db, &format!("{SQL} ORDER BY d.name"), [], map)
    } else {
        db::all(cx.db, &format!("{SQL} WHERE d.user_id = ? ORDER BY d.name"), [user.id], map)
    }
}

/// What the agent reported for the domain's current config: "applied", "failed" (with its reason) or
/// "pending" when it has not handled this version yet.
pub fn agent_status(cx: Cx, d: &Domain) -> (&'static str, Option<String>) {
    let cfg = &cx.app.cfg;
    let read = |file: std::path::PathBuf| std::fs::read_to_string(file).unwrap_or_default();
    let conf = read(cfg.generated_dir.join("nginx").join(format!("{}.conf", d.name)));
    let report: Value = serde_json::from_str(&read(cfg.status_dir.join(format!("{}.json", d.name)))).unwrap_or_default();
    // A report about an older config says nothing about this one.
    if report["config"].as_str() != Some(sha256(&conf).as_str()) {
        return ("pending", None);
    }
    match report["state"].as_str() {
        Some("applied") => ("applied", None),
        Some("failed") => ("failed", Some(report["message"].as_str().unwrap_or_default().chars().take(500).collect())),
        _ => ("pending", None),
    }
}

/// The end of the site's access and error log, as the agent last published them (every minute).
pub fn logs(cx: Cx, actor: &Actor, id: i64) -> Res<(Domain, String, String)> {
    let domain = domain_for(cx, &actor.user, id)?;
    let read = |kind: &str| {
        let raw = std::fs::read(cx.app.cfg.status_dir.join("logs").join(format!("{}.{kind}.log", domain.name))).unwrap_or_default();
        String::from_utf8_lossy(&raw[raw.len().saturating_sub(64 << 10)..]).into_owned()
    };
    let (access, error) = (read("access"), read("error"));
    Ok((domain, access, error))
}

/// One day of a site's statistics, as the agent counted it from the access log.
pub struct DayStats {
    pub day: String,
    pub visitors: u64,
    pub hits: u64,
    pub bytes: u64,
}

/// Up to 30 days, newest first. Empty until the site had a visit.
pub fn stats(cx: Cx, actor: &Actor, id: i64) -> Res<(Domain, Vec<DayStats>)> {
    let domain = domain_for(cx, &actor.user, id)?;
    let raw = std::fs::read_to_string(cx.app.cfg.status_dir.join("logs").join(format!("{}.stats.json", domain.name))).unwrap_or_default();
    let report: Value = serde_json::from_str(&raw).unwrap_or_default();
    let mut days: Vec<DayStats> = report["days"]
        .as_object()
        .map(|days| days.iter().map(|(day, d)| DayStats { day: day.clone(), visitors: d["visitors"].as_u64().unwrap_or(0), hits: d["hits"].as_u64().unwrap_or(0), bytes: d["bytes"].as_u64().unwrap_or(0) }).collect())
        .unwrap_or_default();
    days.sort_by(|a, b| b.day.cmp(&a.day));
    Ok((domain, days))
}

/// How much disk the site's folder takes, as the agent last measured it (hourly). None until it has.
pub fn disk_bytes(cx: Cx, d: &Domain) -> Option<u64> {
    let raw = std::fs::read_to_string(cx.app.cfg.status_dir.join("usage.json")).ok()?;
    let report: Value = serde_json::from_str(&raw).ok()?;
    report["kb"][&d.name].as_u64()?.checked_mul(1024)
}

/// The DKIM public key the agent made for the domain, as the value of the TXT record `wn._domainkey`.
/// None until the domain has a mailbox and the agent has seen it.
pub fn dkim_record(cx: Cx, d: &Domain) -> Option<String> {
    let record = std::fs::read_to_string(cx.app.cfg.status_dir.join("dkim").join(format!("{}.txt", d.name))).ok()?;
    let key = record.strip_prefix("v=DKIM1; k=rsa; p=")?;
    ((100..=1000).contains(&key.len()) && key.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))).then_some(record)
}

/// The site's Unix account, named the way the agent names it.
pub fn site_user(domain: &str) -> String {
    format!("wn-{}", &sha256(domain)[..12])
}

/// Turns SFTP on, or replaces its password. The password is returned once and never stored by the panel.
pub fn sftp_enable(cx: Cx, actor: &Actor, id: i64) -> Res<(Domain, String)> {
    let domain = writable_domain_for(cx, &actor.user, id)?;
    let password = generate_password(24);
    db::exec(cx.db, "UPDATE domains SET sftp_enabled = 1 WHERE id = ?", [domain.id])?;
    write_sftp_job(cx, &domain.name, Some(&password))?;
    audit(cx, actor, "sftp.enable", Some(&domain.name))?;
    Ok((domain_for(cx, &actor.user, id)?, password))
}

/// Replaces the public SSH keys of the site's SFTP login. They sign in while SFTP is on.
pub fn sftp_keys(cx: Cx, actor: &Actor, id: i64, text: &str) -> Res<Domain> {
    let domain = writable_domain_for(cx, &actor.user, id)?;
    let keys = v::ssh_keys(text)?;
    db::exec(cx.db, "UPDATE domains SET sftp_keys = ? WHERE id = ?", params![keys.join("\n"), domain.id])?;
    write_sftp_keys_job(cx, &domain.name, &keys)?;
    audit(cx, actor, "sftp.keys", Some(&format!("{} ({})", domain.name, keys.len())))?;
    domain_for(cx, &actor.user, id)
}

pub fn sftp_disable(cx: Cx, actor: &Actor, id: i64) -> Res<Domain> {
    let domain = writable_domain_for(cx, &actor.user, id)?;
    db::exec(cx.db, "UPDATE domains SET sftp_enabled = 0 WHERE id = ?", [domain.id])?;
    write_sftp_job(cx, &domain.name, None)?;
    audit(cx, actor, "sftp.disable", Some(&domain.name))?;
    domain_for(cx, &actor.user, id)
}

pub fn serialize(cx: Cx, d: &Domain) -> Res<Value> {
    let mut out = json!({
        "id": d.id,
        "name": d.name,
        "owner_id": d.user_id,
        "owner": d.owner,
        "php_version": d.php_version,
        "ssl_enabled": d.ssl_enabled,
        "force_https": d.force_https,
        "status": d.status,
        "upload_mb": d.upload_mb,
        "php_memory_mb": d.php_memory_mb,
        "php_seconds": d.php_seconds,
        "php_display_errors": d.php_display_errors,
        "error_pages": d.error_pages,
        "offline": d.offline,
        "blocked_ips": d.blocked_ips.split_whitespace().collect::<Vec<_>>(),
        "preferred_name": d.preferred_name,
        "redirect_to": (!d.redirect_to.is_empty()).then_some(&d.redirect_to),
        "docroot": docroot(&cx.app.cfg, &d.name)?.display().to_string(),
        "server_ip": cx.app.cfg.server_ip,
        "created_at": iso(d.created_at),
        "agent_state": agent_status(cx, d).0,
        "disk_bytes": disk_bytes(cx, d),
        "sftp_enabled": d.sftp_enabled,
        "sftp_user": site_user(&d.name),
        "sftp_keys": d.sftp_keys.lines().collect::<Vec<_>>(),
        "dkim_record": dkim_record(cx, d),
        "app": super::apps::status(cx, d).map(|(state, _)| json!({ "name": "wordpress", "state": state })),
    });
    if let Some(n) = d.mailbox_count {
        out["mailbox_count"] = json!(n);
    }
    Ok(out)
}

pub fn list(cx: Cx, actor: &Actor, owner_id: Option<i64>) -> Res<Vec<Domain>> {
    let mut rows = domains_for(cx, &actor.user)?;
    if let Some(owner) = owner_id {
        rows.retain(|d| d.user_id == owner);
    }
    Ok(rows)
}

pub fn get(cx: Cx, actor: &Actor, id: i64) -> Res<Domain> {
    domain_for(cx, &actor.user, id)
}

pub fn create(cx: Cx, actor: &Actor, input: &Input) -> Res<Domain> {
    let user = &actor.user;
    let name = v::domain_name(&v::s(input.get("name")))?;
    let php = if v::has(input, "php_version") { v::one_of(&v::s(input.get("php_version")), &PHP_VERSIONS, "PHP version")? } else { DEFAULT_PHP.to_string() };
    let mut owner_id = user.id;
    if v::filled(input, "owner_id") {
        if !user.is_admin {
            return http(403, "Only admins can create domains for someone else.");
        }
        owner_id = v::int(&v::s(input.get("owner_id")), 1, 1_000_000_000_000, "owner")?;
    }

    let owner = db::one(cx.db, "SELECT max_domains, role FROM users WHERE id = ?", [owner_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
    let Some((max_domains, role)) = owner else { return invalid("Pick an existing owner.") };
    let count = db::count(cx.db, "SELECT COUNT(*) FROM domains WHERE user_id = ?", [owner_id])?;
    if role != "admin" && count >= max_domains {
        return invalid(format!("This plan allows {max_domains} domains."));
    }
    super::aliases::check_free(cx, &name)?;
    super::plan::check_disk(cx, owner_id)?;
    // Until the agent has cleared out the previous site of that name, a new owner would inherit its files and backups.
    if cx.app.cfg.generated_dir.join("removed").join(format!("{name}.json")).exists() {
        return http(409, "That domain was just removed and is still being cleared out. Try again in a minute.");
    }
    db::exec(cx.db, "INSERT INTO domains (user_id, name, php_version, created_at) VALUES (?, ?, ?, ?)", params![owner_id, name, php, now()])?;
    let id = cx.db.last_insert_rowid();

    create_docroot(&cx.app.cfg, &name)?;
    sync_domain(cx, id)?;
    audit(cx, actor, "domain.create", Some(&name))?;
    domain_for(cx, user, id)
}

/// Where a site may send its visitors: http(s)://host[:port][/path], nothing nginx could read as more
/// than an address (the agent accepts exactly this shape), and not one of the site's own names.
fn redirect_target(cx: Cx, domain: &Domain, raw: &str) -> Res<String> {
    let raw = raw.trim().trim_end_matches('/');
    if raw.is_empty() {
        return Ok(String::new());
    }
    let bad = || crate::error::Error::new(422, "A redirect needs an address such as https://example.org or https://example.org/shop, without ? or #.");
    let (scheme, rest) = raw.split_once("://").filter(|(s, _)| *s == "http" || *s == "https").ok_or_else(bad)?;
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let (host, port) = authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p)));
    let host = v::hostname(host).map_err(|_| bad())?;
    if port.is_some_and(|p| p.is_empty() || p.len() > 5 || p.parse::<u16>().map_or(true, |n| n == 0)) || raw.len() > 500 || !path.chars().all(|c| c.is_ascii_alphanumeric() || "._~/-".contains(c)) {
        return Err(bad());
    }
    let mut own = db::all(cx.db, "SELECT name FROM domain_aliases WHERE domain_id = ?", [domain.id], |r| r.get::<_, String>(0))?;
    own.push(domain.name.clone());
    if own.iter().any(|n| *n == host || format!("www.{n}") == host) {
        return invalid("A site cannot redirect to itself.");
    }
    Ok(format!("{scheme}://{host}{}{path}", port.map(|p| format!(":{p}")).unwrap_or_default()))
}

/// Partial update: only the fields present in `input` change.
pub fn update(cx: Cx, actor: &Actor, id: i64, input: &Input) -> Res<Domain> {
    let domain = writable_domain_for(cx, &actor.user, id)?;
    let php = if v::has(input, "php_version") { v::one_of(&v::s(input.get("php_version")), &PHP_VERSIONS, "PHP version")? } else { domain.php_version.clone() };
    let ssl = if v::has(input, "ssl_enabled") { v::boolean(input.get("ssl_enabled"), "ssl_enabled")? } else { domain.ssl_enabled };
    let force = ssl && if v::has(input, "force_https") { v::boolean(input.get("force_https"), "force_https")? } else { domain.force_https };
    let pick = |key: &str, allowed: &[i64], current: i64| -> Res<i64> {
        if !v::has(input, key) {
            return Ok(current);
        }
        let n = input.get(key).and_then(|x| x.as_i64().or_else(|| x.as_str()?.parse().ok()));
        n.filter(|n| allowed.contains(n)).ok_or_else(|| crate::error::Error::new(422, format!("{key} must be one of {allowed:?}.")))
    };
    let upload = pick("upload_mb", &crate::config::UPLOAD_MB, domain.upload_mb)?;
    let memory = pick("php_memory_mb", &crate::config::PHP_MEMORY_MB, domain.php_memory_mb)?;
    let seconds = pick("php_seconds", &crate::config::PHP_SECONDS, domain.php_seconds)?;
    let display_errors = if v::has(input, "php_display_errors") { v::boolean(input.get("php_display_errors"), "php_display_errors")? } else { domain.php_display_errors };
    let error_pages = if v::has(input, "error_pages") { v::boolean(input.get("error_pages"), "error_pages")? } else { domain.error_pages };
    let blocked = if v::has(input, "blocked_ips") {
        // A list, or text with one address per line (spaces and commas work too).
        let text = match input.get("blocked_ips") {
            Some(serde_json::Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "),
            other => v::s(other),
        };
        let mut ips: Vec<String> = vec![];
        for part in text.split(|c: char| c.is_whitespace() || c == ',').filter(|p| !p.is_empty()) {
            let Some(ip) = crate::provision::ip_or_net(part) else {
                return invalid("Give the addresses to block as IP addresses or networks, like 203.0.113.7 or 203.0.113.0/24.");
            };
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        if ips.len() > crate::provision::MAX_BLOCKED_IPS {
            return invalid("A site can block up to 50 addresses.");
        }
        ips.join(" ")
    } else {
        domain.blocked_ips.clone()
    };
    let preferred = if v::has(input, "preferred_name") { v::one_of(&v::s(input.get("preferred_name")), &["both", "bare", "www"], "preferred_name")? } else { domain.preferred_name.clone() };
    let offline = if v::has(input, "offline") { v::boolean(input.get("offline"), "offline")? } else { domain.offline };
    let redirect = if v::has(input, "redirect_to") { redirect_target(cx, &domain, &v::s(input.get("redirect_to")))? } else { domain.redirect_to.clone() };
    db::exec(cx.db, "UPDATE domains SET php_version = ?, ssl_enabled = ?, force_https = ?, upload_mb = ?, php_memory_mb = ?, redirect_to = ?, php_seconds = ?, php_display_errors = ?, error_pages = ?, blocked_ips = ?, offline = ?, preferred_name = ? WHERE id = ?", params![php, ssl, force, upload, memory, redirect, seconds, display_errors, error_pages, blocked, offline, preferred, domain.id])?;
    sync_domain(cx, domain.id)?;
    audit(cx, actor, "domain.settings", Some(&format!("{} php={php} ssl={} force_https={} redirect={redirect}", domain.name, ssl as u8, force as u8)))?;
    domain_for(cx, &actor.user, id)
}

pub fn set_status(cx: Cx, actor: &Actor, id: i64, status: &str) -> Res<Domain> {
    if !actor.user.is_admin {
        return http(404, "Not found.");
    }
    let domain = domain_for(cx, &actor.user, id)?;
    let status = v::one_of(status, &["active", "suspended"], "status")?;
    db::exec(cx.db, "UPDATE domains SET status = ? WHERE id = ?", params![status, domain.id])?;
    sync_domain(cx, domain.id)?;
    audit(cx, actor, if status == "active" { "domain.unsuspend" } else { "domain.suspend" }, Some(&domain.name))?;
    domain_for(cx, &actor.user, id)
}

/// Tells the agent to drop every mailbox of a domain. Called before the rows cascade away.
pub fn drop_mailboxes(cx: Cx, domain_id: i64, domain_name: &str) -> Res<()> {
    for local in db::all(cx.db, "SELECT local_part FROM mailboxes WHERE domain_id = ?", [domain_id], |r| r.get::<_, String>(0))? {
        write_mail_job(cx, "delete", &local, domain_name, None, None)?;
    }
    Ok(())
}

pub fn remove(cx: Cx, actor: &Actor, id: i64) -> Res<Domain> {
    let domain = writable_domain_for(cx, &actor.user, id)?;
    drop_mailboxes(cx, domain.id, &domain.name)?;
    db::exec(cx.db, "DELETE FROM domains WHERE id = ?", [domain.id])?;
    remove_domain_config(cx, &domain.name)?;
    audit(cx, actor, "domain.delete", Some(&domain.name))?;
    Ok(domain)
}
