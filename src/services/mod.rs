// Business logic and permission checks, shared by the web UI, the API and the CLI.

pub mod backups;
pub mod cron;
pub mod databases;
pub mod domains;
pub mod files;

/// What the agent last said about itself: (when, in ms; services with their systemd state), sorted by name.
/// None if it never reported. Only well-formed names and states are passed on.
pub fn agent_health(cfg: &crate::config::Config) -> Option<(i64, Vec<(String, String)>)> {
    let raw = std::fs::read_to_string(cfg.status_dir.join("server.json")).ok()?;
    let report: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let plain = |s: &str, extra: &str, max: usize| (1..=max).contains(&s.len()) && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(c));
    let mut services: Vec<(String, String)> = report["services"]
        .as_object()
        .map(|m| m.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).filter(|(k, v)| plain(k, ".-", 40) && plain(v, "", 20)).take(40).collect())
        .unwrap_or_default();
    services.sort();
    Some((report["at"].as_i64()?.checked_mul(1000)?, services))
}
/// Package updates waiting on the server and whether it needs a restart, as the agent last looked (hourly).
pub fn server_updates(cfg: &crate::config::Config) -> Option<(u64, bool)> {
    let raw = std::fs::read_to_string(cfg.status_dir.join("usage.json")).ok()?;
    let report: serde_json::Value = serde_json::from_str(&raw).ok()?;
    Some((report["updates"].as_u64()?, report["reboot_required"].as_bool().unwrap_or(false)))
}

/// Restart a service, for admins. Only one the agent reported: that is the list it accepts.
pub fn restart_service(cx: Cx, actor: &Actor, service: &str) -> Res<String> {
    if !actor.user.is_admin {
        return crate::error::http(404, "Not found.");
    }
    let known = agent_health(&cx.app.cfg).is_some_and(|(_, services)| services.iter().any(|(name, _)| name == service));
    if !known {
        return crate::error::invalid("The server has not reported a service of that name.");
    }
    crate::provision::write_service_job(cx, service)?;
    audit(cx, actor, "service.restart", Some(service))?;
    Ok(service.to_string())
}
pub mod aliases;
pub mod apps;
pub mod certs;
pub mod forwards;
pub mod plan;
pub mod protect;
pub mod mailboxes;
pub mod tokens;
pub mod users;

use crate::db;
use crate::error::Res;
use crate::session::User;
use crate::sys::now;
use crate::Cx;
use rusqlite::params;

/// Who is doing something and from where. Services take one instead of a
/// request, so every entry point shares the same code.
pub struct Actor {
    pub user: User,
    pub ip: String,
    /// "web", "api" or "cli"
    pub source: &'static str,
    /// Name of the API token, when the request came through one.
    pub token: Option<String>,
}

pub fn audit(cx: Cx, actor: &Actor, action: &str, target: Option<&str>) -> Res<()> {
    audit_as(cx, Some((actor.user.id, &actor.user.username)), &actor.ip, actor.source, action, target)
}

/// For events without a signed-in user, such as a failed login.
pub fn audit_as(cx: Cx, user: Option<(i64, &str)>, ip: &str, source: &str, action: &str, target: Option<&str>) -> Res<()> {
    let target: Option<String> = target.map(|t| t.chars().take(300).collect());
    db::exec(
        cx.db,
        "INSERT INTO audit_log (user_id, username, action, target, ip, source, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![user.map(|u| u.0), user.map(|u| u.1), action, target, ip, source, now()],
    )?;
    Ok(())
}
