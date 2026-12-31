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

/// The agent found sshd accepting keys from a site's own folder (the wiring in its README is missing or old).
pub fn ssh_keys_open(cfg: &crate::config::Config) -> bool {
    let raw = std::fs::read_to_string(cfg.status_dir.join("usage.json")).unwrap_or_default();
    serde_json::from_str::<serde_json::Value>(&raw).is_ok_and(|report| report["ssh_keys_open"] == true)
}

/// A change the agent could not apply: it set the job aside as <file>.failed and wrote down why.
pub struct FailedJob {
    pub kind: String,
    /// What the job was for, from its file name: a domain, an address, a database.
    pub label: String,
    pub at: i64,
    pub reason: String,
}

/// The jobs the agent gave up on, oldest first. File names only: a job's contents can hold sealed passwords.
pub fn failed_jobs(cfg: &crate::config::Config) -> Vec<FailedJob> {
    let mut jobs = vec![];
    for kind in std::fs::read_dir(&cfg.generated_dir).into_iter().flatten().flatten() {
        for file in std::fs::read_dir(kind.path()).into_iter().flatten().flatten() {
            let name = file.file_name().to_string_lossy().into_owned();
            let Some(stem) = name.strip_suffix(".json.failed") else { continue };
            // <ms>-<seq>-<label>; files the panel keeps per domain (cron, forwards) have no such prefix.
            let mut parts = stem.splitn(3, '-');
            let (at, label) = match (parts.next().and_then(|ms| ms.parse::<i64>().ok()), parts.next(), parts.next()) {
                (Some(ms), Some(_), Some(label)) => (ms, label.to_string()),
                _ => (0, stem.to_string()),
            };
            let reason = std::fs::read_to_string(file.path().with_file_name(format!("{name}.reason"))).unwrap_or_default().chars().filter(|c| !c.is_control()).take(500).collect();
            jobs.push(FailedJob { kind: kind.file_name().to_string_lossy().into_owned(), label, at, reason });
        }
    }
    jobs.sort_by(|a, b| (a.at, &a.label).cmp(&(b.at, &b.label)));
    jobs.truncate(50);
    jobs
}

impl FailedJob {
    /// Whether the job was for this site or database: the thing itself, one of a site's mailboxes, or an action on it.
    /// The action words are the ones provision.rs puts in front of the name.
    pub fn is_for(&self, domain: &str) -> bool {
        self.label == domain || self.label.ends_with(&format!("@{domain}")) || ["set", "disable", "keys", "delete", "copy", "wordpress", "extract", "create", "password", "drop"].iter().any(|action| self.label == format!("{action}-{domain}"))
    }
}

/// Clears the list of failed jobs, for admins: the files are deleted, nothing is retried.
pub fn clear_failed_jobs(cx: Cx, actor: &Actor) -> Res<usize> {
    if !actor.user.is_admin {
        return crate::error::http(404, "Not found.");
    }
    let mut cleared = 0;
    for kind in std::fs::read_dir(&cx.app.cfg.generated_dir).into_iter().flatten().flatten() {
        for file in std::fs::read_dir(kind.path()).into_iter().flatten().flatten() {
            let name = file.file_name().to_string_lossy().into_owned();
            if name.ends_with(".json.failed") || name.ends_with(".json.failed.reason") {
                std::fs::remove_file(file.path())?;
                cleared += name.ends_with(".failed") as usize;
            }
        }
    }
    audit(cx, actor, "jobs.failed.clear", Some(&cleared.to_string()))?;
    Ok(cleared)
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
