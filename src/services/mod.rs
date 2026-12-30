// Business logic and permission checks, shared by the web UI, the API and the CLI.

pub mod backups;
pub mod cron;
pub mod databases;
pub mod domains;
pub mod files;
pub mod forwards;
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
