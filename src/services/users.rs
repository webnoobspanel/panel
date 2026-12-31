// Every function here is admin-only. Non-admins get 404, same as any other id they don't own.

use super::domains::drop_mailboxes;
use super::{audit, Actor};
use crate::crypto::{generate_password, hash_password};
use crate::db;
use crate::error::{http, invalid, Res};
use crate::provision::{remove_domain_config, sync_domain, write_database_job};
use crate::session::revoke_user_sessions;
use crate::sys::{iso, now};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::{params, Row};
use serde_json::{json, Value};

pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub email: String,
    pub role: String,
    pub disabled: bool,
    pub locked_until: i64,
    pub totp_enabled: bool,
    pub must_change_password: bool,
    pub max_domains: i64,
    pub max_mailboxes: i64,
    pub max_databases: i64,
    pub disk_mb: i64,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
    pub domain_count: Option<i64>,
}

pub fn map(r: &Row) -> rusqlite::Result<UserRow> {
    Ok(UserRow {
        id: r.get("id")?,
        username: r.get("username")?,
        email: r.get("email")?,
        role: r.get("role")?,
        disabled: r.get("disabled")?,
        locked_until: r.get("locked_until")?,
        totp_enabled: r.get("totp_enabled")?,
        must_change_password: r.get("must_change_password")?,
        max_domains: r.get("max_domains")?,
        max_mailboxes: r.get("max_mailboxes")?,
        max_databases: r.get("max_databases")?,
        disk_mb: r.get("disk_mb")?,
        created_at: r.get("created_at")?,
        last_login_at: r.get("last_login_at")?,
        domain_count: r.get("domain_count").ok(),
    })
}

/// Never includes the password hash or the TOTP secret.
pub fn serialize(u: &UserRow) -> Value {
    let mut out = json!({
        "id": u.id,
        "username": u.username,
        "email": u.email,
        "role": u.role,
        "status": if u.disabled { "suspended" } else { "active" },
        "locked": u.locked_until > now(),
        "two_factor": u.totp_enabled,
        "must_change_password": u.must_change_password,
        "max_domains": u.max_domains,
        "max_mailboxes": u.max_mailboxes,
        "max_databases": u.max_databases,
        "disk_mb": u.disk_mb,
        "created_at": iso(u.created_at),
        "last_login_at": u.last_login_at.map(iso),
    });
    if let Some(n) = u.domain_count {
        out["domain_count"] = json!(n);
    }
    out
}

fn require_admin(actor: &Actor) -> Res<()> {
    if actor.user.is_admin { Ok(()) } else { http(404, "Not found.") }
}

const SELECT: &str = "SELECT u.*, (SELECT COUNT(*) FROM domains d WHERE d.user_id = u.id) AS domain_count FROM users u";

pub fn list(cx: Cx, actor: &Actor) -> Res<Vec<UserRow>> {
    require_admin(actor)?;
    db::all(cx.db, &format!("{SELECT} ORDER BY u.role, u.username"), [], map)
}

pub fn get(cx: Cx, actor: &Actor, id: i64) -> Res<UserRow> {
    require_admin(actor)?;
    match db::one(cx.db, &format!("{SELECT} WHERE u.id = ?"), [id], map)? {
        Some(u) => Ok(u),
        None => http(404, "Not found."),
    }
}

// Admins can't suspend, delete or reset themselves through these endpoints.
fn other(cx: Cx, actor: &Actor, id: i64) -> Res<UserRow> {
    let row = get(cx, actor, id)?;
    if row.id == actor.user.id {
        return invalid("Use the Account page to change your own account.");
    }
    Ok(row)
}

fn max_domains(input: &Input) -> Res<i64> {
    v::int(&v::s(input.get("max_domains")), 0, 1000, "domain limit")
}

/// The other plan limits: (field, highest value, label, value when it is not given).
const LIMITS: [(&str, i64, &str); 3] = [("max_mailboxes", 10_000, "mailbox limit"), ("max_databases", 1000, "database limit"), ("disk_mb", 10_000_000, "web space")];

fn limits(input: &Input, current: [i64; 3], given: fn(&Input, &str) -> bool) -> Res<[i64; 3]> {
    let mut out = current;
    for (i, (field, max, label)) in LIMITS.iter().enumerate() {
        if given(input, field) {
            out[i] = v::int(&v::s(input.get(*field)), 0, *max, label)?;
        }
    }
    Ok(out)
}

/// If no password is given, a temporary one is generated, returned once, and
/// must be changed at first sign-in.
pub fn create(cx: Cx, actor: &Actor, input: &Input) -> Res<(UserRow, Option<String>)> {
    require_admin(actor)?;
    let username = v::username(&v::s(input.get("username")))?;
    let email = v::email(&v::s(input.get("email")))?;
    let role = if v::has(input, "role") { v::one_of(&v::s(input.get("role")), &["customer", "admin"], "role")? } else { "customer".into() };
    let limit = if v::filled(input, "max_domains") { max_domains(input)? } else { 5 };
    let [mailboxes, databases, disk_mb] = limits(input, [100, 20, 0], v::filled)?;
    if db::exists(cx.db, "SELECT 1 FROM users WHERE username = ?", [&username])? {
        return http(409, "That username is taken.");
    }

    let chosen = v::filled(input, "password");
    let password = if chosen { v::password(&v::s(input.get("password")), Some(&username))? } else { generate_password(20) };
    db::exec(
        cx.db,
        "INSERT INTO users (username, email, password_hash, role, must_change_password, max_domains, max_mailboxes, max_databases, disk_mb, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![username, email, hash_password(&password), role, !chosen, limit, mailboxes, databases, disk_mb, now()],
    )?;
    let id = cx.db.last_insert_rowid();
    audit(cx, actor, "user.create", Some(&format!("{username} ({role})")))?;
    Ok((get(cx, actor, id)?, (!chosen).then_some(password)))
}

pub fn update(cx: Cx, actor: &Actor, id: i64, input: &Input) -> Res<UserRow> {
    let row = get(cx, actor, id)?;
    let email = if v::has(input, "email") { v::email(&v::s(input.get("email")))? } else { row.email };
    let limit = if v::has(input, "max_domains") { max_domains(input)? } else { row.max_domains };
    let [mailboxes, databases, disk_mb] = limits(input, [row.max_mailboxes, row.max_databases, row.disk_mb], v::has)?;
    db::exec(cx.db, "UPDATE users SET email = ?, max_domains = ?, max_mailboxes = ?, max_databases = ?, disk_mb = ? WHERE id = ?", params![email, limit, mailboxes, databases, disk_mb, row.id])?;
    audit(cx, actor, "user.update", Some(&format!("{} max_domains={limit} max_mailboxes={mailboxes} max_databases={databases} disk_mb={disk_mb}", row.username)))?;
    get(cx, actor, id)
}

/// Suspending signs the user out everywhere and takes all of their sites offline.
pub fn set_suspended(cx: Cx, actor: &Actor, id: i64, suspended: bool) -> Res<UserRow> {
    let row = other(cx, actor, id)?;
    db::exec(cx.db, "UPDATE users SET disabled = ? WHERE id = ?", params![suspended, row.id])?;
    if suspended {
        revoke_user_sessions(cx, row.id, None)?;
    }
    for domain_id in db::all(cx.db, "SELECT id FROM domains WHERE user_id = ?", [row.id], |r| r.get::<_, i64>(0))? {
        sync_domain(cx, domain_id)?;
    }
    audit(cx, actor, if suspended { "user.suspend" } else { "user.unsuspend" }, Some(&row.username))?;
    get(cx, actor, id)
}

pub fn reset_password(cx: Cx, actor: &Actor, id: i64) -> Res<(UserRow, String)> {
    let row = other(cx, actor, id)?;
    let password = generate_password(20);
    db::exec(
        cx.db,
        "UPDATE users SET password_hash = ?, must_change_password = 1, failed_logins = 0, locked_until = 0 WHERE id = ?",
        params![hash_password(&password), row.id],
    )?;
    revoke_user_sessions(cx, row.id, None)?;
    audit(cx, actor, "user.password_reset", Some(&row.username))?;
    Ok((get(cx, actor, id)?, password))
}

pub fn unlock(cx: Cx, actor: &Actor, id: i64) -> Res<UserRow> {
    let row = other(cx, actor, id)?;
    db::exec(cx.db, "UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", [row.id])?;
    audit(cx, actor, "user.unlock", Some(&row.username))?;
    get(cx, actor, id)
}

pub fn remove(cx: Cx, actor: &Actor, id: i64) -> Res<UserRow> {
    let row = other(cx, actor, id)?;
    let domains = db::all(cx.db, "SELECT id, name FROM domains WHERE user_id = ?", [row.id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
    let databases = db::all(cx.db, "SELECT name, db_user FROM databases WHERE user_id = ?", [row.id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    for (domain_id, name) in &domains {
        drop_mailboxes(cx, *domain_id, name)?;
    }
    db::exec(cx.db, "DELETE FROM users WHERE id = ?", [row.id])?;
    for (_, name) in &domains {
        remove_domain_config(cx, name)?;
    }
    for (name, db_user) in &databases {
        write_database_job(cx, "drop", name, db_user, None)?;
    }
    audit(cx, actor, "user.delete", Some(&format!("{} ({} domains)", row.username, domains.len())))?;
    Ok(row)
}
