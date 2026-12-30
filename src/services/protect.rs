// Password-protected folders. The panel keeps which folder asks for which user
// name; the password goes sealed to the agent, which gives nginx only a hash.
use super::domains::{domain_for, writable_domain_for, Domain};
use super::{audit, Actor};
use crate::db;
use crate::error::{http, invalid, Res};
use crate::provision::write_protect_job;
use crate::sys::{iso, now};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::{params, Row};
use serde_json::{json, Value};

const MAX_FOLDERS: i64 = 50;

pub struct Protected {
    pub id: i64,
    pub path: String,
    pub username: String,
    pub created_at: i64,
    /// The agent reported that nginx asks for the login. False until then, and for a folder that was just set.
    pub active: bool,
}

fn map(r: &Row) -> rusqlite::Result<Protected> {
    Ok(Protected { id: r.get("id")?, path: r.get("path")?, username: r.get("username")?, created_at: r.get("created_at")?, active: false })
}

pub fn serialize(p: &Protected, domain: &Domain) -> Value {
    json!({ "id": p.id, "domain_id": domain.id, "path": format!("/{}", p.path), "username": p.username, "active": p.active, "created_at": iso(p.created_at) })
}

pub fn list(cx: Cx, actor: &Actor, domain_id: i64) -> Res<(Domain, Vec<Protected>)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let mut rows = db::all(cx.db, "SELECT * FROM protected_dirs WHERE domain_id = ? ORDER BY path", [domain.id], map)?;
    // The agent lists what nginx really protects; the customer must not take a failed job for a locked door.
    let report: Value = serde_json::from_str(&std::fs::read_to_string(cx.app.cfg.status_dir.join("protect.json")).unwrap_or_default()).unwrap_or_default();
    let live: Vec<&str> = report[&domain.name].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    for row in &mut rows {
        row.active = live.contains(&row.path.as_str());
    }
    Ok((domain, rows))
}

/// "" is the whole site. The agent accepts exactly this alphabet, so anything else is refused here where the customer sees why.
fn folder(value: &str) -> Res<String> {
    let path = value.trim().trim_matches('/');
    let segment = |s: &str| s.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-') && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if path.len() > 100 || !path.is_empty() && !path.split('/').all(segment) {
        return invalid("Enter a folder like shop/admin: letters, digits, dots, dashes and underscores.");
    }
    Ok(path.to_string())
}

/// Puts a login on a folder, or replaces the login of a folder that already has one.
pub fn set(cx: Cx, actor: &Actor, domain_id: i64, input: &Input) -> Res<(Domain, Protected)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let path = folder(&v::s(input.get("path")))?;
    let username = v::s(input.get("username")).trim().to_string();
    if username.is_empty() || username.len() > 32 || !username.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        return invalid("The user name can have up to 32 letters, digits, dots, dashes and underscores.");
    }
    let password = v::password(&v::s(input.get("password")), Some(&username))?;
    let known = db::exists(cx.db, "SELECT 1 FROM protected_dirs WHERE domain_id = ? AND path = ?", params![domain.id, path])?;
    if !known && db::count(cx.db, "SELECT COUNT(*) FROM protected_dirs WHERE domain_id = ?", [domain.id])? >= MAX_FOLDERS {
        return invalid(format!("A site can have at most {MAX_FOLDERS} protected folders."));
    }
    db::exec(
        cx.db,
        "INSERT INTO protected_dirs (domain_id, path, username, created_at) VALUES (?, ?, ?, ?) ON CONFLICT (domain_id, path) DO UPDATE SET username = excluded.username",
        params![domain.id, path, username, now()],
    )?;
    write_protect_job(cx, &domain.name, &path, Some((&username, &password)))?;
    audit(cx, actor, "protect.set", Some(&format!("{}/{path}", domain.name)))?;
    let row = db::one(cx.db, "SELECT * FROM protected_dirs WHERE domain_id = ? AND path = ?", params![domain.id, path], map)?.expect("just written");
    Ok((domain, row))
}

pub fn remove(cx: Cx, actor: &Actor, domain_id: i64, id: i64) -> Res<(Domain, Protected)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    // Scoped by both its own id and the parent domain id.
    let Some(row) = db::one(cx.db, "SELECT * FROM protected_dirs WHERE id = ? AND domain_id = ?", [id, domain.id], map)? else { return http(404, "Not found.") };
    db::exec(cx.db, "DELETE FROM protected_dirs WHERE id = ?", [row.id])?;
    write_protect_job(cx, &domain.name, &row.path, None)?;
    audit(cx, actor, "protect.delete", Some(&format!("{}/{}", domain.name, row.path)))?;
    Ok((domain, row))
}
