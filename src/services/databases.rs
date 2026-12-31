use super::{audit, Actor};
use crate::crypto::generate_password;
use crate::db;
use crate::error::{http, invalid, Res};
use crate::provision::write_database_job;
use crate::sys::{iso, now};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::{params, Row};
use serde_json::{json, Value};


pub struct Database {
    pub id: i64,
    pub user_id: i64,
    pub domain_id: Option<i64>,
    pub name: String,
    pub db_user: String,
    pub created_at: i64,
    pub owner: String,
    pub domain: Option<String>,
}

fn map(r: &Row) -> rusqlite::Result<Database> {
    Ok(Database {
        id: r.get("id")?,
        user_id: r.get("user_id")?,
        domain_id: r.get("domain_id")?,
        name: r.get("name")?,
        db_user: r.get("db_user")?,
        created_at: r.get("created_at")?,
        owner: r.get("owner")?,
        domain: r.get("domain")?,
    })
}

/// Database names are prefixed with the owner's username so they never collide.
pub fn prefix_for(username: &str) -> String {
    username.replace('-', "_").chars().take(8).collect()
}

/// How much the database holds, as the agent last measured it (hourly). None until it has.
pub fn used_bytes(cx: Cx, name: &str) -> Option<u64> {
    let raw = std::fs::read_to_string(cx.app.cfg.status_dir.join("usage.json")).ok()?;
    let report: Value = serde_json::from_str(&raw).ok()?;
    report["db_kb"][name].as_u64()?.checked_mul(1024)
}

pub fn serialize(d: &Database) -> Value {
    json!({
        "id": d.id,
        "name": d.name,
        "user": d.db_user,
        "host": "localhost",
        "owner_id": d.user_id,
        "owner": d.owner,
        "domain_id": d.domain_id,
        "domain": d.domain,
        "created_at": iso(d.created_at),
    })
}

const SELECT: &str = "SELECT db.*, u.username AS owner, d.name AS domain
                      FROM databases db JOIN users u ON u.id = db.user_id LEFT JOIN domains d ON d.id = db.domain_id";

pub fn list(cx: Cx, actor: &Actor, owner_id: Option<i64>) -> Res<Vec<Database>> {
    let scope = if actor.user.is_admin { owner_id } else { Some(actor.user.id) };
    match scope {
        Some(id) => db::all(cx.db, &format!("{SELECT} WHERE db.user_id = ? ORDER BY db.name"), [id], map),
        None => db::all(cx.db, &format!("{SELECT} ORDER BY db.name"), [], map),
    }
}

pub fn get(cx: Cx, actor: &Actor, id: i64) -> Res<Database> {
    match db::one(cx.db, &format!("{SELECT} WHERE db.id = ?"), [id], map)? {
        Some(d) if actor.user.is_admin || d.user_id == actor.user.id => Ok(d),
        _ => http(404, "Not found."),
    }
}

/// Returns the generated password alongside the row. It is never stored by the panel.
pub fn create(cx: Cx, actor: &Actor, input: &Input) -> Res<(Database, String)> {
    let (mut owner_id, mut owner_name) = (actor.user.id, actor.user.username.clone());
    if v::filled(input, "owner_id") {
        if !actor.user.is_admin {
            return http(403, "Only admins can create databases for someone else.");
        }
        let id = v::int(&v::s(input.get("owner_id")), 1, 1_000_000_000_000, "owner")?;
        match db::one(cx.db, "SELECT username FROM users WHERE id = ?", [id], |r| r.get::<_, String>(0))? {
            Some(name) => (owner_id, owner_name) = (id, name),
            None => return invalid("Pick an existing owner."),
        }
    }
    let name = format!("{}_{}", prefix_for(&owner_name), v::db_identifier(&v::s(input.get("name")))?);
    let mut domain_id = None;
    if v::filled(input, "domain_id") {
        let id = v::int(&v::s(input.get("domain_id")), 1, 1_000_000_000_000, "domain")?;
        if db::one(cx.db, "SELECT user_id FROM domains WHERE id = ?", [id], |r| r.get::<_, i64>(0))? != Some(owner_id) {
            return invalid("The domain must belong to the database owner.");
        }
        domain_id = Some(id);
    }
    super::plan::check_databases(cx, owner_id)?;
    if db::exists(cx.db, "SELECT 1 FROM databases WHERE name = ?", [&name])? {
        return http(409, "A database with that name already exists.");
    }

    let password = generate_password(24);
    db::exec(cx.db, "INSERT INTO databases (user_id, domain_id, name, db_user, created_at) VALUES (?, ?, ?, ?, ?)", params![owner_id, domain_id, name, name, now()])?;
    let id = cx.db.last_insert_rowid();
    write_database_job(cx, "create", &name, &name, Some(&password))?;
    audit(cx, actor, "database.create", Some(&name))?;
    Ok((get(cx, actor, id)?, password))
}

pub fn reset_password(cx: Cx, actor: &Actor, id: i64) -> Res<(Database, String)> {
    let row = get(cx, actor, id)?;
    let password = generate_password(24);
    write_database_job(cx, "password", &row.name, &row.db_user, Some(&password))?;
    audit(cx, actor, "database.password", Some(&row.name))?;
    Ok((row, password))
}

pub fn remove(cx: Cx, actor: &Actor, id: i64) -> Res<Database> {
    let row = get(cx, actor, id)?;
    db::exec(cx.db, "DELETE FROM databases WHERE id = ?", [row.id])?;
    write_database_job(cx, "drop", &row.name, &row.db_user, None)?;
    audit(cx, actor, "database.delete", Some(&row.name))?;
    Ok(row)
}
