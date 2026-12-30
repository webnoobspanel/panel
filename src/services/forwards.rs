// Mail forwards. Like scheduled tasks they are declarative: the panel writes the
// full list of a domain, the agent turns it into the mail server's alias table.
use super::domains::{domain_for, writable_domain_for, Domain};
use super::{audit, Actor};
use crate::db;
use crate::error::{http, invalid, Res};
use crate::provision::write_forwards;
use crate::sys::{iso, now};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::{params, Row};
use serde_json::{json, Value};

const MAX_FORWARDS: i64 = 100;

pub struct Forward {
    pub id: i64,
    pub local_part: String,
    pub destination: String,
    pub created_at: i64,
}

fn map(r: &Row) -> rusqlite::Result<Forward> {
    Ok(Forward { id: r.get("id")?, local_part: r.get("local_part")?, destination: r.get("destination")?, created_at: r.get("created_at")? })
}

pub fn serialize(f: &Forward, domain: &Domain) -> Value {
    json!({ "id": f.id, "domain_id": domain.id, "from": format!("{}@{}", f.local_part, domain.name), "to": f.destination, "created_at": iso(f.created_at) })
}

fn rows(cx: Cx, domain: &Domain) -> Res<Vec<Forward>> {
    db::all(cx.db, "SELECT * FROM mail_forwards WHERE domain_id = ? ORDER BY local_part, destination", [domain.id], map)
}

pub fn list(cx: Cx, actor: &Actor, domain_id: i64) -> Res<(Domain, Vec<Forward>)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let forwards = rows(cx, &domain)?;
    Ok((domain, forwards))
}

fn publish(cx: Cx, domain: &Domain) -> Res<()> {
    let pairs: Vec<(String, String)> = rows(cx, domain)?.into_iter().map(|f| (f.local_part, f.destination)).collect();
    write_forwards(cx, &domain.name, &pairs)
}

pub fn create(cx: Cx, actor: &Actor, domain_id: i64, input: &Input) -> Res<(Domain, Forward)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    // "*" is the catch-all: every address of the domain without a mailbox or forward of its own.
    let local = match v::s(input.get("local_part")).trim() {
        "*" => "*".to_string(),
        other => v::mail_local_part(other)?,
    };
    let to = v::email(&v::s(input.get("destination")))?.to_lowercase();
    // The agent accepts only this alphabet, so anything else is refused here where the customer sees why.
    let to_local = to.split('@').next().unwrap_or_default();
    if to_local.len() > 64 || !to_local.starts_with(|c: char| c.is_ascii_alphanumeric()) || !to_local.chars().all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c)) {
        return invalid("Enter a valid email address.");
    }
    if to == format!("{local}@{}", domain.name) {
        return invalid("A forward cannot point at itself.");
    }
    if db::count(cx.db, "SELECT COUNT(*) FROM mail_forwards WHERE domain_id = ?", [domain.id])? >= MAX_FORWARDS {
        return invalid(format!("A domain can have at most {MAX_FORWARDS} forwards."));
    }
    if db::exists(cx.db, "SELECT 1 FROM mail_forwards WHERE domain_id = ? AND local_part = ? AND destination = ?", params![domain.id, local, to])? {
        return http(409, "That forward already exists.");
    }
    db::exec(cx.db, "INSERT INTO mail_forwards (domain_id, local_part, destination, created_at) VALUES (?, ?, ?, ?)", params![domain.id, local, to, now()])?;
    let id = cx.db.last_insert_rowid();
    publish(cx, &domain)?;
    audit(cx, actor, "forward.create", Some(&format!("{local}@{} -> {to}", domain.name)))?;
    let forward = db::one(cx.db, "SELECT * FROM mail_forwards WHERE id = ?", [id], map)?.expect("just inserted");
    Ok((domain, forward))
}

pub fn remove(cx: Cx, actor: &Actor, domain_id: i64, id: i64) -> Res<(Domain, Forward)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    // Scoped by both its own id and the parent domain id.
    let Some(forward) = db::one(cx.db, "SELECT * FROM mail_forwards WHERE id = ? AND domain_id = ?", [id, domain.id], map)? else { return http(404, "Not found.") };
    db::exec(cx.db, "DELETE FROM mail_forwards WHERE id = ?", [forward.id])?;
    publish(cx, &domain)?;
    audit(cx, actor, "forward.delete", Some(&format!("{}@{} -> {}", forward.local_part, domain.name, forward.destination)))?;
    Ok((domain, forward))
}
