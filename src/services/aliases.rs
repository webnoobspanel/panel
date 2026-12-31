// Aliases: additional names for a site. They only exist in the vhost's
// server_name line (and its certificate); mail and everything else stay with the site's own name.
use super::domains::{domain_for, writable_domain_for, Domain};
use super::{audit, Actor};
use crate::db;
use crate::error::{http, invalid, Res};
use crate::provision::sync_domain;
use crate::sys::{iso, now};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::{params, Row};
use serde_json::{json, Value};

/// The agent refuses a vhost with more (agent/main.go, maxAliases).
const MAX_ALIASES: i64 = 20;

pub struct Alias {
    pub id: i64,
    pub name: String,
    pub created_at: i64,
}

fn map(r: &Row) -> rusqlite::Result<Alias> {
    Ok(Alias { id: r.get("id")?, name: r.get("name")?, created_at: r.get("created_at")? })
}

pub fn serialize(a: &Alias, domain: &Domain) -> Value {
    json!({ "id": a.id, "domain_id": domain.id, "name": a.name, "created_at": iso(a.created_at) })
}

pub fn list(cx: Cx, actor: &Actor, domain_id: i64) -> Res<(Domain, Vec<Alias>)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let rows = db::all(cx.db, "SELECT * FROM domain_aliases WHERE domain_id = ? ORDER BY name", [domain.id], map)?;
    Ok((domain, rows))
}

/// A name can be on this server once, as a site or as an alias, and never the panel's own address.
pub fn check_free(cx: Cx, name: &str) -> Res<()> {
    let panel = cx.app.cfg.origin.split_once("://").map(|(_, host)| host.split(':').next().unwrap_or_default().to_lowercase()).unwrap_or_default();
    if panel == name || panel == format!("www.{name}") {
        return invalid("That name is the address of this panel.");
    }
    if db::exists(cx.db, "SELECT 1 FROM domains WHERE name = ?", [name])? || db::exists(cx.db, "SELECT 1 FROM domain_aliases WHERE name = ?", [name])? {
        return http(409, "That domain is already on this server.");
    }
    Ok(())
}

pub fn create(cx: Cx, actor: &Actor, domain_id: i64, input: &Input) -> Res<(Domain, Alias)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let name = v::domain_name(&v::s(input.get("name")))?;
    check_free(cx, &name)?;
    if domain.redirect_to.split("://").nth(1).is_some_and(|rest| { let host = rest.split(['/', ':']).next().unwrap_or_default(); host == name || host == format!("www.{name}") }) {
        return invalid("The site redirects to that name, so it cannot also answer to it.");
    }
    if db::count(cx.db, "SELECT COUNT(*) FROM domain_aliases WHERE domain_id = ?", [domain.id])? >= MAX_ALIASES {
        return invalid(format!("A site can have at most {MAX_ALIASES} aliases."));
    }
    db::exec(cx.db, "INSERT INTO domain_aliases (domain_id, name, created_at) VALUES (?, ?, ?)", params![domain.id, name, now()])?;
    let id = cx.db.last_insert_rowid();
    sync_domain(cx, domain.id)?;
    audit(cx, actor, "alias.create", Some(&format!("{name} -> {}", domain.name)))?;
    let alias = db::one(cx.db, "SELECT * FROM domain_aliases WHERE id = ?", [id], map)?.expect("just inserted");
    Ok((domain, alias))
}

pub fn remove(cx: Cx, actor: &Actor, domain_id: i64, id: i64) -> Res<(Domain, Alias)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    // Scoped by both its own id and the parent domain id.
    let Some(alias) = db::one(cx.db, "SELECT * FROM domain_aliases WHERE id = ? AND domain_id = ?", [id, domain.id], map)? else { return http(404, "Not found.") };
    db::exec(cx.db, "DELETE FROM domain_aliases WHERE id = ?", [alias.id])?;
    sync_domain(cx, domain.id)?;
    audit(cx, actor, "alias.delete", Some(&format!("{} -> {}", alias.name, domain.name)))?;
    Ok((domain, alias))
}
