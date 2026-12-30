// Scheduled tasks. The panel only stores them and writes them out; the agent
// installs them so they run as the site's own Unix account.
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

const MAX_JOBS: i64 = 20;

pub struct Job {
    pub id: i64,
    pub schedule: String,
    pub command: String,
    pub created_at: i64,
}

fn map(r: &Row) -> rusqlite::Result<Job> {
    Ok(Job { id: r.get("id")?, schedule: r.get("schedule")?, command: r.get("command")?, created_at: r.get("created_at")? })
}

pub fn serialize(j: &Job, domain: &Domain) -> Value {
    json!({ "id": j.id, "domain_id": domain.id, "schedule": j.schedule, "command": j.command, "created_at": iso(j.created_at) })
}

/// Five fields made of digits and * / , - only. The agent checks the same rule again.
pub fn schedule(value: &str) -> Res<String> {
    let fields: Vec<&str> = value.split_whitespace().collect();
    let field_ok = |f: &&str| (1..=20).contains(&f.len()) && f.chars().all(|c| c.is_ascii_digit() || "*/,-".contains(c));
    if fields.len() != 5 || !fields.iter().all(field_ok) {
        return invalid("Use five cron fields (minute hour day month weekday), for example: */5 * * * *");
    }
    Ok(fields.join(" "))
}

/// One line. "%" means "new line" to cron, so it is not allowed.
pub fn command(value: &str) -> Res<String> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 500 || value.chars().any(|c| c.is_control() || c == '%') {
        return invalid("Commands are one line of up to 500 characters and cannot contain %.");
    }
    Ok(value.to_string())
}

pub fn list(cx: Cx, actor: &Actor, domain_id: i64) -> Res<(Domain, Vec<Job>)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let jobs = db::all(cx.db, "SELECT * FROM cron_jobs WHERE domain_id = ? ORDER BY id", [domain.id], map)?;
    Ok((domain, jobs))
}

// Scoped by both its own id and the parent domain id.
fn find(cx: Cx, domain: &Domain, id: i64) -> Res<Job> {
    match db::one(cx.db, "SELECT * FROM cron_jobs WHERE id = ? AND domain_id = ?", [id, domain.id], map)? {
        Some(j) => Ok(j),
        None => http(404, "Not found."),
    }
}

pub fn create(cx: Cx, actor: &Actor, domain_id: i64, input: &Input) -> Res<(Domain, Job)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let schedule = schedule(&v::s(input.get("schedule")))?;
    let command = command(&v::s(input.get("command")))?;
    if db::count(cx.db, "SELECT COUNT(*) FROM cron_jobs WHERE domain_id = ?", [domain.id])? >= MAX_JOBS {
        return invalid(format!("A domain can have at most {MAX_JOBS} scheduled tasks."));
    }
    db::exec(cx.db, "INSERT INTO cron_jobs (domain_id, schedule, command, created_at) VALUES (?, ?, ?, ?)", params![domain.id, schedule, command, now()])?;
    let job = find(cx, &domain, cx.db.last_insert_rowid())?;
    sync_domain(cx, domain.id)?;
    audit(cx, actor, "cron.create", Some(&format!("{} {schedule} {command}", domain.name)))?;
    Ok((domain, job))
}

pub fn remove(cx: Cx, actor: &Actor, domain_id: i64, id: i64) -> Res<(Domain, Job)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let job = find(cx, &domain, id)?;
    db::exec(cx.db, "DELETE FROM cron_jobs WHERE id = ?", [job.id])?;
    sync_domain(cx, domain.id)?;
    audit(cx, actor, "cron.delete", Some(&format!("{} {} {}", domain.name, job.schedule, job.command)))?;
    Ok((domain, job))
}
