use super::domains::{domain_for, writable_domain_for, Domain};
use super::{audit, Actor};
use crate::crypto::hash_password;
use crate::db;
use crate::error::{http, invalid, Res};
use crate::provision::write_mail_job;
use crate::sys::{iso, now};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::{params, Row};
use serde_json::{json, Value};

const MAX_MAILBOXES: i64 = 100;

pub struct Mailbox {
    pub id: i64,
    pub local_part: String,
    pub quota_mb: i64,
    /// The automatic reply; an empty text means it is off.
    pub autoreply_subject: String,
    pub autoreply_text: String,
    pub created_at: i64,
}

fn map(r: &Row) -> rusqlite::Result<Mailbox> {
    Ok(Mailbox { id: r.get("id")?, local_part: r.get("local_part")?, quota_mb: r.get("quota_mb")?, autoreply_subject: r.get("autoreply_subject")?, autoreply_text: r.get("autoreply_text")?, created_at: r.get("created_at")? })
}

/// How much mail the mailbox holds, as the agent last measured it (hourly). None until it has, or before the first mail.
pub fn used_bytes(cx: Cx, address: &str) -> Option<u64> {
    let raw = std::fs::read_to_string(cx.app.cfg.status_dir.join("usage.json")).ok()?;
    let report: Value = serde_json::from_str(&raw).ok()?;
    report["mail_kb"][address].as_u64()?.checked_mul(1024)
}

pub fn serialize(b: &Mailbox, domain: &Domain) -> Value {
    json!({
        "id": b.id,
        "domain_id": domain.id,
        "address": format!("{}@{}", b.local_part, domain.name),
        "local_part": b.local_part,
        "quota_mb": b.quota_mb,
        "autoreply": (!b.autoreply_text.is_empty()).then(|| json!({ "subject": b.autoreply_subject, "text": b.autoreply_text })),
        "created_at": iso(b.created_at),
    })
}

pub fn list(cx: Cx, actor: &Actor, domain_id: i64) -> Res<(Domain, Vec<Mailbox>)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let boxes = db::all(cx.db, "SELECT * FROM mailboxes WHERE domain_id = ? ORDER BY local_part", [domain.id], map)?;
    Ok((domain, boxes))
}

// Scoped by both its own id and the parent domain id.
fn find(cx: Cx, domain: &Domain, id: i64) -> Res<Mailbox> {
    match db::one(cx.db, "SELECT * FROM mailboxes WHERE id = ? AND domain_id = ?", [id, domain.id], map)? {
        Some(b) => Ok(b),
        None => http(404, "Not found."),
    }
}

pub fn get(cx: Cx, actor: &Actor, domain_id: i64, id: i64) -> Res<(Domain, Mailbox)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let mailbox = find(cx, &domain, id)?;
    Ok((domain, mailbox))
}

fn quota(input: &Input) -> Res<i64> {
    v::int(&v::s(input.get("quota_mb")), 50, 102_400, "quota")
}

pub fn create(cx: Cx, actor: &Actor, domain_id: i64, input: &Input) -> Res<(Domain, Mailbox)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let local = v::mail_local_part(&v::s(input.get("local_part")))?;
    let password = v::password(&v::s(input.get("password")), Some(&local))?;
    let quota = if v::filled(input, "quota_mb") { quota(input)? } else { 1024 };
    if db::count(cx.db, "SELECT COUNT(*) FROM mailboxes WHERE domain_id = ?", [domain.id])? >= MAX_MAILBOXES {
        return invalid(format!("A domain can have at most {MAX_MAILBOXES} mailboxes."));
    }
    super::plan::check_mailboxes(cx, domain.user_id)?;
    if db::exists(cx.db, "SELECT 1 FROM mailboxes WHERE domain_id = ? AND local_part = ?", params![domain.id, local])? {
        return http(409, "That mailbox already exists.");
    }
    db::exec(
        cx.db,
        "INSERT INTO mailboxes (domain_id, local_part, password_hash, quota_mb, created_at) VALUES (?, ?, ?, ?, ?)",
        params![domain.id, local, hash_password(&password), quota, now()],
    )?;
    let id = cx.db.last_insert_rowid();
    // The mail server gets the real password through the agent; the panel keeps only a hash.
    write_mail_job(cx, "set", &local, &domain.name, Some(&password), Some(quota))?;
    audit(cx, actor, "mail.create", Some(&format!("{local}@{}", domain.name)))?;
    let mailbox = find(cx, &domain, id)?;
    Ok((domain, mailbox))
}

pub fn update(cx: Cx, actor: &Actor, domain_id: i64, id: i64, input: &Input) -> Res<(Domain, Mailbox)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let mailbox = find(cx, &domain, id)?;
    let address = format!("{}@{}", mailbox.local_part, domain.name);
    let password = if v::has(input, "password") { Some(v::password(&v::s(input.get("password")), Some(&mailbox.local_part))?) } else { None };
    let new_quota = if v::has(input, "quota_mb") { Some(quota(input)?) } else { None };

    if let Some(p) = &password {
        db::exec(cx.db, "UPDATE mailboxes SET password_hash = ? WHERE id = ?", params![hash_password(p), mailbox.id])?;
        audit(cx, actor, "mail.password", Some(&address))?;
    }
    if let Some(q) = new_quota {
        db::exec(cx.db, "UPDATE mailboxes SET quota_mb = ? WHERE id = ?", params![q, mailbox.id])?;
        audit(cx, actor, "mail.quota", Some(&format!("{address} {q}MB")))?;
    }
    if password.is_some() || new_quota.is_some() {
        write_mail_job(cx, "set", &mailbox.local_part, &domain.name, password.as_deref(), Some(new_quota.unwrap_or(mailbox.quota_mb)))?;
    }
    let mailbox = find(cx, &domain, id)?;
    Ok((domain, mailbox))
}

/// Sets the automatic reply (out of office) of a mailbox. An empty text turns it off.
pub fn set_autoreply(cx: Cx, actor: &Actor, domain_id: i64, id: i64, input: &Input) -> Res<(Domain, Mailbox)> {
    let (domain, mailbox) = get(cx, actor, domain_id, id)?;
    writable_domain_for(cx, &actor.user, domain_id)?;
    let text = v::s(input.get("text")).replace("\r\n", "\n").trim().to_string();
    let mut subject = v::s(input.get("subject")).trim().to_string();
    if text.chars().count() > 2000 || text.chars().any(|c| c.is_control() && c != '\n') {
        return invalid("The reply can have up to 2000 characters of plain text.");
    }
    if subject.chars().count() > 100 || subject.chars().any(char::is_control) {
        return invalid("The subject can have up to 100 characters on one line.");
    }
    if text.is_empty() {
        subject.clear();
    } else if subject.is_empty() {
        return invalid("Give the reply a subject.");
    }
    db::exec(cx.db, "UPDATE mailboxes SET autoreply_subject = ?, autoreply_text = ? WHERE id = ?", params![subject, text, mailbox.id])?;
    crate::provision::write_autoreply_job(cx, &mailbox.local_part, &domain.name, &subject, &text)?;
    audit(cx, actor, if text.is_empty() { "mailbox.autoreply.off" } else { "mailbox.autoreply.on" }, Some(&format!("{}@{}", mailbox.local_part, domain.name)))?;
    get(cx, actor, domain_id, id)
}

pub fn remove(cx: Cx, actor: &Actor, domain_id: i64, id: i64) -> Res<(Domain, Mailbox)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let mailbox = find(cx, &domain, id)?;
    db::exec(cx.db, "DELETE FROM mailboxes WHERE id = ?", [mailbox.id])?;
    write_mail_job(cx, "delete", &mailbox.local_part, &domain.name, None, None)?;
    audit(cx, actor, "mail.delete", Some(&format!("{}@{}", mailbox.local_part, domain.name)))?;
    Ok((domain, mailbox))
}
