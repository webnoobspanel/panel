// Nightly backups are made and kept by the agent. The panel reads the list it
// publishes and can ask for one to be put back.
use super::databases::{self, Database};
use super::domains::{domain_for, writable_domain_for, Domain};
use super::{audit, Actor};
use crate::error::{http, invalid, Res};
use crate::provision::{write_backup_job, write_db_backup_job, write_db_restore_job, write_restore_job};
use crate::Cx;

fn is_day(v: &str) -> bool {
    v.len() == 10 && v.starts_with("20") && v.chars().enumerate().all(|(i, c)| if i == 4 || i == 7 { c == '-' } else { c.is_ascii_digit() })
}

/// The days a backup exists for, newest first.
pub fn list(cx: Cx, actor: &Actor, domain_id: i64) -> Res<(Domain, Vec<String>)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let days = days(cx, &format!("{}.json", domain.name));
    Ok((domain, days))
}

fn days(cx: Cx, file: &str) -> Vec<String> {
    let file = cx.app.cfg.status_dir.join("backups").join(file);
    let mut days: Vec<String> = std::fs::read_to_string(file).ok().and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_default();
    days.retain(|d| is_day(d));
    days.sort_by(|a, b| b.cmp(a));
    days
}

/// The days a dump of the database exists for, newest first.
pub fn db_list(cx: Cx, actor: &Actor, id: i64) -> Res<(Database, Vec<String>)> {
    let database = databases::get(cx, actor, id)?;
    let days = days(cx, &format!("db/{}.json", database.name));
    Ok((database, days))
}

/// Asks the agent to load that day's dump back into the database.
pub fn db_restore(cx: Cx, actor: &Actor, id: i64, day: &str) -> Res<Database> {
    let (database, days) = db_list(cx, actor, id)?;
    if !days.iter().any(|d| d == day) {
        return http(404, "There is no backup for that day.");
    }
    write_db_restore_job(cx, &database.name, day)?;
    audit(cx, actor, "backup.restore", Some(&format!("{} {day}", database.name)))?;
    Ok(database)
}

/// Asks the agent to put a copy of that day's dump into the folder "backups" of the site the database belongs to.
pub fn db_copy(cx: Cx, actor: &Actor, id: i64, day: &str) -> Res<(Database, Domain)> {
    let (database, days) = db_list(cx, actor, id)?;
    if !days.iter().any(|d| d == day) {
        return http(404, "There is no backup for that day.");
    }
    let Some(domain_id) = database.domain_id else {
        return invalid("This database belongs to no site, so there is no folder to put the copy in.");
    };
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    if waiting(cx, &database.name) {
        return invalid("The server is still working on a backup of this database. Try again in a moment.");
    }
    crate::provision::write_db_backup_copy_job(cx, &database.name, &domain.name, day)?;
    audit(cx, actor, "backup.copy", Some(&format!("{} {day}", database.name)))?;
    Ok((database, domain))
}

/// One at a time per site or database: a backup is heavy, and a second request would only repeat the first.
fn waiting(cx: Cx, name: &str) -> bool {
    std::fs::read_dir(cx.app.cfg.generated_dir.join("backup")).ok().is_some_and(|dir| dir.flatten().any(|e| {
        // <ms>-<seq>-<label>.json, the label being the name or copy-<name>: "shop.com" is not waiting because "my-shop.com" is.
        let file = e.file_name().to_string_lossy().into_owned();
        file.splitn(3, '-').nth(2).is_some_and(|label| label == format!("{name}.json") || label == format!("copy-{name}.json"))
    }))
}

/// Asks the agent for a dump of the database right now. It becomes today's backup of it.
pub fn db_now(cx: Cx, actor: &Actor, id: i64) -> Res<Database> {
    let database = databases::get(cx, actor, id)?;
    if waiting(cx, &database.name) {
        return invalid("A backup of this database is already being made.");
    }
    write_db_backup_job(cx, &database.name)?;
    audit(cx, actor, "backup.now", Some(&database.name))?;
    Ok(database)
}

/// Asks the agent for a backup of the site's files right now. It becomes today's backup.
pub fn now(cx: Cx, actor: &Actor, domain_id: i64) -> Res<Domain> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    if waiting(cx, &domain.name) {
        return invalid("A backup of this site is already being made.");
    }
    write_backup_job(cx, &domain.name)?;
    audit(cx, actor, "backup.now", Some(&domain.name))?;
    Ok(domain)
}

/// Asks the agent to put a copy of that day's backup into the site's folder "backups" (next to httpdocs, not on the web).
pub fn copy(cx: Cx, actor: &Actor, domain_id: i64, day: &str) -> Res<Domain> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    if !list(cx, actor, domain_id)?.1.iter().any(|d| d == day) {
        return http(404, "There is no backup for that day.");
    }
    if waiting(cx, &domain.name) {
        return invalid("The server is still working on a backup of this site. Try again in a moment.");
    }
    crate::provision::write_backup_copy_job(cx, &domain.name, day)?;
    audit(cx, actor, "backup.copy", Some(&format!("{} {day}", domain.name)))?;
    Ok(domain)
}

/// Asks the agent to replace the site's files with those of that day. Databases and mail stay as they are.
pub fn restore(cx: Cx, actor: &Actor, domain_id: i64, day: &str) -> Res<Domain> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    if !list(cx, actor, domain_id)?.1.iter().any(|d| d == day) {
        return http(404, "There is no backup for that day.");
    }
    write_restore_job(cx, &domain.name, day)?;
    audit(cx, actor, "backup.restore", Some(&format!("{} {day}", domain.name)))?;
    Ok(domain)
}
