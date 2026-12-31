// What a customer's plan allows, and how much of it is used. Admins have no limits.
use crate::db;
use crate::error::{invalid, Res};
use crate::Cx;
use serde_json::Value;

pub struct Usage {
    pub domains: (i64, i64),
    pub mailboxes: (i64, i64),
    pub databases: (i64, i64),
    /// Bytes used by the sites' folders as the agent last measured them (hourly), and the limit in MB (0 = none).
    pub disk: (u64, i64),
}

/// None for admins and for users that do not exist.
pub fn usage(cx: Cx, user_id: i64) -> Res<Option<Usage>> {
    let row = db::one(cx.db, "SELECT role, max_domains, max_mailboxes, max_databases, disk_mb FROM users WHERE id = ?", [user_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?))
    })?;
    let Some((role, max_domains, max_mailboxes, max_databases, disk_mb)) = row else { return Ok(None) };
    if role == "admin" {
        return Ok(None);
    }
    let names = db::all(cx.db, "SELECT name FROM domains WHERE user_id = ?", [user_id], |r| r.get::<_, String>(0))?;
    let report: Value = serde_json::from_str(&std::fs::read_to_string(cx.app.cfg.status_dir.join("usage.json")).unwrap_or_default()).unwrap_or_default();
    let used_kb: u64 = names.iter().filter_map(|n| report["kb"][n].as_u64()).sum();
    Ok(Some(Usage {
        domains: (names.len() as i64, max_domains),
        mailboxes: (db::count(cx.db, "SELECT COUNT(*) FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE d.user_id = ?", [user_id])?, max_mailboxes),
        databases: (db::count(cx.db, "SELECT COUNT(*) FROM databases WHERE user_id = ?", [user_id])?, max_databases),
        disk: (used_kb * 1024, disk_mb),
    }))
}

pub fn check_mailboxes(cx: Cx, owner_id: i64) -> Res<()> {
    match usage(cx, owner_id)? {
        Some(u) if u.mailboxes.0 >= u.mailboxes.1 => invalid(format!("This plan allows {} mailboxes.", u.mailboxes.1)),
        _ => Ok(()),
    }
}

pub fn check_databases(cx: Cx, owner_id: i64) -> Res<()> {
    match usage(cx, owner_id)? {
        Some(u) if u.databases.0 >= u.databases.1 => invalid(format!("This plan allows {} databases.", u.databases.1)),
        _ => Ok(()),
    }
}

/// Called before the panel adds files to a site.
/// shortcut: the panel stops its own writes only; PHP and SFTP can still fill the disk. Use file system quotas for a hard limit.
pub fn check_disk(cx: Cx, owner_id: i64) -> Res<()> {
    match usage(cx, owner_id)? {
        Some(u) if u.disk.1 > 0 && u.disk.0 >= (u.disk.1 as u64) << 20 => invalid(format!("This plan's {} MB of web space are used up. Delete files or ask for more space.", u.disk.1)),
        _ => Ok(()),
    }
}
