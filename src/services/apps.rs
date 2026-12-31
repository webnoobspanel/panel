// One-click applications. The panel creates the database and hands the agent
// a job; the agent downloads and installs as the site's own account.
use super::domains::{writable_domain_for, Domain};
use super::{audit, databases, Actor};
use crate::crypto::generate_password;
use crate::db;
use crate::error::{invalid, Res};
use crate::files::list_dir;
use crate::provision::{docroot, write_wordpress_job};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::params;
use serde_json::{json, Value};

pub struct Installed {
    pub admin_user: String,
    /// Shown once; the panel does not keep it.
    pub admin_password: String,
    pub database: String,
    pub url: String,
}

/// What the agent last reported for the site: ("installed" | "failed", the reason if it failed).
pub fn status(cx: Cx, domain: &Domain) -> Option<(String, String)> {
    let raw = std::fs::read_to_string(cx.app.cfg.status_dir.join("apps").join(format!("{}.json", domain.name))).ok()?;
    let report: Value = serde_json::from_str(&raw).ok()?;
    Some((report["state"].as_str()?.to_string(), report["message"].as_str().unwrap_or_default().chars().take(500).collect()))
}

pub fn install_wordpress(cx: Cx, actor: &Actor, domain_id: i64, input: &Input) -> Res<(Domain, Installed)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    if domain.suspended() {
        return invalid("Unsuspend the site first.");
    }
    let title = v::s(input.get("title")).trim().to_string();
    if title.is_empty() || title.chars().count() > 100 || title.chars().any(char::is_control) {
        return invalid("Give the site a title of up to 100 characters.");
    }
    // The agent accepts exactly this alphabet for the user name.
    let admin_user = v::s(input.get("admin_user")).trim().to_string();
    if !(3..=32).contains(&admin_user.len()) || !admin_user.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        return invalid("The user name needs 3 to 32 letters, digits, dots, dashes or underscores.");
    }
    let admin_email = v::email(&v::s(input.get("admin_email")))?.to_lowercase();
    super::plan::check_disk(cx, domain.user_id)?;
    // WordPress would overwrite what is there, so only the page every new site starts with may be in the way.
    let entries = list_dir(&docroot(&cx.app.cfg, &domain.name)?, "")?;
    if entries.iter().any(|e| e.name != "index.html" && e.name != ".well-known") {
        return invalid("The site already has files. Delete them in the file manager first.");
    }

    // A second try after a failed one finds the database of the first. The site is empty, so nothing
    // uses its password: give it a new one instead of sending the customer off to delete it.
    let db_name = format!("{}_wp{}", databases::prefix_for(&domain.owner), domain.id);
    let (database, db_password) = match db::one(cx.db, "SELECT id FROM databases WHERE name = ? AND domain_id = ?", params![db_name, domain.id], |r| r.get::<_, i64>(0))? {
        Some(id) => databases::reset_password(cx, actor, id)?,
        None => {
            let mut db_input = Input::new();
            db_input.insert("name".into(), json!(format!("wp{}", domain.id)));
            db_input.insert("domain_id".into(), json!(domain.id));
            if actor.user.id != domain.user_id {
                db_input.insert("owner_id".into(), json!(domain.user_id));
            }
            databases::create(cx, actor, &db_input)?
        }
    };
    let admin_password = generate_password(24);
    write_wordpress_job(cx, &domain.name, &title, &admin_user, &admin_email, &admin_password, &database.name, &database.db_user, &db_password)?;
    audit(cx, actor, "app.install", Some(&format!("wordpress on {}", domain.name)))?;
    let url = format!("{}://{}", if domain.ssl_enabled { "https" } else { "http" }, domain.name);
    Ok((domain, Installed { admin_user, admin_password, database: database.name, url }))
}
