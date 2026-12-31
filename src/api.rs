// JSON API for scripts and billing systems.
//  - Bearer tokens only. Cookies are ignored here, so there is no CSRF surface.
//  - No CORS headers, so browsers on other sites can't read responses.
//  - Every handler goes through the same services (and permission checks) as the web UI.
//  - POSTs accept an Idempotency-Key header; a retry with the same key replays the first response.

use crate::config::PHP_VERSIONS;
use crate::crypto::{decrypt_secret, encrypt_secret, sha256};
use crate::db;
use crate::error::{http, Error, Res};
use crate::files::Entry;
use crate::http::{client_ip, Match, Params, Req, Resp, Router};
use crate::services::{aliases, apps, backups, certs, cron, forwards, protect, databases, domains, files, mailboxes, tokens, users, Actor};
use crate::sys::{self, iso, now};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::params;
use serde_json::{json, Value};

pub const IDEMPOTENCY_TTL_MS: i64 = 24 * 60 * 60 * 1000;

pub struct Call<'a> {
    pub cx: Cx<'a>,
    pub actor: &'a Actor,
    pub params: Params,
    pub body: Input,
    pub req: &'a Req,
}

impl Call<'_> {
    fn id(&self, name: &str) -> i64 {
        self.params.get(name).copied().unwrap_or(0)
    }

    fn text(&self, key: &str) -> String {
        v::s(self.body.get(key))
    }

    fn query(&self, name: &str) -> String {
        self.req.query(name).unwrap_or_default()
    }

    fn owner_filter(&self) -> Res<Option<i64>> {
        self.req.query("owner_id").map(|o| v::int(&o, 1, 1_000_000_000_000, "owner_id")).transpose()
    }

    fn admin_only(&self) -> Res<()> {
        if self.actor.user.is_admin { Ok(()) } else { http(404, "Not found.") }
    }
}

type Reply = Res<(u16, Value)>;

pub struct ApiRoute {
    pub description: &'static str,
    pub admin: bool,
    handler: fn(&Call) -> Reply,
}

fn ok(data: Value) -> Reply {
    Ok((200, json!({ "data": data })))
}

fn created(data: Value) -> Reply {
    Ok((201, json!({ "data": data })))
}

/// Adds one extra field (a one-time password) to a serialized object.
fn with(mut data: Value, key: &str, value: impl Into<Value>) -> Value {
    data[key] = value.into();
    data
}

fn entry(e: &Entry) -> Value {
    json!({ "name": e.name, "type": e.kind, "size": (e.kind == "file").then_some(e.size), "modified_at": iso(e.mtime) })
}

pub fn routes() -> Router<ApiRoute> {
    let mut r = Router::default();
    macro_rules! def {
        ($method:literal, $path:literal, $description:literal, $admin:literal, $handler:expr) => {
            r.add($method, concat!("/api/v1", $path), ApiRoute { description: $description, admin: $admin, handler: $handler });
        };
    }

    // ---- account ----
    def!("GET", "/me", "The user this token belongs to.", false, |c| {
        let row = db::one(c.cx.db, "SELECT * FROM users WHERE id = ?", [c.actor.user.id], users::map)?.ok_or_else(|| Error::new(404, "Not found."))?;
        ok(with(users::serialize(&row), "token", c.actor.token.clone()))
    });
    def!("GET", "/server", "Server status: uptime, load, memory, versions.", true, |c| {
        c.admin_only()?;
        let memory = sys::memory();
        ok(json!({
            "hostname": sys::hostname(),
            "ip": c.cx.app.cfg.server_ip,
            "uptime_seconds": sys::uptime_seconds(),
            "load": sys::load(),
            "memory": { "total": memory.map(|m| m.0), "free": memory.map(|m| m.1) },
            "panel": env!("CARGO_PKG_VERSION"),
            "agent": crate::services::agent_health(&c.cx.app.cfg).map(|(at, services)| json!({ "seen_at": sys::iso(at), "services": services.into_iter().collect::<std::collections::BTreeMap<_, _>>() })),
            "failed_jobs": crate::services::failed_jobs(&c.cx.app.cfg).iter().map(|j| json!({ "kind": j.kind, "job": j.label, "at": (j.at > 0).then(|| crate::sys::iso(j.at)), "reason": j.reason })).collect::<Vec<_>>(),
            "updates": crate::services::server_updates(&c.cx.app.cfg).map(|(n, reboot)| json!({ "waiting": n, "reboot_required": reboot })),
            "ssh_keys_open": crate::services::ssh_keys_open(&c.cx.app.cfg),
            "schema_version": db::schema_version(),
            "php_versions": PHP_VERSIONS,
        }))
    });

    // ---- users (admin) ----
    def!("GET", "/users", "List all users.", true, |c| ok(users::list(c.cx, c.actor)?.iter().map(users::serialize).collect()));
    def!("DELETE", "/server/failed-jobs", "Clear the list of changes the server could not apply (GET /server, failed_jobs). Nothing is retried.", true, |c| ok(json!({ "cleared": crate::services::clear_failed_jobs(c.cx, c.actor)? })));
    def!("POST", "/server/services/restart", "Restart a service. Body: service (a name from GET /server, agent.services). nginx is only restarted when its configuration is sound.", true, |c| {
        let service = crate::services::restart_service(c.cx, c.actor, &v::s(c.body.get("service")))?;
        ok(json!({ "queued": true, "service": service }))
    });
    def!("POST", "/users", "Create a user. Body: username, email, role?, max_domains?, max_mailboxes?, max_databases?, disk_mb?, password?. Without a password, a temporary one is returned once.", true, |c| {
        let (row, password) = users::create(c.cx, c.actor, &c.body)?;
        let data = users::serialize(&row);
        created(match password {
            Some(p) => with(data, "temporary_password", p),
            None => data,
        })
    });
    def!("GET", "/users/:id", "Get a user.", true, |c| ok(users::serialize(&users::get(c.cx, c.actor, c.id("id"))?)));
    def!("PATCH", "/users/:id", "Update email and/or the plan: max_domains, max_mailboxes, max_databases, disk_mb (web space in MB, 0 = no limit).", true, |c| ok(users::serialize(&users::update(c.cx, c.actor, c.id("id"), &c.body)?)));
    def!("POST", "/users/:id/suspend", "Suspend: signs out, blocks login and tokens, takes all sites offline.", true, |c| {
        ok(users::serialize(&users::set_suspended(c.cx, c.actor, c.id("id"), true)?))
    });
    def!("POST", "/users/:id/unsuspend", "Lift an account suspension.", true, |c| ok(users::serialize(&users::set_suspended(c.cx, c.actor, c.id("id"), false)?)));
    def!("POST", "/users/:id/reset-password", "Issue a temporary password (returned once). Signs the user out.", true, |c| {
        let (row, password) = users::reset_password(c.cx, c.actor, c.id("id"))?;
        ok(with(users::serialize(&row), "temporary_password", password))
    });
    def!("POST", "/users/:id/unlock", "Clear a login lockout.", true, |c| ok(users::serialize(&users::unlock(c.cx, c.actor, c.id("id"))?)));
    def!("DELETE", "/users/:id", "Delete a user with all domains, mailboxes and databases.", true, |c| ok(users::serialize(&users::remove(c.cx, c.actor, c.id("id"))?)));

    // ---- domains ----
    def!("GET", "/domains", "List domains. Admins may filter with ?owner_id=.", false, |c| {
        let rows = domains::list(c.cx, c.actor, c.owner_filter()?)?;
        ok(Value::Array(rows.iter().map(|d| domains::serialize(c.cx, d)).collect::<Res<_>>()?))
    });
    def!("POST", "/domains", "Create a domain. Body: name, php_version?, owner_id? (admin).", false, |c| {
        created(domains::serialize(c.cx, &domains::create(c.cx, c.actor, &c.body)?)?)
    });
    def!("GET", "/domains/:id", "Get a domain.", false, |c| ok(domains::serialize(c.cx, &domains::get(c.cx, c.actor, c.id("id"))?)?));
    def!("PATCH", "/domains/:id", "Update php_version, ssl_enabled, force_https, upload_mb (8, 32, 64, 128, 256), php_memory_mb (128, 256, 512, 1024), php_seconds (30, 60, 120, 300), php_display_errors, error_pages (serve 404.html and 50x.html from the web root), redirect_to (send every visitor to this address instead of serving the site; empty string turns it off), blocked_ips (list of IP addresses or networks whose visitors get 403; an empty list lifts the block), offline (true takes the site offline: visitors get 503 until it is false again).", false, |c| {
        ok(domains::serialize(c.cx, &domains::update(c.cx, c.actor, c.id("id"), &c.body)?)?)
    });
    def!("POST", "/domains/:id/suspend", "Suspend one domain (site returns 503).", true, |c| {
        ok(domains::serialize(c.cx, &domains::set_status(c.cx, c.actor, c.id("id"), "suspended")?)?)
    });
    def!("POST", "/domains/:id/unsuspend", "Unsuspend one domain.", true, |c| {
        ok(domains::serialize(c.cx, &domains::set_status(c.cx, c.actor, c.id("id"), "active")?)?)
    });
    def!("DELETE", "/domains/:id", "Delete a domain and its mailboxes.", false, |c| ok(domains::serialize(c.cx, &domains::remove(c.cx, c.actor, c.id("id"))?)?));

    // ---- scheduled tasks ----
    def!("GET", "/domains/:id/cron", "List the scheduled tasks of a domain.", false, |c| {
        let (domain, jobs) = cron::list(c.cx, c.actor, c.id("id"))?;
        ok(jobs.iter().map(|j| cron::serialize(j, &domain)).collect())
    });
    def!("POST", "/domains/:id/cron", "Create a scheduled task. Body: schedule (five cron fields), command.", false, |c| {
        let (domain, job) = cron::create(c.cx, c.actor, c.id("id"), &c.body)?;
        created(cron::serialize(&job, &domain))
    });
    def!("DELETE", "/domains/:id/cron/:jobId", "Delete a scheduled task.", false, |c| {
        let (domain, job) = cron::remove(c.cx, c.actor, c.id("id"), c.id("jobId"))?;
        ok(cron::serialize(&job, &domain))
    });

    // ---- applications ----
    def!("POST", "/domains/:id/wordpress", "Install WordPress into an empty site. Body: title, admin_user, admin_email. Creates the database; the admin password is returned once. `app` on the domain shows how it went.", false, |c| {
        let (domain, done) = apps::install_wordpress(c.cx, c.actor, c.id("id"), &c.body)?;
        created(json!({ "domain_id": domain.id, "url": done.url, "admin_user": done.admin_user, "admin_password": done.admin_password, "database": done.database }))
    });

    // ---- aliases ----
    def!("GET", "/domains/:id/aliases", "List the additional names of a site.", false, |c| {
        let (domain, list) = aliases::list(c.cx, c.actor, c.id("id"))?;
        ok(list.iter().map(|a| aliases::serialize(a, &domain)).collect())
    });
    def!("POST", "/domains/:id/aliases", "Show the site under one more name. Body: name (without www).", false, |c| {
        let (domain, alias) = aliases::create(c.cx, c.actor, c.id("id"), &c.body)?;
        created(aliases::serialize(&alias, &domain))
    });
    def!("DELETE", "/domains/:id/aliases/:aliasId", "Remove an additional name.", false, |c| {
        let (domain, alias) = aliases::remove(c.cx, c.actor, c.id("id"), c.id("aliasId"))?;
        ok(aliases::serialize(&alias, &domain))
    });

    // ---- own certificate ----
    def!("GET", "/domains/:id/certificate", "The certificate the customer brought for the site, as the server reported it: installed, names, expires, issuer, error; uncovered lists the names of the site it is not valid for.", false, |c| {
        let (domain, status) = certs::get(c.cx, c.actor, c.id("id"))?;
        let uncovered = status.as_ref().map(|s| certs::uncovered(c.cx, &domain, s)).transpose()?.unwrap_or_default();
        ok(certs::serialize(status.as_ref(), &uncovered))
    });
    def!("POST", "/domains/:id/certificate", "Install your own certificate instead of Let's Encrypt. Body: certificate (PEM, intermediates below it), private_key (PEM, without password). The server checks and installs it within seconds; GET shows the result.", false, |c| {
        certs::install(c.cx, c.actor, c.id("id"), &c.body)?;
        ok(json!({ "queued": true }))
    });
    def!("DELETE", "/domains/:id/certificate", "Remove your own certificate. A site served over HTTPS gets one from Let's Encrypt instead; if that fails yours stays.", false, |c| {
        certs::remove(c.cx, c.actor, c.id("id"))?;
        ok(json!({ "queued": true }))
    });

    // ---- password-protected folders ----
    def!("GET", "/domains/:id/protected", "List the password-protected folders of a site.", false, |c| {
        let (domain, list) = protect::list(c.cx, c.actor, c.id("id"))?;
        ok(list.iter().map(|p| protect::serialize(p, &domain)).collect())
    });
    def!("POST", "/domains/:id/protected", "Ask visitors for a login. Body: path (folder below the web root, empty for the whole site), username, password. Replaces the login if the folder has one.", false, |c| {
        let (domain, row) = protect::set(c.cx, c.actor, c.id("id"), &c.body)?;
        created(protect::serialize(&row, &domain))
    });
    def!("DELETE", "/domains/:id/protected/:dirId", "Take the login off a folder.", false, |c| {
        let (domain, row) = protect::remove(c.cx, c.actor, c.id("id"), c.id("dirId"))?;
        ok(protect::serialize(&row, &domain))
    });

    // ---- mail forwards ----
    def!("GET", "/domains/:id/forwards", "List the mail forwards of a domain.", false, |c| {
        let (domain, list) = forwards::list(c.cx, c.actor, c.id("id"))?;
        ok(list.iter().map(|f| forwards::serialize(f, &domain)).collect())
    });
    def!("POST", "/domains/:id/forwards", "Forward mail. Body: local_part (the address on this domain), destination (an email address).", false, |c| {
        let (domain, forward) = forwards::create(c.cx, c.actor, c.id("id"), &c.body)?;
        created(forwards::serialize(&forward, &domain))
    });
    def!("DELETE", "/domains/:id/forwards/:forwardId", "Delete a mail forward.", false, |c| {
        let (domain, forward) = forwards::remove(c.cx, c.actor, c.id("id"), c.id("forwardId"))?;
        ok(forwards::serialize(&forward, &domain))
    });

    // ---- SFTP ----
    def!("POST", "/domains/:id/sftp", "Turn on SFTP or replace its password. The password is returned once.", false, |c| {
        let (domain, password) = domains::sftp_enable(c.cx, c.actor, c.id("id"))?;
        ok(with(domains::serialize(c.cx, &domain)?, "sftp_password", json!(password)))
    });
    def!("PUT", "/domains/:id/sftp/keys", "Replace the public SSH keys of the site's SFTP login. Body: keys (one per line; empty removes them). They sign in while SFTP is on.", false, |c| {
        ok(domains::serialize(c.cx, &domains::sftp_keys(c.cx, c.actor, c.id("id"), &c.text("keys"))?)?)
    });
    def!("DELETE", "/domains/:id/sftp", "Turn off SFTP for the site.", false, |c| ok(domains::serialize(c.cx, &domains::sftp_disable(c.cx, c.actor, c.id("id"))?)?));

    def!("GET", "/domains/:id/logs", "The end of the site's access and error log (up to 64 KB each, updated every minute).", false, |c| {
        let (_, access, error) = domains::logs(c.cx, c.actor, c.id("id"))?;
        ok(json!({ "access": access, "error": error }))
    });

    def!("GET", "/domains/:id/stats", "Visitors, requests and bytes sent per day for the last 30 days, newest first.", false, |c| {
        let (_, days) = domains::stats(c.cx, c.actor, c.id("id"))?;
        ok(days.iter().map(|d| json!({ "day": d.day, "visitors": d.visitors, "hits": d.hits, "bytes": d.bytes })).collect())
    });

    // ---- backups ----
    def!("GET", "/domains/:id/backups", "List the days a backup of the site's files exists for.", false, |c| ok(json!(backups::list(c.cx, c.actor, c.id("id"))?.1)));
    def!("POST", "/domains/:id/backups", "Make a backup of the site's files now. It becomes today's backup and replaces the nightly one of today.", false, |c| {
        backups::now(c.cx, c.actor, c.id("id"))?;
        ok(json!({ "queued": true }))
    });
    def!("POST", "/domains/:id/backups/copy", "Put a copy of a backup into the site's folder backups (next to httpdocs), to fetch it with SFTP. Body: day (YYYY-MM-DD).", false, |c| {
        let day = v::s(c.body.get("day"));
        let domain = backups::copy(c.cx, c.actor, c.id("id"), &day)?;
        ok(json!({ "domain": domain.name, "day": day, "file": format!("backups/{}-{day}.tar.gz", domain.name), "state": "requested" }))
    });
    def!("POST", "/domains/:id/backups/restore", "Put the site's files back from a backup. Body: day (YYYY-MM-DD).", false, |c| {
        let day = v::s(c.body.get("day"));
        let domain = backups::restore(c.cx, c.actor, c.id("id"), &day)?;
        ok(json!({ "domain": domain.name, "day": day, "state": "requested" }))
    });

    def!("GET", "/databases/:id/backups", "List the days a dump of the database exists for.", false, |c| ok(json!(backups::db_list(c.cx, c.actor, c.id("id"))?.1)));
    def!("POST", "/databases/:id/backups", "Dump the database now. It becomes today's backup of it and replaces the nightly one of today.", false, |c| {
        backups::db_now(c.cx, c.actor, c.id("id"))?;
        ok(json!({ "queued": true }))
    });
    def!("POST", "/databases/:id/backups/copy", "Put a copy of a dump into the folder backups of the site the database belongs to, to fetch it with SFTP. Body: day (YYYY-MM-DD).", false, |c| {
        let day = v::s(c.body.get("day"));
        let (database, domain) = backups::db_copy(c.cx, c.actor, c.id("id"), &day)?;
        ok(json!({ "database": database.name, "domain": domain.name, "day": day, "file": format!("backups/{}-{day}.sql.gz", database.name), "state": "requested" }))
    });
    def!("POST", "/databases/:id/backups/restore", "Load a nightly dump back into the database. Body: day (YYYY-MM-DD).", false, |c| {
        let day = v::s(c.body.get("day"));
        let database = backups::db_restore(c.cx, c.actor, c.id("id"), &day)?;
        ok(json!({ "database": database.name, "day": day, "state": "requested" }))
    });

    // ---- mailboxes ----
    def!("GET", "/domains/:id/mailboxes", "List mailboxes of a domain.", false, |c| {
        let (domain, boxes) = mailboxes::list(c.cx, c.actor, c.id("id"))?;
        ok(boxes.iter().map(|b| with(mailboxes::serialize(b, &domain), "used_bytes", mailboxes::used_bytes(c.cx, &format!("{}@{}", b.local_part, domain.name)))).collect())
    });
    def!("POST", "/domains/:id/mailboxes", "Create a mailbox. Body: local_part, password, quota_mb?.", false, |c| {
        let (domain, mailbox) = mailboxes::create(c.cx, c.actor, c.id("id"), &c.body)?;
        created(mailboxes::serialize(&mailbox, &domain))
    });
    def!("GET", "/domains/:id/mailboxes/:boxId", "Get a mailbox.", false, |c| {
        let (domain, mailbox) = mailboxes::get(c.cx, c.actor, c.id("id"), c.id("boxId"))?;
        ok(mailboxes::serialize(&mailbox, &domain))
    });
    def!("PATCH", "/domains/:id/mailboxes/:boxId", "Change password and/or quota_mb.", false, |c| {
        let (domain, mailbox) = mailboxes::update(c.cx, c.actor, c.id("id"), c.id("boxId"), &c.body)?;
        ok(mailboxes::serialize(&mailbox, &domain))
    });
    def!("PUT", "/domains/:id/mailboxes/:boxId/autoreply", "Set the mailbox's automatic reply (out of office). Body: subject, text. An empty text turns it off.", false, |c| {
        let (domain, mailbox) = mailboxes::set_autoreply(c.cx, c.actor, c.id("id"), c.id("boxId"), &c.body)?;
        ok(mailboxes::serialize(&mailbox, &domain))
    });
    def!("DELETE", "/domains/:id/mailboxes/:boxId", "Delete a mailbox.", false, |c| {
        let (domain, mailbox) = mailboxes::remove(c.cx, c.actor, c.id("id"), c.id("boxId"))?;
        ok(mailboxes::serialize(&mailbox, &domain))
    });

    // ---- files ----
    def!("GET", "/domains/:id/files", "List a folder. ?path= relative to httpdocs.", false, |c| {
        let (_, path, entries) = files::list(c.cx, c.actor, c.id("id"), &c.query("path"))?;
        ok(json!({ "path": path, "entries": entries.iter().map(entry).collect::<Vec<_>>() }))
    });
    def!("GET", "/domains/:id/files/content", "Read a text file. ?path=", false, |c| {
        let (_, path, contents) = files::read(c.cx, c.actor, c.id("id"), &c.query("path"))?;
        ok(json!({ "path": path, "contents": contents }))
    });
    def!("PUT", "/domains/:id/files/content", "Write a text file. Body: path, contents, create? (true = must not exist yet).", false, |c| {
        let create = v::boolean(c.body.get("create"), "create")?;
        let (_, path) = files::write(c.cx, c.actor, c.id("id"), &c.text("path"), c.body.get("contents"), create)?;
        ok(json!({ "path": path }))
    });
    def!("POST", "/domains/:id/files/directories", "Create a folder. Body: path (the new folder).", false, |c| {
        let clean = files::clean(&c.text("path"))?;
        let (dir, name) = clean.rsplit_once('/').unwrap_or(("", &clean));
        let (_, path) = files::make_dir(c.cx, c.actor, c.id("id"), dir, name)?;
        created(json!({ "path": path }))
    });
    def!("POST", "/domains/:id/files/rename", "Give a file or folder another name in its folder. Body: path, name (the new name, no folders).", false, |c| {
        let (_, path) = files::rename(c.cx, c.actor, c.id("id"), &c.text("path"), &c.text("name"))?;
        ok(json!({ "path": path }))
    });
    def!("POST", "/domains/:id/files/copy", "Copy a file under another name in its folder. Body: path, name (the copy's name, no folders).", false, |c| {
        let (_, path) = files::copy(c.cx, c.actor, c.id("id"), &c.text("path"), &c.text("name"))?;
        ok(json!({ "path": path }))
    });
    def!("POST", "/domains/:id/files/extract", "Unpack an uploaded archive (.zip, .tar.gz, .tgz) into the folder it lies in. The server does it within seconds; files that exist are kept. Body: path.", false, |c| {
        let (_, path) = files::extract(c.cx, c.actor, c.id("id"), &c.text("path"))?;
        ok(json!({ "path": path, "queued": true }))
    });
    def!("POST", "/domains/:id/files/move", "Move a file or folder into another folder of the site, keeping its name. Body: path, dir (the target folder; empty for the web root).", false, |c| {
        let (_, path) = files::move_into(c.cx, c.actor, c.id("id"), &c.text("path"), &c.text("dir"))?;
        ok(json!({ "path": path }))
    });
    def!("DELETE", "/domains/:id/files", "Delete a file or folder (recursive). ?path=", false, |c| {
        let (_, path) = files::remove(c.cx, c.actor, c.id("id"), &c.query("path"))?;
        ok(json!({ "path": path }))
    });

    // ---- databases ----
    def!("GET", "/databases", "List databases. Admins may filter with ?owner_id=.", false, |c| {
        ok(databases::list(c.cx, c.actor, c.owner_filter()?)?.iter().map(|d| with(databases::serialize(d), "size_bytes", databases::used_bytes(c.cx, &d.name))).collect())
    });
    def!("POST", "/databases", "Create a database. Body: name, domain_id?, owner_id? (admin). The password is returned once.", false, |c| {
        let (row, password) = databases::create(c.cx, c.actor, &c.body)?;
        created(with(databases::serialize(&row), "password", password))
    });
    def!("GET", "/databases/:id", "Get a database.", false, |c| {
        let d = databases::get(c.cx, c.actor, c.id("id"))?;
        ok(with(databases::serialize(&d), "size_bytes", databases::used_bytes(c.cx, &d.name)))
    });
    def!("POST", "/databases/:id/reset-password", "Generate a new password (returned once).", false, |c| {
        let (row, password) = databases::reset_password(c.cx, c.actor, c.id("id"))?;
        ok(with(databases::serialize(&row), "password", password))
    });
    def!("DELETE", "/databases/:id", "Drop a database and its user.", false, |c| ok(databases::serialize(&databases::remove(c.cx, c.actor, c.id("id"))?)));

    // ---- activity ----
    def!("GET", "/activity", "Audit log, newest first. ?limit= (max 200), ?before= (id cursor).", false, |c| {
        let limit = c.req.query("limit").map(|l| v::int(&l, 1, 200, "limit")).transpose()?.unwrap_or(50);
        let before = c.req.query("before").map(|b| v::int(&b, 1, 9_999_999_999, "before")).transpose()?.unwrap_or(i64::MAX);
        let scope = if c.actor.user.is_admin { None } else { Some(c.actor.user.id) };
        let rows = db::all(
            c.cx.db,
            "SELECT id, created_at, username, action, target, source, ip FROM audit_log WHERE (?1 IS NULL OR user_id = ?1) AND id < ?2 ORDER BY id DESC LIMIT ?3",
            params![scope, before, limit],
            |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "at": iso(r.get(1)?),
                    "user": r.get::<_, Option<String>>(2)?,
                    "action": r.get::<_, String>(3)?,
                    "target": r.get::<_, Option<String>>(4)?,
                    "source": r.get::<_, String>(5)?,
                    "ip": r.get::<_, Option<String>>(6)?,
                }))
            },
        )?;
        ok(Value::Array(rows))
    });

    r
}

// ---- pipeline ----------------------------------------------------------------

fn read_json(req: &Req) -> Res<(String, Input)> {
    if req.too_large {
        return http(413, "Request body is too large.");
    }
    let raw = String::from_utf8_lossy(&req.body).into_owned();
    if raw.trim().is_empty() {
        return Ok((String::new(), Input::new()));
    }
    if req.content_type() != "application/json" {
        return http(415, "Send JSON with Content-Type: application/json.");
    }
    match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(body)) => Ok((raw, body)),
        Ok(_) => http(400, "The body must be a JSON object."),
        Err(_) => http(400, "The body is not valid JSON."),
    }
}

fn code_for(status: u16) -> &'static str {
    match status {
        400 => "bad_request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        409 => "conflict",
        413 => "payload_too_large",
        415 => "unsupported_media_type",
        422 => "validation_failed",
        429 => "rate_limited",
        500 => "internal_error",
        _ => "error",
    }
}

pub fn error_body(e: &Error) -> (u16, Value) {
    let (status, code) = match e {
        Error::Validation(_) => (422, None),
        Error::Http { status, code, .. } => (*status, *code),
        Error::Internal(_) => (500, None),
    };
    let message = e.exposed().unwrap_or("Internal error. It was logged.");
    (status, json!({ "error": { "status": status, "code": code.unwrap_or(code_for(status)), "message": message } }))
}

fn respond(cx: Cx, req: &Req) -> Res<Resp> {
    let app = cx.app;
    let ip = client_ip(&app.cfg, req);
    if !app.api_ip_limiter.take(&ip) {
        return http(429, "Too many requests.");
    }
    let (token_id, token_name, user) = tokens::authenticate(cx, req.header("authorization"), &ip)?;
    if !app.api_token_limiter.take(&token_id.to_string()) {
        return http(429, "Too many requests for this token. Limit: 300/min.");
    }

    let (route, params) = match app.api.find(&req.method, &req.path) {
        Match::None => return http(404, "No such endpoint. See /api-reference in the panel."),
        Match::MethodNotAllowed => return http(405, "Method not allowed on this endpoint."),
        Match::Found(route, params) => (route, params),
    };
    let (raw, body) = if req.is_unsafe() { read_json(req)? } else { (String::new(), Input::new()) };
    let actor = Actor { user, ip, source: "api", token: Some(token_name) };
    let call = Call { cx, actor: &actor, params, body, req };

    let key = req.header("idempotency-key");
    if req.headers.contains_key("idempotency-key") && req.method == "POST" {
        if !(1..=255).contains(&key.len()) || !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return http(400, "Idempotency-Key must be 1–255 printable ASCII characters.");
        }
        let search = if req.raw_query.is_empty() { String::new() } else { format!("?{}", req.raw_query) };
        let request_hash = sha256(&format!("{} {}{search}\n{raw}", req.method, req.path));
        let seen = db::one(
            cx.db,
            "SELECT request_hash, status, response FROM idempotency_keys WHERE token_id = ? AND key = ? AND created_at > ?",
            params![token_id, key, now() - IDEMPOTENCY_TTL_MS],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, u16>(1)?, r.get::<_, String>(2)?)),
        )?;
        if let Some((seen_hash, status, response)) = seen {
            if seen_hash != request_hash {
                return Err(Error::Http { status: 422, message: "This Idempotency-Key was already used for a different request.".into(), code: Some("idempotency_key_reused") });
            }
            // Stored responses can hold one-time passwords, so they are encrypted at rest.
            let stored: Value = serde_json::from_str(&decrypt_secret(&app.key, &response)?)?;
            return Ok(Resp::json(status, &stored).with("Idempotent-Replayed", "true"));
        }
        let (status, body) = (route.handler)(&call)?;
        db::exec(
            cx.db,
            "INSERT OR REPLACE INTO idempotency_keys (token_id, key, request_hash, status, response, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            params![token_id, key, request_hash, status, encrypt_secret(&app.key, &body.to_string()), now()],
        )?;
        return Ok(Resp::json(status, &body));
    }

    let (status, body) = (route.handler)(&call)?;
    Ok(Resp::json(status, &body))
}

pub fn handle(cx: Cx, req: &Req) -> Resp {
    respond(cx, req).unwrap_or_else(|e| {
        let (status, body) = error_body(&e);
        if status >= 500 {
            eprintln!("{} {} {} {e:?}", iso(now()), req.method, req.path);
        }
        let resp = Resp::json(status, &body);
        if status == 401 { resp.with("WWW-Authenticate", "Bearer") } else { resp }
    })
}
