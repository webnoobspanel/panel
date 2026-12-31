use super::{get, post, Routes};
use crate::config::{DEFAULT_PHP, PHP_VERSIONS};
use crate::db;
use crate::html::{on, Html};
use crate::http::Resp;
use crate::provision::docroot;
use crate::services::domains::{self, Domain};
use crate::services::{aliases, apps, certs, protect};
use crate::session::User;
use crate::sys::format_date;
use crate::validate::Input;
use crate::i18n::tr;
use crate::views::{csrf_field, page_head, post_button, t, text, Btn, Head};
use crate::{html, Rq};
use serde_json::json;

pub fn domain_tabs(domain: &Domain, active: &str) -> Html {
    let tabs: Vec<Html> = [("", "Settings", "settings"), ("/mail", "Mail", "mail"), ("/files", "Files", "files"), ("/cron", "Scheduled tasks", "cron"), ("/backups", "Backups", "backups"), ("/logs", "Logs", "logs")]
        .iter()
        .map(|(suffix, label, key)| html!(r#"<a href="/domains/{}{}"{}>{}</a>"#, domain.id, suffix, on(*key == active, r#" aria-current="page""#), tr(label)))
        .collect();
    html!(
        r#"<nav class="tabs" aria-label="Domain sections">
    {}
  </nav>"#,
        tabs
    )
}

pub fn domain_head(domain: &Domain, active: &str, user: &User) -> Html {
    let owner = if user.is_admin { html!(r#"owned by <span class="mono">{}</span>"#, domain.owner) } else { html!("your domain") };
    let status = if domain.suspended() {
        html!(r#"<em class="pill red big">suspended</em>"#)
    } else if domain.offline {
        html!(r#"<em class="pill big">offline</em>"#)
    } else { html!(r#"<em class="pill lime big">active</em>"#) };
    html!(
        "\n    {}\n    {}",
        page_head(
            html!(r#"<span class="mono-title">{}</span>"#, domain.name),
            Head { kicker: Some(html!(r#"<a href="/domains">Domains</a> / {}"#, owner)), actions: Some(status), ..Head::default() }
        ),
        domain_tabs(domain, active)
    )
}

/// True when the signed-in user may look but not change (their domain is suspended).
pub fn locked(domain: &Domain, user: &User) -> bool {
    domain.suspended() && !user.is_admin
}

fn php_options(selected: &str) -> Vec<Html> {
    PHP_VERSIONS.iter().map(|p| html!("<option{}>{}</option>", on(*p == selected, " selected"), p)).collect()
}

fn mb_options(choices: &[i64], selected: i64) -> Vec<Html> {
    choices.iter().map(|n| html!(r#"<option value="{}"{}>{} MB</option>"#, n, on(*n == selected, " selected"), n)).collect()
}

fn index(rq: &Rq) -> crate::error::Res<Resp> {
    let user = rq.user();
    let rows = domains::list(rq.cx, &rq.actor(), None)?;
    let table = if rows.is_empty() {
        html!(r#"<p class="empty">No domains yet.</p>"#)
    } else {
        let body: Vec<Html> = rows
            .iter()
            .map(|d| {
                html!(
                    r#"<tr>
              <td><a class="mono strong" href="/domains/{}">{}</a></td>
              {}
              <td class="mono">{}</td>
              <td>{}</td>
              <td class="mono">{}</td>
              <td>{}</td>
            </tr>"#,
                    d.id,
                    d.name,
                    user.is_admin.then(|| html!(r#"<td class="mono">{}</td>"#, d.owner)),
                    d.php_version,
                    if d.ssl_enabled { html!(r#"<em class="pill lime">on</em>"#) } else { html!(r#"<em class="pill">off</em>"#) },
                    d.mailbox_count.unwrap_or(0),
                    if d.suspended() { html!(r#"<em class="pill red">suspended</em>"#) } else { html!(r#"<em class="pill">active</em>"#) }
                )
            })
            .collect();
        html!(
            r#"<div class="table-wrap"><table>
          <thead><tr><th>Domain</th>{}<th>PHP</th><th>HTTPS</th><th>Mailboxes</th><th>Status</th></tr></thead>
          <tbody>
            {}
          </tbody>
        </table></div>"#,
            on(user.is_admin, "<th>Owner</th>"),
            body
        )
    };
    let body = html!(
        r#"
      {}
      <section class="card">
        {}
      </section>"#,
        page_head(
            t("Domains"),
            Head {
                intro: text("Each domain gets a web root, PHP, HTTPS and mailboxes. DNS stays with your registrar."),
                actions: Some(html!(r#"<a class="button primary" href="/domains/new">Add a domain</a>"#)),
                ..Head::default()
            }
        ),
        table
    );
    rq.page("Domains", "domains", body)
}

fn new(rq: &Rq) -> crate::error::Res<Resp> {
    let user = rq.user();
    let owner_field = if user.is_admin {
        let owners = db::all(rq.cx.db, "SELECT id, username FROM users WHERE disabled = 0 ORDER BY username", [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
        let options: Vec<Html> = owners.iter().map(|(id, name)| html!(r#"<option value="{}"{}>{}</option>"#, id, on(*id == user.id, " selected"), name)).collect();
        Some(html!(
            r#"<label>Owner
          <select name="owner_id">{}</select>
        </label>"#,
            options
        ))
    } else {
        None
    };
    let intro = format!("We create the web root and the nginx config. DNS stays with the domain’s registrar: point its records at {} to go live.", rq.cx.app.cfg.server_ip);
    let body = html!(
        r#"
      {}
      <form method="post" action="/domains" class="card form narrow-form">
        {}
        <label>Domain name
          <input name="name" required maxlength="253" placeholder="example.com" autocapitalize="none" spellcheck="false" class="mono">
          <small>Without www. Internationalised names in punycode (xn--…).</small>
        </label>
        {}
        <label>PHP version
          <select name="php_version">{}</select>
        </label>
        <div class="actions"><button class="button primary" type="submit">Add domain</button><a class="button secondary" href="/domains">Cancel</a></div>
      </form>"#,
        page_head(t("Add a domain"), Head { kicker: Some(html!(r#"<a href="/domains">Domains</a> / new"#)), intro: text(&intro), ..Head::default() }),
        csrf_field(rq),
        owner_field,
        php_options(DEFAULT_PHP)
    );
    rq.page("Add a domain", "domains", body)
}

fn show(rq: &Rq) -> crate::error::Res<Resp> {
    let user = rq.user();
    let domain = domains::get(rq.cx, &rq.actor(), rq.id("id"))?;
    let locked = locked(&domain, user);
    let base = format!("/domains/{}", domain.id);

    let suspend = user.is_admin.then(|| {
        if domain.suspended() {
            post_button(rq, &format!("{base}/status"), "Unsuspend domain", Btn { fields: &[("status", "active")], ..Btn::default() })
        } else {
            let confirm = format!("Suspend {}? The site will return 503 and the owner can't change it.", domain.name);
            post_button(rq, &format!("{base}/status"), "Suspend domain", Btn { cls: "danger", fields: &[("status", "suspended")], confirm: &confirm })
        }
    });
    let delete = (!locked).then(|| {
        let confirm = format!("Delete {} and all its mailboxes? Web files are archived, not wiped.", domain.name);
        post_button(rq, &format!("{base}/delete"), "Delete domain", Btn { cls: "danger", confirm: &confirm, ..Btn::default() })
    });

    let sftp_user = domains::site_user(&domain.name);
    let sftp_buttons = (!locked).then(|| {
        let set = post_button(rq, &format!("{base}/sftp"), if domain.sftp_enabled { "New SFTP password" } else { "Turn on SFTP" }, Btn::default());
        let off = domain.sftp_enabled.then(|| post_button(rq, &format!("{base}/sftp/disable"), "Turn off SFTP", Btn { cls: "danger", confirm: "Turn off SFTP for this site?", ..Btn::default() }));
        html!(r#"<div class="row-actions">{}{}</div>"#, set, off)
    });
    let sftp = html!(
        r#"<section class="card">
        <div class="card-head"><h2>SFTP access</h2>{}</div>
        <p class="muted">Upload and download the site’s files with an SFTP program such as FileZilla or WinSCP.</p>
        <dl class="facts">
          <dt>Host</dt><dd class="mono">{}</dd>
          <dt>Port</dt><dd class="mono">22</dd>
          <dt>User</dt><dd class="mono">{}</dd>
        </dl>
        {}
        {}
      </section>"#,
        if domain.sftp_enabled { html!(r#"<em class="pill lime">on</em>"#) } else { html!(r#"<em class="pill">off</em>"#) },
        domain.name,
        sftp_user,
        sftp_buttons,
        (!locked).then(|| html!(
            r#"<form method="post" action="{}/sftp/keys" class="form" id="sftp-keys">
          {}
          <label>SSH keys <textarea name="keys" rows="3" class="mono" spellcheck="false" autocomplete="off" placeholder="ssh-ed25519 AAAA… name">{}</textarea>
            <small>Public keys, one per line. They sign in instead of the password while SFTP is on.</small></label>
          <div class="actions"><button class="button secondary" type="submit">Save keys</button></div>
        </form>"#,
            base,
            csrf_field(rq),
            domain.sftp_keys
        ))
    );

    let wp_state = match apps::status(rq.cx, &domain) {
        Some((state, _)) if state == "installed" => html!(r#"<em class="pill lime">installed</em>"#),
        // The reason can name paths and commands of the server, so only admins see it.
        Some((_, reason)) if user.is_admin => html!(r#"<em class="pill red">failed</em> <span class="mono">{}</span>"#, reason),
        Some(_) => html!(r#"<em class="pill red">failed</em>"#),
        None => html!(""),
    };
    let wp_form = (!locked && !domain.suspended()).then(|| {
        html!(
            r#"<form method="post" action="{}/wordpress" class="form">
          {}
          <div class="grid-fields">
            <label class="span-2">Site title <input name="title" required maxlength="100"></label>
            <label>Admin user name <input name="admin_user" required minlength="3" maxlength="32" class="mono" value="{}" autocapitalize="none" spellcheck="false"></label>
            <label class="span-2">Admin email <input type="email" name="admin_email" required maxlength="254" value="{}"></label>
          </div>
          <div class="actions"><button class="button primary" type="submit">Install WordPress</button></div>
        </form>"#,
            base,
            csrf_field(rq),
            user.username,
            user.email
        )
    });
    let wp_card = html!(
        r#"<section class="card" id="wordpress">
        <div class="card-head"><h2>WordPress</h2>{}</div>
        <p class="muted">Installs the current WordPress into this site with its own database and an admin account. The site must still be empty. Turn on HTTPS before you install: WordPress remembers the address it was set up with.</p>
        {}
      </section>"#,
        wp_state,
        wp_form
    );

    let (_, alias_list) = aliases::list(rq.cx, &rq.actor(), domain.id)?;
    let alias_rows: Vec<Html> = alias_list
        .iter()
        .map(|a| {
            let delete = (!locked).then(|| post_button(rq, &format!("{base}/aliases/{}/delete", a.id), "Remove", Btn { cls: "danger", confirm: "Remove this name? The site stops answering to it.", ..Btn::default() }));
            html!(r#"<div class="line"><span class="mono" translate="no">{}</span><i class="lead"></i><span>{}</span></div>"#, a.name, delete)
        })
        .collect();
    let alias_form = (!locked).then(|| {
        html!(
            r#"<form method="post" action="{}/aliases" class="form">
          {}
          <div class="grid-fields">
            <label class="span-2">Domain name <input name="name" required maxlength="253" class="mono" placeholder="example.net" autocapitalize="none" spellcheck="false"></label>
          </div>
          <div class="actions"><button class="button primary" type="submit">Add name</button></div>
        </form>"#,
            base,
            csrf_field(rq)
        )
    });
    let alias_card = html!(
        r#"<section class="card" id="aliases">
        <div class="card-head"><h2>Additional names</h2></div>
        <p class="muted">The same site under more domain names, each with and without www. Point their DNS at this server first: with HTTPS on, the certificate has to cover every name, and nothing changes until it does.</p>
        {}
        {}
      </section>"#,
        alias_rows,
        alias_form
    );

    let (_, folders) = protect::list(rq.cx, &rq.actor(), domain.id)?;
    let folder_rows: Vec<Html> = folders
        .iter()
        .map(|p| {
            let delete = (!locked).then(|| post_button(rq, &format!("{base}/protected/{}/delete", p.id), "Remove", Btn { cls: "danger", confirm: "Remove the login from this folder? Everyone can open it again.", ..Btn::default() }));
            let state = if p.active { html!(r#"<em class="pill lime">protected</em>"#) } else { html!(r#"<em class="pill">waiting for the agent</em>"#) };
            html!(r#"<div class="line"><span class="mono" translate="no">/{}</span> {}<i class="lead"></i><span class="mono" translate="no">{}</span><span>{}</span></div>"#, p.path, state, p.username, delete)
        })
        .collect();
    let folder_form = (!locked).then(|| {
        html!(
            r#"<form method="post" action="{}/protected" class="form">
          {}
          <div class="grid-fields">
            <label>Folder
              <span class="affix"><span class="mono">/</span><input name="path" maxlength="100" class="mono" placeholder="shop/admin" autocapitalize="none" spellcheck="false"></span>
              <small>Leave empty to protect the whole site.</small>
            </label>
            <label>User name <input name="username" required maxlength="32" class="mono" autocapitalize="none" spellcheck="false" autocomplete="off"></label>
            <label>Password <input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password"></label>
          </div>
          <div class="actions"><button class="button primary" type="submit">Protect folder</button></div>
        </form>"#,
            base,
            csrf_field(rq)
        )
    });
    let cert = certs::status(rq.cx, &domain);
    let uncovered = cert.as_ref().map(|c| certs::uncovered(rq.cx, &domain, c)).transpose()?.unwrap_or_default();
    let cert_state = cert.as_ref().map(|c| {
        let today = crate::sys::now();
        html!(
            "{}{}",
            c.installed.then(|| {
                html!(
                    r#"<dl class="facts">
          <dt>Names</dt><dd class="mono" translate="no">{}</dd>
          <dt>Issued by</dt><dd translate="no">{}</dd>
          <dt>Runs out</dt><dd class="mono">{}{}</dd>
        </dl>
        <p class="hint">Nothing renews this certificate. Install the new one here before that day.</p>
        {}{}"#,
                    c.names.join(", "),
                    c.issuer,
                    c.expires,
                    if c.expires.as_str() < crate::sys::iso_date(today).as_str() {
                        Some(html!(r#" <em class="pill red">expired</em>"#))
                    } else {
                        (c.expires.as_str() < crate::sys::iso_date(today + 30 * 86_400_000).as_str()).then(|| html!(r#" <em class="pill">runs out soon</em>"#))
                    },
                    (!uncovered.is_empty()).then(|| html!(r#"<p class="notice">The certificate is not valid for <span class="mono" translate="no">{}</span>. Browsers warn visitors who open the site under these names.</p>"#, uncovered.join(", "))),
                    (!domain.ssl_enabled).then(|| html!(r#"<p class="hint">HTTPS is off for this site, so the certificate is not used yet. Turn on HTTPS in the settings above.</p>"#))
                )
            }),
            (!c.error.is_empty()).then(|| html!(r#"<p><em class="pill red">failed</em> <span translate="no">{}</span></p>"#, c.error))
        )
    });
    let cert_form = (!locked).then(|| {
        html!(
            r#"<form method="post" action="{}/certificate" class="form">
          {}
          <label>Certificate <textarea name="certificate" required rows="6" class="mono" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
          <label>Private key <textarea name="private_key" required rows="6" class="mono" spellcheck="false" autocomplete="off" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></label>
          <div class="actions"><button class="button primary" type="submit">Install certificate</button></div>
        </form>
        {}"#,
            base,
            csrf_field(rq),
            cert.as_ref().is_some_and(|c| c.installed).then(|| post_button(
                rq,
                &format!("{base}/certificate/delete"),
                "Remove my certificate",
                Btn { cls: "danger", confirm: "Remove your certificate? A site served over HTTPS gets one from Let’s Encrypt instead.", ..Btn::default() }
            ))
        )
    });
    let cert_card = html!(
        r#"<section class="card" id="certificate">
        <div class="card-head"><h2>Your own certificate</h2>{}</div>
        <p class="muted">Sites served over HTTPS get a free certificate from Let’s Encrypt by themselves. Bring your own only if you need a particular one. Paste the certificate with its intermediate certificates below it, and the private key without a password. The key is stored on the server only.</p>
        {}
        {}
      </section>"#,
        cert.as_ref().is_some_and(|c| c.installed).then(|| html!(r#"<em class="pill lime">installed</em>"#)),
        cert_state,
        cert_form
    );

    let sftp = html!(
        r#"{}{}{}{}
      <section class="card" id="protected">
        <div class="card-head"><h2>Password-protected folders</h2></div>
        <p class="muted">Visitors must sign in before they see anything in the folder. Protecting a folder again replaces its login.</p>
        {}
        {}
      </section>"#,
        wp_card,
        alias_card,
        cert_card,
        sftp,
        folder_rows,
        folder_form
    );

    let on_server = match domains::agent_status(rq.cx, &domain) {
        ("applied", _) => html!(r#"<em class="pill lime">live</em>"#),
        // The reason can name paths and commands of the server, so only admins see it.
        ("failed", Some(reason)) if user.is_admin => html!(r#"<em class="pill red">not applied</em> <span class="mono">{}</span>"#, reason),
        ("failed", _) => html!(r#"<em class="pill red">not applied</em> Often the DNS of the domain does not point to this server yet."#),
        _ => html!(r#"<em class="pill">waiting for the agent</em>"#),
    };

    // Jobs of this site the agent gave up on. The owner learns that something failed; the reason
    // (it can name paths and commands of the server) is on the admin's dashboard.
    let name = &domain.name;
    let failed: Vec<String> = crate::services::failed_jobs(&rq.cx.app.cfg)
        .into_iter()
        .filter(|j| j.is_for(name))
        .map(|j| j.kind)
        .collect();
    let failed_notice = (!failed.is_empty()).then(|| {
        html!(
            r#"<div class="notice"><div><strong>The server could not apply {} changes to this site</strong> (<span class="mono" translate="no">{}</span>). {}</div></div>"#,
            failed.len().to_string(),
            failed.join(", "),
            if user.is_admin { html!(r#"The reasons are on the <a href="/">dashboard</a>."#) } else { html!("Make the change again; if it fails once more, ask the administrator of this server.") }
        )
    });

    let body = html!(
        r#"
      {}
      {}
      <div class="split">
        <form method="post" action="{}/settings" class="card form">
          {}
          <h2>Hosting settings</h2>
          <fieldset {}>
            <label>PHP version
              <select name="php_version">{}</select>
            </label>
            <label>Largest upload
              <select name="upload_mb">{}</select>
            </label>
            <label>PHP memory limit
              <select name="php_memory_mb">{}</select>
            </label>
            <label>Longest PHP request
              <select name="php_seconds">{}</select>
            </label>
            <label class="check"><input type="checkbox" name="php_display_errors"{}> Show PHP errors to visitors (only while you are looking for a fault)</label>
            <label class="check"><input type="checkbox" name="ssl_enabled"{}> Serve over HTTPS (Let’s Encrypt)</label>
            <label class="check"><input type="checkbox" name="force_https"{}> Redirect all HTTP traffic to HTTPS</label>
            <label class="check"><input type="checkbox" name="error_pages"{}> Show my own error pages: <span class="mono" translate="no">404.html</span> and <span class="mono" translate="no">50x.html</span> from the web root</label>
            <label class="check"><input type="checkbox" name="offline"{}> Take the site offline for now: visitors get “503 Service Unavailable” until you untick this</label>
            <label>Turn away visitors from these addresses
              <textarea name="blocked_ips" rows="2" class="mono" spellcheck="false" placeholder="203.0.113.7">{}</textarea>
            </label>
            <p class="hint">One IP address or network (like 203.0.113.0/24) per line. They get “403 Forbidden” on every page of this site.</p>
            <label>Preferred name
              <select name="preferred_name">{}</select>
            </label>
            <p class="hint">Visitors who use the other of the two names are sent to the preferred one (301). More names of the site are not affected.</p>
            <label>Send visitors to another address
              <input name="redirect_to" value="{}" maxlength="500" class="mono" placeholder="https://example.org" autocapitalize="none" spellcheck="false">
            </label>
            <p class="hint">Leave empty to serve this site’s own files. With an address, every visitor is sent there (301) with the path they asked for, and the files and PHP of this site are not served.</p>
            <div class="actions"><button class="button primary" type="submit">Save settings</button></div>
          </fieldset>
        </form>
        <section class="card">
          <h2>Details</h2>
          <dl class="facts">
            <dt>On the server</dt><dd>{}</dd>
            <dt>Web root</dt><dd class="mono clip">{}</dd>
            <dt>Disk usage</dt><dd class="mono">{}</dd>
            <dt>Server IP</dt><dd class="mono">{}</dd>
            <dt>Created</dt><dd class="mono">{}</dd>
            <dt>Website</dt><dd><a class="mono" href="{}://{}/" rel="noopener noreferrer" target="_blank">{} ↗</a></dd>
          </dl>
        </section>
      </div>

      {}

      <section class="card danger-zone">
        <h2>Danger zone</h2>
        <div class="row-actions">
          {}
          {}
        </div>
      </section>"#,
        domain_head(&domain, "settings", user),
        failed_notice,
        base,
        csrf_field(rq),
        on(locked, "disabled"),
        php_options(&domain.php_version),
        mb_options(&crate::config::UPLOAD_MB, domain.upload_mb),
        mb_options(&crate::config::PHP_MEMORY_MB, domain.php_memory_mb),
        crate::config::PHP_SECONDS.iter().map(|n| html!(r#"<option value="{}"{}>{} s</option>"#, n, on(*n == domain.php_seconds, " selected"), n)).collect::<Vec<Html>>(),
        on(domain.php_display_errors, " checked"),
        on(domain.ssl_enabled, " checked"),
        on(domain.force_https, " checked"),
        on(domain.error_pages, " checked"),
        on(domain.offline, " checked"),
        domain.blocked_ips.replace(' ', "\n"),
        html!(
            r#"<option value="both"{}>Both answer</option><option value="bare"{} translate="no">{}</option><option value="www"{} translate="no">www.{}</option>"#,
            on(domain.preferred_name == "both", " selected"),
            on(domain.preferred_name == "bare", " selected"),
            domain.name,
            on(domain.preferred_name == "www", " selected"),
            domain.name
        ),
        domain.redirect_to,
        on_server,
        docroot(&rq.cx.app.cfg, &domain.name)?.display().to_string(),
        domains::disk_bytes(rq.cx, &domain).map(crate::sys::format_bytes).unwrap_or_else(|| "—".into()),
        rq.cx.app.cfg.server_ip,
        format_date(domain.created_at),
        if domain.ssl_enabled { "https" } else { "http" },
        domain.name,
        domain.name,
        sftp,
        suspend,
        delete
    );
    rq.page(&domain.name, "domains", body)
}

pub fn register(r: &mut Routes) {
    get(r, "/domains", index);
    get(r, "/domains/new", new);
    get(r, "/domains/:id/logs", |rq| {
        let (domain, access, error) = domains::logs(rq.cx, &rq.actor(), rq.id("id"))?;
        let (_, days) = domains::stats(rq.cx, &rq.actor(), domain.id)?;
        let day_rows: Vec<Html> = days
            .iter()
            .map(|d| html!(r#"<tr><td class="mono">{}</td><td class="mono">{}</td><td class="mono">{}</td><td class="mono">{}</td></tr>"#, d.day, d.visitors.to_string(), d.hits.to_string(), crate::sys::format_bytes(d.bytes)))
            .collect();
        let visitors = if days.is_empty() {
            html!(r#"<p class="empty">No visits counted yet.</p>"#)
        } else {
            html!(
                r#"<div class="table-wrap"><table>
          <thead><tr><th>Day</th><th>Visitors</th><th>Requests</th><th>Data sent</th></tr></thead>
          <tbody translate="no">
            {}
          </tbody>
        </table></div>"#,
                day_rows
            )
        };
        let block = |log: &str| if log.is_empty() { html!(r#"<p class="empty">Nothing logged yet.</p>"#) } else { html!(r#"<pre class="log" tabindex="0">{}</pre>"#, log) };
        let body = html!(
            r#"
      {}
      <section class="card" id="visitors">
        <div class="card-head"><h2>Visitors</h2></div>
        <p class="muted">The last 30 days. A visitor is one address per day; search engines and other robots count too.</p>
        {}
      </section>
      <section class="card">
        <div class="card-head"><h2>Errors</h2></div>
        <p class="muted">The newest lines are at the bottom. Updated every minute.</p>
        {}
      </section>
      <section class="card">
        <div class="card-head"><h2>Visits</h2></div>
        {}
      </section>"#,
            domain_head(&domain, "logs", rq.user()),
            visitors,
            block(&error),
            block(&access)
        );
        rq.page(&format!("Logs · {}", domain.name), "domains", body)
    });
    post(r, "/domains", |rq| {
        let domain = domains::create(rq.cx, &rq.actor(), &rq.form)?;
        rq.set_flash("ok", &format!("{} is set up. Point its DNS at {} to go live.", domain.name, rq.cx.app.cfg.server_ip))?;
        Ok(Resp::redirect(&format!("/domains/{}", domain.id)))
    });
    get(r, "/domains/:id", show);
    post(r, "/domains/:id/settings", |rq| {
        // An unticked checkbox isn't submitted at all, so spell both out for the partial update.
        let mut input = Input::new();
        input.insert("php_version".into(), json!(rq.f("php_version")));
        // Left out of the form means unchanged.
        for key in ["upload_mb", "php_memory_mb", "php_seconds", "preferred_name"] {
            if !rq.f(key).is_empty() {
                input.insert(key.into(), json!(rq.f(key)));
            }
        }
        input.insert("ssl_enabled".into(), json!(rq.f("ssl_enabled") == "on"));
        input.insert("force_https".into(), json!(rq.f("force_https") == "on"));
        input.insert("redirect_to".into(), json!(rq.f("redirect_to")));
        input.insert("php_display_errors".into(), json!(rq.f("php_display_errors") == "on"));
        input.insert("error_pages".into(), json!(rq.f("error_pages") == "on"));
        input.insert("blocked_ips".into(), json!(rq.f("blocked_ips")));
        input.insert("offline".into(), json!(rq.f("offline") == "on"));
        domains::update(rq.cx, &rq.actor(), rq.id("id"), &input)?;
        rq.set_flash("ok", "Settings saved. The config agent picks the change up within a minute.")?;
        Ok(Resp::redirect(&format!("/domains/{}", rq.id("id"))))
    });
    post(r, "/domains/:id/status", |rq| {
        let domain = domains::set_status(rq.cx, &rq.actor(), rq.id("id"), &rq.f("status"))?;
        rq.set_flash("ok", &format!("{} is now {}.", domain.name, domain.status))?;
        Ok(Resp::redirect(&format!("/domains/{}", domain.id)))
    });
    post(r, "/domains/:id/sftp", |rq| {
        let (domain, password) = domains::sftp_enable(rq.cx, &rq.actor(), rq.id("id"))?;
        let body = html!(
            r#"
    {}
    <section class="card secret-card">
      <dl class="facts">
        <dt>Host</dt><dd class="mono">{}</dd>
        <dt>Port</dt><dd class="mono">22</dd>
        <dt>User</dt><dd class="mono">{}</dd>
        <dt>Password</dt><dd><code class="secret" id="sftp-secret">{}</code> <button class="button small secondary" type="button" data-copy="sftp-secret" data-copied="Copied">Copy</button></dd>
      </dl>
      <div class="actions"><a class="button primary" href="/domains/{}">I saved it</a></div>
    </section>"#,
            page_head(
                t("SFTP password"),
                Head {
                    kicker: Some(html!(r#"<a href="/domains/{}">{}</a> / SFTP"#, domain.id, domain.name)),
                    intro: text("Copy the password now. It is not stored anywhere in the panel, so this is the only time you will see it."),
                    ..Head::default()
                }
            ),
            domain.name,
            domains::site_user(&domain.name),
            password,
            domain.id
        );
        rq.page("SFTP password", "domains", body)
    });

    post(r, "/domains/:id/wordpress", |rq| {
        let (domain, done) = apps::install_wordpress(rq.cx, &rq.actor(), rq.id("id"), &rq.form)?;
        let body = html!(
            r#"
    {}
    <section class="card secret-card">
      <dl class="facts">
        <dt>Sign in at</dt><dd class="mono" translate="no">{}/wp-admin/</dd>
        <dt>User</dt><dd class="mono" translate="no">{}</dd>
        <dt>Password</dt><dd><code class="secret" id="wp-secret">{}</code> <button class="button small secondary" type="button" data-copy="wp-secret" data-copied="Copied">Copy</button></dd>
        <dt>Database</dt><dd class="mono" translate="no">{}</dd>
      </dl>
      <div class="actions"><a class="button primary" href="/domains/{}#wordpress">I saved it</a></div>
    </section>"#,
            page_head(
                t("WordPress is being installed"),
                Head {
                    kicker: Some(html!(r#"<a href="/domains/{}">{}</a> / WordPress"#, domain.id, domain.name)),
                    intro: text("It takes about a minute. Copy the password now. It is not stored anywhere in the panel, so this is the only time you will see it."),
                    ..Head::default()
                }
            ),
            done.url,
            done.admin_user,
            done.admin_password,
            done.database,
            domain.id
        );
        rq.page("WordPress is being installed", "domains", body)
    });

    post(r, "/domains/:id/aliases", |rq| {
        let (domain, alias) = aliases::create(rq.cx, &rq.actor(), rq.id("id"), &rq.form)?;
        rq.set_flash("ok", &format!("{} shows this site as soon as the server has applied it.", alias.name))?;
        Ok(Resp::redirect(&format!("/domains/{}#aliases", domain.id)))
    });

    post(r, "/domains/:id/aliases/:aliasId/delete", |rq| {
        aliases::remove(rq.cx, &rq.actor(), rq.id("id"), rq.id("aliasId"))?;
        rq.set_flash("ok", "Name removed.")?;
        Ok(Resp::redirect(&format!("/domains/{}#aliases", rq.id("id"))))
    });

    post(r, "/domains/:id/certificate", |rq| {
        let domain = certs::install(rq.cx, &rq.actor(), rq.id("id"), &rq.form)?;
        rq.set_flash("ok", "The server checks your certificate now. Reload this page in a few seconds to see the result.")?;
        Ok(Resp::redirect(&format!("/domains/{}#certificate", domain.id)))
    });

    post(r, "/domains/:id/certificate/delete", |rq| {
        let domain = certs::remove(rq.cx, &rq.actor(), rq.id("id"))?;
        rq.set_flash("ok", "Your certificate is being removed.")?;
        Ok(Resp::redirect(&format!("/domains/{}#certificate", domain.id)))
    });

    post(r, "/domains/:id/protected", |rq| {
        let (domain, row) = protect::set(rq.cx, &rq.actor(), rq.id("id"), &rq.form)?;
        rq.set_flash("ok", &format!("The folder /{} asks for a login as soon as the server has applied it.", row.path))?;
        Ok(Resp::redirect(&format!("/domains/{}#protected", domain.id)))
    });

    post(r, "/domains/:id/protected/:dirId/delete", |rq| {
        protect::remove(rq.cx, &rq.actor(), rq.id("id"), rq.id("dirId"))?;
        rq.set_flash("ok", "The folder is open again.")?;
        Ok(Resp::redirect(&format!("/domains/{}#protected", rq.id("id"))))
    });

    post(r, "/domains/:id/sftp/keys", |rq| {
        let domain = domains::sftp_keys(rq.cx, &rq.actor(), rq.id("id"), &rq.f("keys"))?;
        rq.set_flash("ok", "SSH keys saved.")?;
        Ok(Resp::redirect(&format!("/domains/{}#sftp-keys", domain.id)))
    });

    post(r, "/domains/:id/sftp/disable", |rq| {
        let domain = domains::sftp_disable(rq.cx, &rq.actor(), rq.id("id"))?;
        rq.set_flash("ok", "SFTP is off for this site.")?;
        Ok(Resp::redirect(&format!("/domains/{}", domain.id)))
    });

    post(r, "/domains/:id/delete", |rq| {
        let domain = domains::remove(rq.cx, &rq.actor(), rq.id("id"))?;
        rq.set_flash("ok", &format!("{} was removed.", domain.name))?;
        Ok(Resp::redirect("/domains"))
    });
}
