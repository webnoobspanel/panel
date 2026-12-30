use super::{get, post, Routes};
use crate::config::{DEFAULT_PHP, PHP_VERSIONS};
use crate::db;
use crate::html::{on, Html};
use crate::http::Resp;
use crate::provision::docroot;
use crate::services::domains::{self, Domain};
use crate::session::User;
use crate::sys::format_date;
use crate::validate::Input;
use crate::i18n::tr;
use crate::views::{csrf_field, page_head, post_button, t, text, Btn, Head};
use crate::{html, Rq};
use serde_json::json;

pub fn domain_tabs(domain: &Domain, active: &str) -> Html {
    let tabs: Vec<Html> = [("", "Settings", "settings"), ("/mail", "Mail", "mail"), ("/files", "Files", "files"), ("/cron", "Scheduled tasks", "cron"), ("/backups", "Backups", "backups")]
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
    let status = if domain.suspended() { html!(r#"<em class="pill red big">suspended</em>"#) } else { html!(r#"<em class="pill lime big">active</em>"#) };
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

    let on_server = match domains::agent_status(rq.cx, &domain) {
        ("applied", _) => html!(r#"<em class="pill lime">live</em>"#),
        // The reason can name paths and commands of the server, so only admins see it.
        ("failed", Some(reason)) if user.is_admin => html!(r#"<em class="pill red">not applied</em> <span class="mono">{}</span>"#, reason),
        ("failed", _) => html!(r#"<em class="pill red">not applied</em> Often the DNS of the domain does not point to this server yet."#),
        _ => html!(r#"<em class="pill">waiting for the agent</em>"#),
    };

    let body = html!(
        r#"
      {}
      <div class="split">
        <form method="post" action="{}/settings" class="card form">
          {}
          <h2>Hosting settings</h2>
          <fieldset {}>
            <label>PHP version
              <select name="php_version">{}</select>
            </label>
            <label class="check"><input type="checkbox" name="ssl_enabled"{}> Serve over HTTPS (Let’s Encrypt)</label>
            <label class="check"><input type="checkbox" name="force_https"{}> Redirect all HTTP traffic to HTTPS</label>
            <div class="actions"><button class="button primary" type="submit">Save settings</button></div>
          </fieldset>
        </form>
        <section class="card">
          <h2>Details</h2>
          <dl class="facts">
            <dt>On the server</dt><dd>{}</dd>
            <dt>Web root</dt><dd class="mono clip">{}</dd>
            <dt>Server IP</dt><dd class="mono">{}</dd>
            <dt>Created</dt><dd class="mono">{}</dd>
            <dt>Website</dt><dd><a class="mono" href="{}://{}/" rel="noopener noreferrer" target="_blank">{} ↗</a></dd>
          </dl>
        </section>
      </div>

      <section class="card danger-zone">
        <h2>Danger zone</h2>
        <div class="row-actions">
          {}
          {}
        </div>
      </section>"#,
        domain_head(&domain, "settings", user),
        base,
        csrf_field(rq),
        on(locked, "disabled"),
        php_options(&domain.php_version),
        on(domain.ssl_enabled, " checked"),
        on(domain.force_https, " checked"),
        on_server,
        docroot(&rq.cx.app.cfg, &domain.name)?.display().to_string(),
        rq.cx.app.cfg.server_ip,
        format_date(domain.created_at),
        if domain.ssl_enabled { "https" } else { "http" },
        domain.name,
        domain.name,
        suspend,
        delete
    );
    rq.page(&domain.name, "domains", body)
}

pub fn register(r: &mut Routes) {
    get(r, "/domains", index);
    get(r, "/domains/new", new);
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
        input.insert("ssl_enabled".into(), json!(rq.f("ssl_enabled") == "on"));
        input.insert("force_https".into(), json!(rq.f("force_https") == "on"));
        domains::update(rq.cx, &rq.actor(), rq.id("id"), &input)?;
        rq.set_flash("ok", "Settings saved. The config agent picks the change up within a minute.")?;
        Ok(Resp::redirect(&format!("/domains/{}", rq.id("id"))))
    });
    post(r, "/domains/:id/status", |rq| {
        let domain = domains::set_status(rq.cx, &rq.actor(), rq.id("id"), &rq.f("status"))?;
        rq.set_flash("ok", &format!("{} is now {}.", domain.name, domain.status))?;
        Ok(Resp::redirect(&format!("/domains/{}", domain.id)))
    });
    post(r, "/domains/:id/delete", |rq| {
        let domain = domains::remove(rq.cx, &rq.actor(), rq.id("id"))?;
        rq.set_flash("ok", &format!("{} was removed.", domain.name))?;
        Ok(Resp::redirect("/domains"))
    });
}
