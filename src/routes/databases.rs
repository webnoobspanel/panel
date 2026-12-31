use super::{get, post, Routes};
use crate::error::Res;
use crate::html::{on, Html};
use crate::http::Resp;
use crate::services::backups;
use crate::services::databases::{self, prefix_for, Database};
use crate::services::domains::domains_for;
use crate::sys::format_date;
use crate::validate::Input;
use crate::views::{csrf_field, page_head, post_button, t, text, Btn, Head};
use crate::{html, Rq};
use serde_json::json;

// Credentials are rendered straight from the POST response and never stored by the panel.
fn credentials_page(rq: &Rq, title: &str, db: &Database, password: &str) -> Res<Resp> {
    let body = html!(
        r#"
    {}
    <section class="card secret-card">
      <dl class="facts">
        <dt>Host</dt><dd class="mono">localhost</dd>
        <dt>Database</dt><dd class="mono">{}</dd>
        <dt>User</dt><dd class="mono">{}</dd>
        <dt>Password</dt><dd><code class="secret" id="db-secret">{}</code> <button class="button small secondary" type="button" data-copy="db-secret" data-copied="Copied">Copy</button></dd>
      </dl>
      <div class="actions"><a class="button primary" href="/databases">I saved it</a></div>
    </section>"#,
        page_head(
            t(title),
            Head {
                kicker: Some(html!(r#"<a href="/databases">Databases</a> / {}"#, db.name)),
                intro: text("Copy the password now. It is not stored anywhere in the panel, so this is the only time you will see it."),
                ..Head::default()
            }
        ),
        db.name,
        db.db_user,
        password
    );
    rq.page(title, "databases", body)
}

pub fn register(r: &mut Routes) {
    get(r, "/databases", |rq| {
        let user = rq.user();
        let rows = databases::list(rq.cx, &rq.actor(), None)?;
        let own_domains: Vec<Html> = domains_for(rq.cx, user)?.iter().filter(|d| d.user_id == user.id).map(|d| html!(r#"<option value="{}">{}</option>"#, d.id, d.name)).collect();

        let table = if rows.is_empty() {
            html!(r#"<p class="empty">No databases yet.</p>"#)
        } else {
            let body: Vec<Html> = rows
                .iter()
                .map(|d| {
                    html!(
                        r#"<tr>
              <td class="mono strong">{}</td>
              <td class="mono">{}</td>
              {}
              <td class="mono">{}</td>
              <td class="mono nowrap">{}</td>
              <td class="mono nowrap">{}</td>
              <td class="right nowrap">
                <a class="button small secondary" href="/databases/{}/backups">Backups</a>
                {}
                {}
              </td>
            </tr>"#,
                        d.name,
                        d.db_user,
                        user.is_admin.then(|| html!(r#"<td class="mono">{}</td>"#, d.owner)),
                        d.domain.as_deref().unwrap_or("—"),
                        databases::used_bytes(rq.cx, &d.name).map(crate::sys::format_bytes).unwrap_or_else(|| "—".into()),
                        format_date(d.created_at),
                        d.id,
                        post_button(
                            rq,
                            &format!("/databases/{}/password", d.id),
                            "New password",
                            Btn { confirm: &format!("Generate a new password for {}? Apps using the old one will stop connecting.", d.db_user), ..Btn::default() }
                        ),
                        post_button(
                            rq,
                            &format!("/databases/{}/delete", d.id),
                            "Delete",
                            Btn { cls: "danger", confirm: &format!("Drop {} and all of its data? This can't be undone.", d.name), ..Btn::default() }
                        )
                    )
                })
                .collect();
            html!(
                r#"<div class="table-wrap"><table>
          <thead><tr><th>Database</th><th>User</th>{}<th>Domain</th><th>Size</th><th>Created</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {}
          </tbody>
        </table></div>"#,
                on(user.is_admin, "<th>Owner</th>"),
                body
            )
        };

        // Jobs for these databases the agent gave up on; the reason is on the admin's dashboard.
        let failed_jobs = crate::services::failed_jobs(&rq.cx.app.cfg);
        let failed: Vec<&str> = rows.iter().filter(|d| failed_jobs.iter().any(|j| j.is_for(&d.name))).map(|d| d.name.as_str()).collect();
        let failed_notice = (!failed.is_empty()).then(|| {
            html!(
                r#"<div class="notice"><div><strong>The server could not apply a change to</strong> <span class="mono" translate="no">{}</span>. {}</div></div>"#,
                failed.join(", "),
                if user.is_admin { html!(r#"The reasons are on the <a href="/">dashboard</a>."#) } else { html!("Make the change again; if it fails once more, ask the administrator of this server.") }
            )
        });

        let body = html!(
            r#"
      {}
      {}
      <section class="card">
        {}
      </section>

      <form method="post" action="/databases" class="card form">
        {}
        <h2>New database</h2>
        <div class="grid-fields">
          <label class="span-2">Name
            <span class="affix"><span class="mono">{}_</span><input name="name" required maxlength="16" class="mono" placeholder="shop" autocapitalize="none" spellcheck="false"></span>
          </label>
          <label class="span-2">Used by
            <select name="domain_id"><option value="">No specific domain</option>{}</select>
          </label>
        </div>
        <p class="hint">We generate a strong password for the database user and show it once.</p>
        <div class="actions"><button class="button primary" type="submit">Create database</button></div>
      </form>"#,
            page_head(t("Databases"), Head { intro: text("MySQL databases with one dedicated user each. Names are prefixed with your username so they never collide."), ..Head::default() }),
            failed_notice,
            table,
            csrf_field(rq),
            prefix_for(&user.username),
            own_domains
        );
        rq.page("Databases", "databases", body)
    });

    post(r, "/databases", |rq| {
        // The web form always creates for yourself; admins create for others through the API.
        let mut input = Input::new();
        input.insert("name".into(), json!(rq.f("name")));
        input.insert("domain_id".into(), json!(rq.f("domain_id")));
        let (row, password) = databases::create(rq.cx, &rq.actor(), &input)?;
        credentials_page(rq, "Database created", &row, &password)
    });

    get(r, "/databases/:id/backups", |rq| {
        let (database, days) = backups::db_list(rq.cx, &rq.actor(), rq.id("id"))?;
        let list = if days.is_empty() {
            html!(r#"<p class="empty">No backups yet. The first one is made tonight.</p>"#)
        } else {
            let rows: Vec<Html> = days
                .iter()
                .map(|day| {
                    let confirm = format!("Load the backup of {} into {}? Changes made since then are lost.", day, database.name);
                    let restore = post_button(rq, &format!("/databases/{}/backups/restore", database.id), "Restore", Btn { cls: "danger", fields: &[("day", day.as_str())], confirm: &confirm });
                    let copy = database.domain_id.is_some().then(|| post_button(rq, &format!("/databases/{}/backups/copy", database.id), "Copy to site folder", Btn { cls: "secondary", fields: &[("day", day.as_str())], ..Btn::default() }));
                    html!(r#"<tr><td class="mono strong">{}</td><td class="right">{} {}</td></tr>"#, day, copy, restore)
                })
                .collect();
            html!(
                r#"<div class="table-wrap"><table>
          <thead><tr><th>Day</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {}
          </tbody>
        </table></div>"#,
                rows
            )
        };
        let body = html!(
            r#"
      {}
      <section class="card">
        <div class="card-head"><h2>Backups</h2>{}</div>
        {}
      </section>"#,
            page_head(
                t("Backups"),
                Head {
                    kicker: Some(html!(r#"<a href="/databases">Databases</a> / {}"#, database.name)),
                    intro: text("The server keeps a dump of this database from each of the last nights. Restoring replaces the tables with those of that night."),
                    ..Head::default()
                }
            ),
            post_button(rq, &format!("/databases/{}/backups/now", database.id), "Back up now", Btn::default()),
            list
        );
        rq.page(&format!("Backups · {}", database.name), "databases", body)
    });

    post(r, "/databases/:id/backups/copy", |rq| {
        let (database, domain) = backups::db_copy(rq.cx, &rq.actor(), rq.id("id"), &rq.f("day"))?;
        rq.set_flash("ok", &format!("Copy requested. Within a few minutes it is in the folder backups of {}; fetch it with SFTP and delete it there afterwards.", domain.name))?;
        Ok(Resp::redirect(&format!("/databases/{}/backups", database.id)))
    });

    post(r, "/databases/:id/backups/now", |rq| {
        let database = backups::db_now(rq.cx, &rq.actor(), rq.id("id"))?;
        rq.set_flash("ok", "Backup requested. It shows up here as today’s within a few minutes.")?;
        Ok(Resp::redirect(&format!("/databases/{}/backups", database.id)))
    });

    post(r, "/databases/:id/backups/restore", |rq| {
        let database = backups::db_restore(rq.cx, &rq.actor(), rq.id("id"), &rq.f("day"))?;
        rq.set_flash("ok", "Restore requested. The data is back within a minute.")?;
        Ok(Resp::redirect(&format!("/databases/{}/backups", database.id)))
    });

    post(r, "/databases/:id/password", |rq| {
        let (row, password) = databases::reset_password(rq.cx, &rq.actor(), rq.id("id"))?;
        credentials_page(rq, "New password", &row, &password)
    });

    post(r, "/databases/:id/delete", |rq| {
        let row = databases::remove(rq.cx, &rq.actor(), rq.id("id"))?;
        rq.set_flash("ok", &format!("{} will be dropped.", row.name))?;
        Ok(Resp::redirect("/databases"))
    });
}
