use super::domains::{domain_head, locked};
use super::{get, post, Routes};
use crate::html;
use crate::html::Html;
use crate::http::Resp;
use crate::services::cron;
use crate::views::{csrf_field, post_button, Btn};

pub fn register(r: &mut Routes) {
    get(r, "/domains/:id/cron", |rq| {
        let user = rq.user();
        let (domain, jobs) = cron::list(rq.cx, &rq.actor(), rq.id("id"))?;
        let locked = locked(&domain, user);
        let base = format!("/domains/{}/cron", domain.id);

        let table = if jobs.is_empty() {
            html!(r#"<p class="empty">No scheduled tasks yet.</p>"#)
        } else {
            let rows: Vec<Html> = jobs
                .iter()
                .map(|j| {
                    let delete = (!locked).then(|| post_button(rq, &format!("{base}/{}/delete", j.id), "Delete", Btn { cls: "danger", confirm: "Delete this scheduled task?", ..Btn::default() }));
                    html!(r#"<tr><td class="mono strong">{}</td><td class="mono">{}</td><td class="right">{}</td></tr>"#, j.schedule, j.command, delete)
                })
                .collect();
            html!(
                r#"<div class="table-wrap"><table>
          <thead><tr><th>Schedule</th><th>Command</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {}
          </tbody>
        </table></div>"#,
                rows
            )
        };

        let new_form = (!locked).then(|| {
            html!(
                r#"<form method="post" action="{}" class="card form">
        {}
        <h2>New scheduled task</h2>
        <div class="grid-fields">
          <label>Schedule
            <input name="schedule" required maxlength="100" class="mono" placeholder="*/5 * * * *" spellcheck="false">
            <span class="hint">Five cron fields: minute, hour, day, month, weekday.</span>
          </label>
          <label class="span-2">Command
            <input name="command" required maxlength="500" class="mono" placeholder="php cron.php" autocapitalize="none" spellcheck="false">
            <span class="hint">Runs in the site’s httpdocs folder as the site’s own system user.</span>
          </label>
        </div>
        <div class="actions"><button class="button primary" type="submit">Create task</button></div>
      </form>"#,
                base,
                csrf_field(rq)
            )
        });

        let body = html!(
            r#"
      {}
      <section class="card">
        <div class="card-head"><h2>Scheduled tasks</h2></div>
        {}
      </section>

      {}"#,
            domain_head(&domain, "cron", user),
            table,
            new_form
        );
        rq.page(&format!("Scheduled tasks · {}", domain.name), "domains", body)
    });

    post(r, "/domains/:id/cron", |rq| {
        let (domain, _) = cron::create(rq.cx, &rq.actor(), rq.id("id"), &rq.form)?;
        rq.set_flash("ok", "Task saved. The config agent picks it up within a minute.")?;
        Ok(Resp::redirect(&format!("/domains/{}/cron", domain.id)))
    });

    post(r, "/domains/:id/cron/:jobId/delete", |rq| {
        cron::remove(rq.cx, &rq.actor(), rq.id("id"), rq.id("jobId"))?;
        rq.set_flash("ok", "Task deleted.")?;
        Ok(Resp::redirect(&format!("/domains/{}/cron", rq.id("id"))))
    });
}
