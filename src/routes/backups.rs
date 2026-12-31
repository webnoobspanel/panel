use super::domains::{domain_head, locked};
use super::{get, post, Routes};
use crate::html;
use crate::html::Html;
use crate::http::Resp;
use crate::services::backups;
use crate::views::{post_button, Btn};

pub fn register(r: &mut Routes) {
    get(r, "/domains/:id/backups", |rq| {
        let user = rq.user();
        let (domain, days) = backups::list(rq.cx, &rq.actor(), rq.id("id"))?;
        let locked = locked(&domain, user);
        let table = if days.is_empty() {
            html!(r#"<p class="empty">No backups yet. The first one is made tonight.</p>"#)
        } else {
            let rows: Vec<Html> = days
                .iter()
                .map(|day| {
                    let restore = (!locked).then(|| {
                        let confirm = format!("Replace all files of {} with the backup of {}? Files changed since then are lost.", domain.name, day);
                        post_button(rq, &format!("/domains/{}/backups/restore", domain.id), "Restore", Btn { cls: "danger", fields: &[("day", day.as_str())], confirm: &confirm })
                    });
                    let copy = (!locked).then(|| post_button(rq, &format!("/domains/{}/backups/copy", domain.id), "Copy to site folder", Btn { cls: "secondary", fields: &[("day", day.as_str())], ..Btn::default() }));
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
        <p class="muted">The server keeps a copy of this site’s files from each of the last nights. Restoring puts the files back; databases and mail are not changed. A backup made now becomes today’s. To download a backup, copy it to the site folder: it appears in the folder <span class="mono" translate="no">backups</span> next to <span class="mono" translate="no">httpdocs</span>, where SFTP reaches it and the web does not.</p>
        {}
      </section>"#,
            domain_head(&domain, "backups", user),
            (!locked).then(|| post_button(rq, &format!("/domains/{}/backups/now", domain.id), "Back up now", Btn::default())),
            table
        );
        rq.page(&format!("Backups · {}", domain.name), "domains", body)
    });

    post(r, "/domains/:id/backups/copy", |rq| {
        let domain = backups::copy(rq.cx, &rq.actor(), rq.id("id"), &rq.f("day"))?;
        rq.set_flash("ok", "Copy requested. Within a few minutes it is in the folder backups of the site; fetch it with SFTP and delete it there afterwards.")?;
        Ok(Resp::redirect(&format!("/domains/{}/backups", domain.id)))
    });

    post(r, "/domains/:id/backups/now", |rq| {
        let domain = backups::now(rq.cx, &rq.actor(), rq.id("id"))?;
        rq.set_flash("ok", "Backup requested. It shows up here as today’s within a few minutes.")?;
        Ok(Resp::redirect(&format!("/domains/{}/backups", domain.id)))
    });

    post(r, "/domains/:id/backups/restore", |rq| {
        let domain = backups::restore(rq.cx, &rq.actor(), rq.id("id"), &rq.f("day"))?;
        rq.set_flash("ok", "Restore requested. The files are back within a minute.")?;
        Ok(Resp::redirect(&format!("/domains/{}/backups", domain.id)))
    });
}
