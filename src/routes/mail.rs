use super::domains::{domain_head, locked};
use super::{get, post, Routes};
use crate::html::Html;
use crate::http::Resp;
use crate::services::mailboxes;
use crate::sys::format_date;
use crate::validate::Input;
use crate::views::{csrf_field, post_button, Btn};
use crate::html;
use serde_json::json;

pub fn register(r: &mut Routes) {
    get(r, "/domains/:id/mail", |rq| {
        let user = rq.user();
        let (domain, boxes) = mailboxes::list(rq.cx, &rq.actor(), rq.id("id"))?;
        let locked = locked(&domain, user);
        let base = format!("/domains/{}/mail", domain.id);

        let table = if boxes.is_empty() {
            html!(r#"<p class="empty">No mailboxes yet.</p>"#)
        } else {
            let rows: Vec<Html> = boxes
                .iter()
                .map(|b| {
                    let address = format!("{}@{}", b.local_part, domain.name);
                    let actions = (!locked).then(|| {
                        html!(
                            r#"
                <details class="pop">
                  <summary class="button small secondary">Reset password</summary>
                  <form method="post" action="{}/{}/password" class="form pop-body">
                    {}
                    <label>New password <input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password"></label>
                    <button class="button small primary" type="submit">Save</button>
                  </form>
                </details>
                {}"#,
                            base,
                            b.id,
                            csrf_field(rq),
                            post_button(rq, &format!("{base}/{}/delete", b.id), "Delete", Btn { cls: "danger", confirm: &format!("Delete {address} and all of its mail?"), ..Btn::default() })
                        )
                    });
                    html!(
                        r#"<tr>
              <td class="mono strong">{}</td>
              <td class="mono">{} MB</td>
              <td class="mono">{}</td>
              <td class="right">{}
              </td>
            </tr>"#,
                        address,
                        b.quota_mb,
                        format_date(b.created_at),
                        actions
                    )
                })
                .collect();
            html!(
                r#"<div class="table-wrap"><table>
          <thead><tr><th>Address</th><th>Quota</th><th>Created</th><th><span class="sr-only">Actions</span></th></tr></thead>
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
        <h2>New mailbox</h2>
        <div class="grid-fields">
          <label class="span-2">Address
            <span class="affix"><input name="local_part" required maxlength="64" class="mono" placeholder="hello" autocapitalize="none" spellcheck="false"><span class="mono">@{}</span></span>
          </label>
          <label>Password
            <input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password">
          </label>
          <label>Quota (MB)
            <input name="quota_mb" value="1024" inputmode="numeric" maxlength="6" class="mono">
          </label>
        </div>
        <div class="actions"><button class="button primary" type="submit">Create mailbox</button></div>
      </form>"#,
                base,
                csrf_field(rq),
                domain.name
            )
        });

        let body = html!(
            r#"
      {}
      <section class="card">
        <div class="card-head"><h2>Mailboxes</h2><span class="muted mono">IMAP/SMTP host: mail.{}</span></div>
        {}
      </section>

      {}"#,
            domain_head(&domain, "mail", user),
            domain.name,
            table,
            new_form
        );
        rq.page(&format!("Mail · {}", domain.name), "domains", body)
    });

    post(r, "/domains/:id/mail", |rq| {
        let (domain, mailbox) = mailboxes::create(rq.cx, &rq.actor(), rq.id("id"), &rq.form)?;
        rq.set_flash("ok", &format!("{}@{} is ready.", mailbox.local_part, domain.name))?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", domain.id)))
    });

    post(r, "/domains/:id/mail/:boxId/password", |rq| {
        let mut input = Input::new();
        input.insert("password".into(), json!(rq.f("password")));
        mailboxes::update(rq.cx, &rq.actor(), rq.id("id"), rq.id("boxId"), &input)?;
        rq.set_flash("ok", "Mailbox password changed.")?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", rq.id("id"))))
    });

    post(r, "/domains/:id/mail/:boxId/delete", |rq| {
        mailboxes::remove(rq.cx, &rq.actor(), rq.id("id"), rq.id("boxId"))?;
        rq.set_flash("ok", "Mailbox deleted.")?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", rq.id("id"))))
    });
}
