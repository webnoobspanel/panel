use super::domains::{domain_head, locked};
use super::{get, post, Routes};
use crate::html::Html;
use crate::http::Resp;
use crate::services::{domains, forwards, mailboxes};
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
                    let used = mailboxes::used_bytes(rq.cx, &address);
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
                <details class="pop">
                  <summary class="button small secondary">Quota</summary>
                  <form method="post" action="{}/{}/quota" class="form pop-body">
                    {}
                    <label>Quota (MB) <input name="quota_mb" value="{}" required inputmode="numeric" maxlength="6" class="mono"></label>
                    <button class="button small primary" type="submit">Save</button>
                  </form>
                </details>
                <details class="pop">
                  <summary class="button small secondary">Automatic reply{}</summary>
                  <form method="post" action="{}/{}/autoreply" class="form pop-body">
                    {}
                    <label>Subject <input name="subject" maxlength="100" value="{}"></label>
                    <label>Reply <textarea name="text" rows="5" maxlength="2000">{}</textarea></label>
                    <p class="hint">Each sender gets it at most once a day; mailing lists get none. Empty the reply to turn it off.</p>
                    <button class="button small primary" type="submit">Save</button>
                  </form>
                </details>
                {}"#,
                            base,
                            b.id,
                            csrf_field(rq),
                            base,
                            b.id,
                            csrf_field(rq),
                            b.quota_mb,
                            (!b.autoreply_text.is_empty()).then(|| html!(r#" <em class="pill lime">on</em>"#)),
                            base,
                            b.id,
                            csrf_field(rq),
                            b.autoreply_subject,
                            b.autoreply_text,
                            post_button(rq, &format!("{base}/{}/delete", b.id), "Delete", Btn { cls: "danger", confirm: &format!("Delete {address} and all of its mail?"), ..Btn::default() })
                        )
                    });
                    html!(
                        r#"<tr>
              <td class="mono strong">{}</td>
              <td class="mono">{}{}</td>
              <td class="mono">{} MB</td>
              <td class="mono">{}</td>
              <td class="right">{}
              </td>
            </tr>"#,
                        address,
                        used.map(crate::sys::format_bytes).unwrap_or_else(|| "—".into()),
                        // Mail bounces once the mailbox is full; say so before it is.
                        used.is_some_and(|u| u >= b.quota_mb as u64 * 1024 * 1024 / 10 * 9).then(|| html!(r#" <em class="pill red">almost full</em>"#)),
                        b.quota_mb,
                        format_date(b.created_at),
                        actions
                    )
                })
                .collect();
            html!(
                r#"<div class="table-wrap"><table>
          <thead><tr><th>Address</th><th>Used</th><th>Quota</th><th>Created</th><th><span class="sr-only">Actions</span></th></tr></thead>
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

        let (_, list) = forwards::list(rq.cx, &rq.actor(), domain.id)?;
        let forward_rows: Vec<Html> = list
            .iter()
            .map(|f| {
                let delete = (!locked).then(|| post_button(rq, &format!("/domains/{}/forwards/{}/delete", domain.id, f.id), "Delete", Btn { cls: "danger", confirm: "Delete this forward?", ..Btn::default() }));
                html!(r#"<div class="line"><span class="mono">{}@{} → {}</span><i class="lead"></i><span>{}</span></div>"#, f.local_part, domain.name, f.destination, delete)
            })
            .collect();
        let forward_form = (!locked).then(|| {
            html!(
                r#"<form method="post" action="/domains/{}/forwards" class="form">
          {}
          <div class="grid-fields">
            <label class="span-2">Address
              <span class="affix"><input name="local_part" required maxlength="64" class="mono" placeholder="info" autocapitalize="none" spellcheck="false"><span class="mono">@{}</span></span>
            </label>
            <label class="span-2">Forward to
              <input type="email" name="destination" required maxlength="254" class="mono" placeholder="you@example.org" autocapitalize="none" spellcheck="false">
            </label>
          </div>
          <div class="actions"><button class="button primary" type="submit">Add forward</button></div>
        </form>"#,
                domain.id,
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

      {}

      <section class="card">
        <div class="card-head"><h2>Forwards</h2></div>
        <p class="muted">Pass mail for an address on to another one. If the address is also a mailbox, the mailbox keeps a copy. Use <code>*</code> as the address to catch everything that has no mailbox or forward of its own.</p>
        {}
        {}
      </section>

      <section class="card">
        <div class="card-head"><h2>DNS records for mail</h2></div>
        <p class="muted">Add these at your DNS provider so mail arrives and your outgoing mail is not treated as spam.</p>
        <div class="table-wrap"><table>
          <thead><tr><th>Type</th><th>Name</th><th>Value</th></tr></thead>
          <tbody translate="no">
            <tr><td class="mono">A</td><td class="mono">mail</td><td class="mono">{}</td></tr>
            <tr><td class="mono">MX</td><td class="mono">@</td><td class="mono">10 mail.{}.</td></tr>
            <tr><td class="mono">TXT</td><td class="mono">@</td><td class="mono">v=spf1 mx a -all</td></tr>
            <tr><td class="mono">TXT</td><td class="mono">wn._domainkey</td><td class="mono clip">{}</td></tr>
          </tbody>
        </table></div>
      </section>"#,
            domain_head(&domain, "mail", user),
            domain.name,
            table,
            new_form,
            forward_rows,
            forward_form,
            rq.cx.app.cfg.server_ip,
            domain.name,
            match domains::dkim_record(rq.cx, &domain) {
                Some(record) => html!("{}", record),
                None => html!("Appears here a minute after the first mailbox was created."),
            }
        );
        rq.page(&format!("Mail · {}", domain.name), "domains", body)
    });

    post(r, "/domains/:id/mail", |rq| {
        let (domain, mailbox) = mailboxes::create(rq.cx, &rq.actor(), rq.id("id"), &rq.form)?;
        rq.set_flash("ok", &format!("{}@{} is ready.", mailbox.local_part, domain.name))?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", domain.id)))
    });

    post(r, "/domains/:id/forwards", |rq| {
        let (domain, forward) = forwards::create(rq.cx, &rq.actor(), rq.id("id"), &rq.form)?;
        rq.set_flash("ok", &format!("Mail for {}@{} is now forwarded.", forward.local_part, domain.name))?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", domain.id)))
    });

    post(r, "/domains/:id/forwards/:forwardId/delete", |rq| {
        forwards::remove(rq.cx, &rq.actor(), rq.id("id"), rq.id("forwardId"))?;
        rq.set_flash("ok", "Forward deleted.")?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", rq.id("id"))))
    });

    post(r, "/domains/:id/mail/:boxId/password", |rq| {
        let mut input = Input::new();
        input.insert("password".into(), json!(rq.f("password")));
        mailboxes::update(rq.cx, &rq.actor(), rq.id("id"), rq.id("boxId"), &input)?;
        rq.set_flash("ok", "Mailbox password changed.")?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", rq.id("id"))))
    });

    post(r, "/domains/:id/mail/:boxId/quota", |rq| {
        let mut input = Input::new();
        input.insert("quota_mb".into(), json!(rq.f("quota_mb")));
        mailboxes::update(rq.cx, &rq.actor(), rq.id("id"), rq.id("boxId"), &input)?;
        rq.set_flash("ok", "Mailbox quota changed.")?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", rq.id("id"))))
    });

    post(r, "/domains/:id/mail/:boxId/autoreply", |rq| {
        let (_, mailbox) = mailboxes::set_autoreply(rq.cx, &rq.actor(), rq.id("id"), rq.id("boxId"), &rq.form)?;
        rq.set_flash("ok", if mailbox.autoreply_text.is_empty() { "The automatic reply is off." } else { "The automatic reply is on." })?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", rq.id("id"))))
    });

    post(r, "/domains/:id/mail/:boxId/delete", |rq| {
        mailboxes::remove(rq.cx, &rq.actor(), rq.id("id"), rq.id("boxId"))?;
        rq.set_flash("ok", "Mailbox deleted.")?;
        Ok(Resp::redirect(&format!("/domains/{}/mail", rq.id("id"))))
    });
}
