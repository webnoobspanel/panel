use super::{get, post, Routes};
use crate::error::Res;
use crate::html::Html;
use crate::http::Resp;
use crate::services::users;
use crate::sys::{now, time_ago};
use crate::validate::Input;
use crate::i18n::tr;
use crate::views::{csrf_field, page_head, post_button, t, text, Btn, Head};
use crate::{html, Rq};
use serde_json::json;

fn one_time_password_page(rq: &Rq, title: &str, username: &str, password: &str) -> Res<Resp> {
    let body = html!(
        r#"
    {}
    <section class="card secret-card">
      <dl class="facts">
        <dt>Username</dt><dd class="mono">{}</dd>
        <dt>Temporary password</dt><dd><code class="secret" id="tmp-secret">{}</code> <button class="button small secondary" type="button" data-copy="tmp-secret" data-copied="Copied">Copy</button></dd>
      </dl>
      <div class="actions"><a class="button primary" href="/users">Done</a></div>
    </section>"#,
        page_head(
            t(title),
            Head {
                kicker: Some(html!(r#"<a href="/users">Users</a> / {}"#, username)),
                intro: text("Send this to the user over a channel you trust. They must change it the first time they sign in, and it is not stored in plain text anywhere."),
                ..Head::default()
            }
        ),
        username,
        password
    );
    rq.page(title, "users", body)
}

fn index(rq: &Rq) -> Res<Resp> {
    let rows = users::list(rq.cx, &rq.actor())?;
    let at = now();
    let me = rq.user().id;
    let pill = |cls: &str, label: &str| html!(r#"<em class="pill {}">{}</em>"#, cls, tr(label));

    let body_rows: Vec<Html> = rows
        .iter()
        .map(|u| {
            let locked = u.locked_until > at;
            let base = format!("/users/{}", u.id);
            let actions = if u.id == me {
                html!(r#"<a class="button small secondary" href="/account">You</a>"#)
            } else {
                html!(
                    "\n                {}\n                {}\n                {}\n                {}\n                {}",
                    (u.role == "customer").then(|| html!(r#"<a class="button small secondary" href="{}/plan">Plan</a>"#, base)),
                    locked.then(|| post_button(rq, &format!("{base}/unlock"), "Unlock", Btn::default())),
                    post_button(
                        rq,
                        &format!("{base}/reset"),
                        "Reset password",
                        Btn { confirm: &format!("Generate a new temporary password for {}? They will be signed out everywhere.", u.username), ..Btn::default() }
                    ),
                    if u.disabled {
                        post_button(rq, &format!("{base}/unsuspend"), "Unsuspend", Btn::default())
                    } else {
                        post_button(
                            rq,
                            &format!("{base}/suspend"),
                            "Suspend",
                            Btn { cls: "danger", confirm: &format!("Suspend {}? They are signed out, their API tokens stop working, and all of their sites go offline.", u.username), ..Btn::default() },
                        )
                    },
                    post_button(
                        rq,
                        &format!("{base}/delete"),
                        "Delete",
                        Btn { cls: "danger", confirm: &format!("Delete {} and ALL of their domains, mailboxes and databases?", u.username), ..Btn::default() }
                    )
                )
            };
            let limit = if u.role == "customer" { format!(" / {}", u.max_domains) } else { String::new() };
            html!(
                r#"<tr>
              <td><span class="mono strong">{}</span><br><small class="muted">{}</small></td>
              <td>{}</td>
              <td class="mono">{}{}</td>
              <td>{}</td>
              <td class="mono nowrap">{}</td>
              <td>{}</td>
              <td class="right nowrap">{}
              </td>
            </tr>"#,
                u.username,
                u.email,
                if u.role == "admin" { pill("lime", "admin") } else { pill("", "customer") },
                u.domain_count.unwrap_or(0),
                limit,
                if u.totp_enabled { pill("lime", "on") } else { pill("red", "off") },
                u.last_login_at.map(time_ago).unwrap_or_else(|| tr("never")),
                if u.disabled { pill("red", "suspended") } else if locked { pill("red", "locked") } else { pill("", "active") },
                actions
            )
        })
        .collect();

    let body = html!(
        r#"
      {}
      <section class="card">
        <div class="table-wrap"><table>
          <thead><tr><th>User</th><th>Role</th><th>Domains</th><th>2FA</th><th>Last sign-in</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {}
          </tbody>
        </table></div>
      </section>

      <form method="post" action="/users" class="card form">
        {}
        <h2>New user</h2>
        <div class="grid-fields">
          <label>Username <input name="username" required maxlength="32" class="mono" autocapitalize="none" spellcheck="false"></label>
          <label>Email <input name="email" type="email" required maxlength="254"></label>
          <label>Role
            <select name="role"><option value="customer">Customer</option><option value="admin">Admin</option></select>
          </label>
          <label>Domain limit <input name="max_domains" value="5" inputmode="numeric" maxlength="4" class="mono"></label>
        </div>
        <p class="hint">We generate a temporary password and show it once. The user has to replace it at first sign-in.</p>
        <div class="actions"><button class="button primary" type="submit">Create user</button></div>
      </form>"#,
        page_head(t("Users"), Head { intro: text("Admins manage the whole server. Customers only ever see their own domains, mail and databases."), ..Head::default() }),
        body_rows,
        csrf_field(rq)
    );
    rq.page("Users", "users", body)
}

fn suspend(rq: &Rq, suspended: bool) -> Res<Resp> {
    let row = users::set_suspended(rq.cx, &rq.actor(), rq.id("id"), suspended)?;
    rq.set_flash("ok", &format!("{} is {}.", row.username, if suspended { "suspended, signed out and offline" } else { "active again" }))?;
    Ok(Resp::redirect("/users"))
}

pub fn register(r: &mut Routes) {
    get(r, "/users", index);

    post(r, "/users", |rq| {
        // The web form always issues a temporary password; the API can also set one.
        let mut input = Input::new();
        for field in ["username", "email", "role", "max_domains"] {
            input.insert(field.into(), json!(rq.f(field)));
        }
        let (row, password) = users::create(rq.cx, &rq.actor(), &input)?;
        one_time_password_page(rq, "User created", &row.username, &password.unwrap_or_default())
    });

    get(r, "/users/:id/plan", |rq| {
        let u = users::get(rq.cx, &rq.actor(), rq.id("id"))?;
        let body = html!(
            r#"
      {}
      <form method="post" action="/users/{}/plan" class="card form">
        {}
        <div class="grid-fields">
          <label>Domain limit <input name="max_domains" value="{}" required inputmode="numeric" maxlength="4" class="mono"></label>
          <label>Mailbox limit <input name="max_mailboxes" value="{}" required inputmode="numeric" maxlength="5" class="mono"></label>
          <label>Database limit <input name="max_databases" value="{}" required inputmode="numeric" maxlength="4" class="mono"></label>
          <label>Web space in MB <input name="disk_mb" value="{}" required inputmode="numeric" maxlength="8" class="mono"></label>
        </div>
        <p class="hint">Web space counts all of the customer's sites together; 0 means no limit. When it is used up the panel refuses uploads, new files and new sites. What exists already is never deleted by a lower limit.</p>
        <div class="actions"><button class="button primary" type="submit">Save plan</button> <a class="button secondary" href="/users">Cancel</a></div>
      </form>"#,
            page_head(text(&format!("Plan · {}", u.username)), Head::default()),
            u.id,
            csrf_field(rq),
            u.max_domains,
            u.max_mailboxes,
            u.max_databases,
            u.disk_mb
        );
        rq.page(&format!("Plan · {}", u.username), "users", body)
    });

    post(r, "/users/:id/plan", |rq| {
        let mut input = Input::new();
        for field in ["max_domains", "max_mailboxes", "max_databases", "disk_mb"] {
            input.insert(field.into(), json!(rq.f(field)));
        }
        let row = users::update(rq.cx, &rq.actor(), rq.id("id"), &input)?;
        rq.set_flash("ok", &format!("The plan of {} is saved.", row.username))?;
        Ok(Resp::redirect("/users"))
    });

    post(r, "/users/:id/reset", |rq| {
        let (row, password) = users::reset_password(rq.cx, &rq.actor(), rq.id("id"))?;
        one_time_password_page(rq, "Password reset", &row.username, &password)
    });

    post(r, "/users/:id/unlock", |rq| {
        let row = users::unlock(rq.cx, &rq.actor(), rq.id("id"))?;
        rq.set_flash("ok", &format!("{} is unlocked.", row.username))?;
        Ok(Resp::redirect("/users"))
    });

    post(r, "/users/:id/suspend", |rq| suspend(rq, true));
    post(r, "/users/:id/unsuspend", |rq| suspend(rq, false));

    post(r, "/users/:id/delete", |rq| {
        let row = users::remove(rq.cx, &rq.actor(), rq.id("id"))?;
        rq.set_flash("ok", &format!("{} was deleted.", row.username))?;
        Ok(Resp::redirect("/users"))
    });
}
