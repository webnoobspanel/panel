use super::{add, get, post, Routes};
use crate::crypto::{decrypt_secret, encrypt_secret, hash_password, new_recovery_codes, new_totp_secret, sha256, verify_password, verify_totp};
use crate::db;
use crate::error::{http, invalid, Res};
use crate::html::Html;
use crate::http::{url_encode, Resp};
use crate::services::{audit, tokens};
use crate::session::{self, revoke_user_sessions};
use crate::sys::{format_date, now, time_ago};
use crate::validate as v;
use crate::i18n::tr;
use crate::views::{csrf_field, page_head, post_button, t, text, Btn, Head};
use crate::{html, Rq, Stage};
use rusqlite::params;

fn password_form(rq: &Rq, forced: bool) -> Html {
    html!(
        r#"<form method="post" action="/account/password" class="card form">
    {}
    <h2>{}</h2>
    <input type="text" name="username" value="{}" autocomplete="username" hidden>
    <label>Current password <input type="password" name="current" required maxlength="256" autocomplete="current-password"></label>
    <label>New password <input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password">
      <small>At least 12 characters. A few random words work well.</small></label>
    <label>Repeat new password <input type="password" name="confirm" required minlength="12" maxlength="256" autocomplete="new-password"></label>
    <div class="actions"><button class="button primary" type="submit">Update password</button></div>
  </form>"#,
        csrf_field(rq),
        tr(if forced { "Choose your own password" } else { "Change password" }),
        rq.user().username
    )
}

fn require_password(rq: &Rq, password: &str) -> Res<()> {
    let hash: String = db::one(rq.cx.db, "SELECT password_hash FROM users WHERE id = ?", [rq.user().id], |r| r.get(0))?.unwrap_or_default();
    let password: String = password.chars().take(256).collect();
    if !verify_password(&password, &hash) {
        return invalid("Your current password was wrong.");
    }
    Ok(())
}

/// (enabled, decrypted secret if one is stored, last counter, recovery code hashes)
fn totp_state(rq: &Rq) -> Res<(bool, Option<String>, i64, Vec<String>)> {
    let (enabled, secret, counter, codes) = db::one(rq.cx.db, "SELECT totp_enabled, totp_secret, totp_last_counter, recovery_codes FROM users WHERE id = ?", [rq.user().id], |r| {
        Ok((r.get::<_, bool>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))
    })?
    .unwrap_or((false, None, 0, "[]".into()));
    let secret = secret.map(|s| decrypt_secret(&rq.cx.app.key, &s)).transpose()?;
    Ok((enabled, secret, counter, serde_json::from_str(&codes).unwrap_or_default()))
}

fn two_factor_section(rq: &Rq) -> Res<Html> {
    let (enabled, secret, _, codes) = totp_state(rq)?;
    Ok(match (enabled, secret) {
        (true, _) => html!(
            r#"<p><em class="pill lime">on</em> You'll be asked for a code from your authenticator app at every sign-in. {} recovery codes left.</p>
        <form method="post" action="/account/2fa/disable" class="form">
          {}
          <div class="grid-fields">
            <label>Current password <input type="password" name="password" required maxlength="256" autocomplete="current-password"></label>
            <label>Code from your app <input name="code" required inputmode="numeric" maxlength="6" autocomplete="one-time-code" class="mono"></label>
          </div>
          <div class="actions"><button class="button danger" type="submit">Turn off 2FA</button></div>
        </form>"#,
            codes.len(),
            csrf_field(rq)
        ),
        (false, Some(secret)) => {
            let grouped = secret.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ");
            let otpauth = format!("otpauth://totp/webnoobs:{}?secret={secret}&issuer=webnoobs&algorithm=SHA1&digits=6&period=30", url_encode(&rq.user().username));
            html!(
                r#"<ol class="steps">
          <li>Open an authenticator app (1Password, Aegis, Google Authenticator…) and add an account with this key:
            <p><code class="secret big" id="totp-secret">{}</code> <button class="button small secondary" type="button" data-copy="totp-secret" data-copied="Copied">Copy</button></p>
            <p class="hint">On a phone you can <a href="{}">open it in your app directly</a>. Time-based, 6 digits, 30 seconds.</p>
          </li>
          <li>Type the 6-digit code it shows to finish.</li>
        </ol>
        <form method="post" action="/account/2fa/confirm" class="form">
          {}
          <label>Code <input name="code" required inputmode="numeric" maxlength="6" autocomplete="one-time-code" class="mono code-input" autofocus></label>
          <div class="actions">
            <button class="button primary" type="submit">Turn on 2FA</button>
          </div>
        </form>
        {}"#,
                grouped,
                otpauth,
                csrf_field(rq),
                post_button(rq, "/account/2fa/cancel", "Cancel setup", Btn::default())
            )
        }
        (false, None) => html!(
            r#"<p><em class="pill red">off</em> Anyone with your password can sign in as you. Turning on 2FA takes a minute.</p>
        {}"#,
            post_button(rq, "/account/2fa/start", "Set up 2FA", Btn { cls: "primary", ..Btn::default() })
        ),
    })
}

fn sessions_section(rq: &Rq) -> Res<Html> {
    let rows = db::all(
        rq.cx.db,
        "SELECT rowid, id_hash, created_at, last_seen, ip, user_agent FROM sessions WHERE user_id = ? AND stage = 'full' ORDER BY last_seen DESC",
        [rq.user().id],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, String>(4)?, r.get::<_, String>(5)?)),
    )?;
    let body: Vec<Html> = rows
        .iter()
        .map(|(rowid, id_hash, created_at, last_seen, ip, agent)| {
            html!(
                r#"<tr>
              <td class="clip wide">{}</td>
              <td class="mono">{}</td>
              <td class="mono nowrap">{}</td>
              <td class="mono nowrap">{}</td>
              <td class="right">{}</td>
            </tr>"#,
                if agent.is_empty() { tr("Unknown browser") } else { agent.clone() },
                ip,
                time_ago(*created_at),
                time_ago(*last_seen),
                if *id_hash == rq.session().id_hash {
                    html!(r#"<em class="pill lime">this device</em>"#)
                } else {
                    post_button(rq, &format!("/account/sessions/{rowid}/revoke"), "Sign out", Btn { cls: "danger", ..Btn::default() })
                }
            )
        })
        .collect();
    Ok(html!(
        r#"<section class="card">
        <div class="card-head"><h2>Where you're signed in</h2>
          {}
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>Device</th><th>IP</th><th>Signed in</th><th>Last active</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {}
          </tbody>
        </table></div>
      </section>"#,
        (rows.len() > 1).then(|| post_button(rq, "/account/sessions/revoke-others", "Sign out everywhere else", Btn { cls: "danger", ..Btn::default() })),
        body
    ))
}

fn api_tokens_section(rq: &Rq) -> Res<Html> {
    let rows = tokens::list(rq.cx, &rq.actor())?;
    let table = (!rows.is_empty()).then(|| {
        let body: Vec<Html> = rows
            .iter()
            .map(|t| {
                html!(
                    r#"<tr>
            <td class="strong">{}</td>
            <td class="mono">{}…</td>
            <td class="mono clip">{}</td>
            <td class="mono nowrap">{}</td>
            <td class="mono nowrap">{}</td>
            <td class="right">{}</td>
          </tr>"#,
                    t.name,
                    t.prefix,
                    if t.allowed_ips.is_empty() { html!(r#"<span class="muted">any</span>"#) } else { html!("{}", t.allowed_ips.join(", ")) },
                    t.expires_at.map(format_date).unwrap_or_else(|| tr("never")),
                    match t.last_used_at {
                        Some(at) => html!(r#"{} <span class="muted">{}</span>"#, time_ago(at), t.last_used_ip),
                        None => html!("never"),
                    },
                    post_button(
                        rq,
                        &format!("/account/tokens/{}/revoke", t.id),
                        "Revoke",
                        Btn { cls: "danger", confirm: &format!("Revoke \"{}\"? Anything using it stops working immediately.", t.name), ..Btn::default() }
                    )
                )
            })
            .collect();
        html!(
            r#"<div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Token</th><th>Allowed IPs</th><th>Expires</th><th>Last used</th><th><span class="sr-only">Actions</span></th></tr></thead>
      <tbody>
        {}
      </tbody>
    </table></div>"#,
            body
        )
    });
    Ok(html!(
        r#"<section class="card" id="api">
    <div class="card-head"><h2>API tokens</h2><a class="more" href="/api-reference">API reference →</a></div>
    <p class="hint">For scripts and your billing system. A token can do anything your account can, except manage tokens, 2FA, passwords or sessions. Lock it to your billing server's IP if you can.</p>
    {}
    <form method="post" action="/account/tokens" class="form token-form">
      {}
      <div class="grid-fields">
        <label>Name <input name="name" required maxlength="60" placeholder="billing"></label>
        <label class="span-2">Allowed IPs <input name="allowed_ips" maxlength="900" class="mono" placeholder="203.0.113.5, 2001:db8::/48">
          <small>Empty means any address.</small></label>
        <label>Expires after (days) <input name="expires_in_days" inputmode="numeric" maxlength="4" class="mono" placeholder="never"></label>
        <label class="span-2">Your password <input type="password" name="password" required maxlength="256" autocomplete="current-password"></label>
      </div>
      <div class="actions"><button class="button primary" type="submit">Create token</button></div>
    </form>
  </section>"#,
        table,
        csrf_field(rq)
    ))
}

fn index(rq: &Rq) -> Res<Resp> {
    let user = rq.user();
    let body = html!(
        r#"
      {}
      <div class="split even">
        {}
        <section class="card" id="2fa">
          <h2>Two-factor sign-in</h2>
          {}
        </section>
      </div>
      <form method="post" action="/account/email" class="card form" id="email">
        {}
        <h2>E-mail address</h2>
        <div class="grid">
          <label>E-mail address <input type="email" name="email" required maxlength="254" value="{}" autocomplete="email"></label>
          <label>Current password <input type="password" name="password" required maxlength="256" autocomplete="current-password"></label>
        </div>
        <div class="actions"><button class="button secondary" type="submit">Save address</button></div>
      </form>
      {}
      {}"#,
        page_head(t("Account"), Head { intro: Some(html!(r#"Signed in as <span class="mono lime">{}</span> · {}"#, user.username, user.email)), ..Head::default() }),
        password_form(rq, false),
        two_factor_section(rq)?,
        csrf_field(rq),
        user.email,
        sessions_section(rq)?,
        api_tokens_section(rq)?
    );
    rq.page("Account", "account", body)
}

fn create_token(rq: &Rq) -> Res<Resp> {
    // Re-check the password: a token outlives the session that created it.
    require_password(rq, &rq.f("password"))?;
    let (row, token) = tokens::create(rq.cx, &rq.actor(), &rq.form)?;
    let body = html!(
        r#"
      {}
      <section class="card secret-card">
        <dl class="facts">
          <dt>Name</dt><dd>{}</dd>
          <dt>Token</dt><dd><code class="secret" id="api-token">{}</code> <button class="button small secondary" type="button" data-copy="api-token" data-copied="Copied">Copy</button></dd>
          <dt>Use it as</dt><dd class="mono">Authorization: Bearer {}…</dd>
        </dl>
        <div class="actions"><a class="button primary" href="/account#api">I saved it</a></div>
      </section>"#,
        page_head(
            t("API token created"),
            Head {
                kicker: Some(html!(r#"<a href="/account#api">Account</a> / API tokens"#)),
                intro: text("Copy it now. Only a hash is stored, so this is the only time you will see it. It has the same permissions as your account."),
                ..Head::default()
            }
        ),
        row.name,
        token,
        row.prefix
    );
    rq.page("API token created", "account", body)
}

fn change_password(rq: &Rq) -> Res<Resp> {
    let (cx, user) = (rq.cx, rq.user());
    let current = rq.f("current");
    require_password(rq, &current)?;
    let password = v::password(&rq.f("password"), Some(&user.username))?;
    if password != rq.f("confirm") {
        return invalid("The new passwords don’t match.");
    }
    if password == current {
        return invalid("Pick a password that is different from the current one.");
    }
    db::exec(cx.db, "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?", params![hash_password(&password), user.id])?;
    // Every other device is signed out, and this one gets a fresh session id.
    revoke_user_sessions(cx, user.id, None)?;
    let (fresh, cookie) = session::start(cx, rq.req, user.id, "full")?;
    audit(cx, &rq.actor(), "account.password_changed", None)?;
    session::set_flash(cx, &fresh, "ok", "Password updated. Every other device was signed out.")?;
    Ok(Resp::redirect("/").with("Set-Cookie", cookie))
}

fn confirm_two_factor(rq: &Rq) -> Res<Resp> {
    let (cx, user) = (rq.cx, rq.user());
    let (enabled, secret, ..) = totp_state(rq)?;
    let Some(secret) = secret.filter(|_| !enabled) else { return Ok(Resp::redirect("/account#2fa")) };
    let Some(counter) = verify_totp(&secret, rq.f("code").trim(), 0, now()) else {
        return invalid("That code didn’t match. Check the time on your phone and try the newest code.");
    };

    let codes = new_recovery_codes();
    let hashes: Vec<String> = codes.iter().map(|c| sha256(c)).collect();
    db::exec(cx.db, "UPDATE users SET totp_enabled = 1, totp_last_counter = ?, recovery_codes = ? WHERE id = ?", params![counter, serde_json::to_string(&hashes)?, user.id])?;
    revoke_user_sessions(cx, user.id, Some(&rq.session().id_hash))?;
    audit(cx, &rq.actor(), "account.2fa_enabled", None)?;

    let items: Vec<Html> = codes.iter().map(|c| html!("<li>{}</li>", c)).collect();
    let body = html!(
        r#"
      {}
      <section class="card secret-card">
        <ul class="codes mono" id="recovery-codes">{}</ul>
        <div class="actions">
          <button class="button secondary" type="button" data-copy="recovery-codes" data-copied="Copied">Copy all</button>
          <a class="button primary" href="/account">I saved them</a>
        </div>
      </section>"#,
        page_head(
            t("2FA is on."),
            Head { intro: text("Save these recovery codes somewhere safe, like a password manager. Each one works once if you lose your phone. They will not be shown again."), ..Head::default() }
        ),
        items
    );
    rq.page("2FA enabled", "account", body)
}

fn disable_two_factor(rq: &Rq) -> Res<Resp> {
    require_password(rq, &rq.f("password"))?;
    let (_, secret, last_counter, _) = totp_state(rq)?;
    let matched = secret.and_then(|s| verify_totp(&s, rq.f("code").trim(), last_counter, now()));
    if matched.is_none() {
        return invalid("That code didn’t match.");
    }
    db::exec(rq.cx.db, "UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_counter = 0, recovery_codes = '[]' WHERE id = ?", [rq.user().id])?;
    audit(rq.cx, &rq.actor(), "account.2fa_disabled", None)?;
    rq.set_flash("ok", "Two-factor sign-in is off.")?;
    Ok(Resp::redirect("/account#2fa"))
}

pub fn register(r: &mut Routes) {
    get(r, "/account", index);
    post(r, "/account/email", |rq| {
        // The address is where an admin reaches the customer: a stolen session must not move it.
        require_password(rq, &rq.f("password"))?;
        let email = v::email(&rq.f("email"))?;
        db::exec(rq.cx.db, "UPDATE users SET email = ? WHERE id = ?", params![email, rq.user().id])?;
        audit(rq.cx, &rq.actor(), "account.email", Some(&email))?;
        rq.set_flash("ok", "E-mail address saved.")?;
        Ok(Resp::redirect("/account#email"))
    });
    post(r, "/account/tokens", create_token);
    post(r, "/account/tokens/:tokenId/revoke", |rq| {
        let row = tokens::revoke(rq.cx, &rq.actor(), rq.id("tokenId"))?;
        rq.set_flash("ok", &format!("Token \"{}\" was revoked. Anything using it stops working now.", row.name))?;
        Ok(Resp::redirect("/account#api"))
    });

    // Shown instead of every other page while must_change_password is set.
    add(r, "GET", "/account/password", Stage::PasswordChange, |rq| {
        let body = html!(
            r#"
      {}
      <div class="narrow-form">{}</div>"#,
            page_head(t("New password, please."), Head { intro: text("You signed in with a temporary password. Pick your own before going any further."), ..Head::default() }),
            password_form(rq, true)
        );
        rq.page("Change password", "account", body)
    });
    add(r, "POST", "/account/password", Stage::PasswordChange, change_password);

    post(r, "/account/2fa/start", |rq| {
        if !totp_state(rq)?.0 {
            let sealed = encrypt_secret(&rq.cx.app.key, &new_totp_secret());
            db::exec(rq.cx.db, "UPDATE users SET totp_secret = ? WHERE id = ?", params![sealed, rq.user().id])?;
        }
        Ok(Resp::redirect("/account#2fa"))
    });
    post(r, "/account/2fa/cancel", |rq| {
        db::exec(rq.cx.db, "UPDATE users SET totp_secret = NULL WHERE id = ? AND totp_enabled = 0", [rq.user().id])?;
        Ok(Resp::redirect("/account#2fa"))
    });
    post(r, "/account/2fa/confirm", confirm_two_factor);
    post(r, "/account/2fa/disable", disable_two_factor);

    post(r, "/account/sessions/:rowId/revoke", |rq| {
        let sess = rq.session();
        let changed = db::exec(rq.cx.db, "DELETE FROM sessions WHERE rowid = ? AND user_id = ? AND id_hash != ?", params![rq.id("rowId"), sess.user.id, sess.id_hash])?;
        if changed == 0 {
            return http(404, "Not found.");
        }
        audit(rq.cx, &rq.actor(), "account.session_revoked", None)?;
        rq.set_flash("ok", "That device is signed out.")?;
        Ok(Resp::redirect("/account"))
    });
    post(r, "/account/sessions/revoke-others", |rq| {
        revoke_user_sessions(rq.cx, rq.user().id, Some(&rq.session().id_hash))?;
        audit(rq.cx, &rq.actor(), "account.sessions_revoked", None)?;
        rq.set_flash("ok", "Signed out everywhere else.")?;
        Ok(Resp::redirect("/account"))
    });
}
