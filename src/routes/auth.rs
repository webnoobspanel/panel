use super::{add, Routes};
use crate::config::{LOGIN_LOCK_MS, LOGIN_MAX_FAILURES};
use crate::crypto::{burn_password_check, decrypt_secret, sha256, verify_password, verify_totp};
use crate::db;
use crate::error::Res;
use crate::html::Html;
use crate::http::Resp;
use crate::i18n::{self, tr};
use crate::services::{audit, audit_as};
use crate::sys::now;
use crate::views::{bare, error_page, receipt, Receipt};
use crate::{html, session, Rq, Stage};
use rusqlite::params;

const GENERIC_FAILURE: &str = "Wrong username or password, or too many attempts. Try again in a few minutes.";

fn form_error(error: &str) -> Option<Html> {
    (!error.is_empty()).then(|| html!(r#"<p class="form-error" role="alert">{}</p>"#, tr(error)))
}

fn login_page(error: &str, username: &str) -> Html {
    let zero = || "0.00".to_string();
    bare(
        "Sign in",
        html!(
            r#"<section class="wrap hero">
      <div>
        <h1>Your server. Your rules.</h1>
        <p class="intro">Websites, mail, databases and files in one panel that runs on your own box. Sign in to manage it.</p>
        <form method="post" action="/login" class="card form login-form" autocomplete="on">
          {}
          <label>Username
            <input name="username" autocomplete="username" required maxlength="32" autocapitalize="none" spellcheck="false" value="{}" autofocus>
          </label>
          <label>Password
            <input name="password" type="password" autocomplete="current-password" required maxlength="256">
          </label>
          <button class="button primary" type="submit">Sign in</button>
        </form>
        <p class="status">Five wrong tries lock the account for 15 minutes.</p>
      </div>
      {}
    </section>"#,
            form_error(error),
            username,
            receipt(Receipt {
                title: "webnoobs",
                meta: "Order #0001 · Control panel",
                label: "A receipt from webnoobs where every line item costs nothing. The first letters of the slogan spell PLESK.",
                lines: &[("Web hosting", zero()), ("Mail & databases", zero()), ("File manager", zero()), ("Per-domain license", zero()), ("Surprise price increase", zero())],
                total: ("Total", "€ 0.00"),
                slogan: true,
                thanks: "Nothing due.",
                animate: true,
            })
        ),
    )
}

fn mfa_page(rq: &Rq, error: &str) -> Html {
    let csrf = &rq.session().csrf;
    bare(
        "Two-factor check",
        html!(
            r#"<section class="wrap narrow">
      <p class="kicker mono">step 2 of 2</p>
      <h1>One more code.</h1>
      <p class="intro">Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
      <form method="post" action="/login/2fa" class="card form">
        <input type="hidden" name="_csrf" value="{}">
        {}
        <label>Code
          <input name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="11" autofocus class="mono code-input">
        </label>
        <div class="actions">
          <button class="button primary" type="submit">Verify</button>
        </div>
      </form>
      <form method="post" action="/logout" class="inline">
        <input type="hidden" name="_csrf" value="{}">
        <button class="linklike" type="submit">Cancel and sign out</button>
      </form>
    </section>"#,
            csrf,
            form_error(error),
            csrf
        ),
    )
}

fn login(rq: &Rq) -> Res<Resp> {
    let cx = rq.cx;
    let ip = rq.ip();
    let username: String = rq.f("username").trim().to_lowercase().chars().take(32).collect();
    let password: String = rq.f("password").chars().take(256).collect();
    // Every failure looks the same from outside; the audit log says which it was.
    let fail = |action: &str| -> Res<Resp> {
        audit_as(cx, None, &ip, "web", action, Some(&username))?;
        Ok(Resp::html(401, login_page(GENERIC_FAILURE, &username)))
    };

    if !cx.app.login_ip_limiter.take(&ip) {
        return fail("login.rate_limited");
    }
    let user = db::one(
        cx.db,
        "SELECT id, username, password_hash, disabled, failed_logins, locked_until, totp_enabled FROM users WHERE username = ?",
        [&username],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, bool>(3)?, r.get::<_, i64>(4)?, r.get::<_, i64>(5)?, r.get::<_, bool>(6)?)),
    )?;
    let Some((id, name, hash, disabled, failed_logins, locked_until, totp_enabled)) = user else {
        burn_password_check(&password);
        return fail("login.failed");
    };

    let t = now();
    if locked_until > t {
        burn_password_check(&password);
        return fail("login.locked");
    }
    if !verify_password(&password, &hash) || disabled {
        let failures = failed_logins + 1;
        let lock = failures >= LOGIN_MAX_FAILURES;
        db::exec(
            cx.db,
            "UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
            params![if lock { 0 } else { failures }, if lock { t + LOGIN_LOCK_MS } else { 0 }, id],
        )?;
        return fail(if lock { "login.lockout" } else { "login.failed" });
    }
    db::exec(cx.db, "UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", [id])?;

    if totp_enabled {
        let (_, cookie) = session::start(cx, rq.req, id, "mfa")?;
        return Ok(Resp::redirect("/login/2fa").with("Set-Cookie", cookie));
    }
    db::exec(cx.db, "UPDATE users SET last_login_at = ? WHERE id = ?", params![t, id])?;
    let (_, cookie) = session::start(cx, rq.req, id, "full")?;
    audit_as(cx, Some((id, &name)), &ip, "web", "login.success", None)?;
    Ok(Resp::redirect("/").with("Set-Cookie", cookie))
}

fn second_factor(rq: &Rq) -> Res<Resp> {
    let cx = rq.cx;
    let sess = rq.session();
    let actor = rq.actor();
    let code: String = rq.f("code").chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();

    if !cx.app.mfa_limiter.take(&sess.id_hash) || !cx.app.mfa_limiter.take(&format!("ip:{}", actor.ip)) {
        let cookie = session::end(cx, rq.req, Some(sess))?;
        audit(cx, &actor, "login.2fa_rate_limited", None)?;
        return Ok(Resp::html(429, error_page(None, 429, "Too many wrong codes. Sign in again.")).with("Set-Cookie", cookie));
    }

    let (secret, last_counter, recovery) = db::one(cx.db, "SELECT totp_secret, totp_last_counter, recovery_codes FROM users WHERE id = ?", [sess.user.id], |r| {
        Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?))
    })?
    .unwrap_or((None, 0, "[]".into()));
    let secret = match secret {
        Some(s) => decrypt_secret(&cx.app.key, &s)?,
        None => String::new(),
    };

    let mut ok = false;
    if let Some(counter) = verify_totp(&secret, &code, last_counter, now()) {
        db::exec(cx.db, "UPDATE users SET totp_last_counter = ? WHERE id = ?", params![counter, sess.user.id])?;
        ok = true;
    } else {
        // Recovery codes are stored as SHA-256 hashes and work once.
        let mut codes: Vec<String> = serde_json::from_str(&recovery).unwrap_or_default();
        if let Some(idx) = codes.iter().position(|c| *c == sha256(&code)) {
            codes.remove(idx);
            db::exec(cx.db, "UPDATE users SET recovery_codes = ? WHERE id = ?", params![serde_json::to_string(&codes)?, sess.user.id])?;
            audit(cx, &actor, "login.recovery_code_used", Some(&format!("{} left", codes.len())))?;
            ok = true;
        }
    }
    if !ok {
        audit(cx, &actor, "login.2fa_failed", None)?;
        return Ok(Resp::html(401, mfa_page(rq, "That code didn’t match. Codes change every 30 seconds.")));
    }

    db::exec(cx.db, "UPDATE users SET last_login_at = ? WHERE id = ?", params![now(), sess.user.id])?;
    let (_, cookie) = session::start(cx, rq.req, sess.user.id, "full")?;
    audit(cx, &actor, "login.success", Some("2fa"))?;
    Ok(Resp::redirect("/").with("Set-Cookie", cookie))
}

pub fn register(r: &mut Routes) {
    add(r, "GET", "/login", Stage::Public, |rq| {
        if rq.req.session.as_ref().is_some_and(|s| s.is_full()) {
            return Ok(Resp::redirect("/"));
        }
        Ok(Resp::html(200, login_page("", "")))
    });
    add(r, "POST", "/login", Stage::Public, login);
    // Language switch: remembers the choice in a cookie and returns to the page it was clicked on.
    add(r, "GET", "/lang", Stage::Public, |rq| {
        let cfg = &rq.cx.app.cfg;
        let Some(lang) = rq.req.query("set").as_deref().and_then(i18n::supported) else { return crate::error::http(404, "That page doesn’t exist.") };
        let secure = if crate::http::is_secure(cfg, rq.req) { "; Secure" } else { "" };
        Ok(Resp::redirect(&crate::back_path(cfg, rq.req)).with("Set-Cookie", format!("wn_lang={lang}; Path=/; Max-Age=31536000; SameSite=Lax{secure}")))
    });
    add(r, "GET", "/login/2fa", Stage::Mfa, |rq| Ok(Resp::html(200, mfa_page(rq, ""))));
    add(r, "POST", "/login/2fa", Stage::Mfa, second_factor);
    add(r, "POST", "/logout", Stage::Any, |rq| {
        audit(rq.cx, &rq.actor(), "logout", None)?;
        let cookie = session::end(rq.cx, rq.req, Some(rq.session()))?;
        Ok(Resp::redirect("/login").with("Set-Cookie", cookie))
    });
}
