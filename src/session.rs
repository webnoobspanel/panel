// The browser holds a random 256-bit token; the database only stores its SHA-256,
// so a leaked database backup doesn't hand out live sessions.

use crate::config::{MFA_PENDING_MS, SESSION_ABSOLUTE_MS, SESSION_IDLE_MS};
use crate::crypto::{random_token, safe_equal, sha256};
use crate::db;
use crate::error::{http, Res};
use crate::http::{client_ip, cookie, is_secure, Req};
use crate::sys::now;
use crate::validate::{s, Input};
use crate::Cx;
use rusqlite::params;

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub email: String,
    pub role: String,
    pub is_admin: bool,
    pub must_change_password: bool,
    pub totp_enabled: bool,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub id_hash: String,
    /// "mfa" (password accepted, second factor pending) or "full".
    pub stage: String,
    pub csrf: String,
    pub created_at: i64,
    pub user: User,
}

impl Session {
    pub fn is_full(&self) -> bool {
        self.stage == "full"
    }
}

pub struct Flash {
    pub kind: String,
    pub message: String,
}

fn cookie_name(secure: bool) -> &'static str {
    if secure { "__Host-wn_session" } else { "wn_session" }
}

fn set_cookie(cx: Cx, req: &Req, value: &str, max_age_sec: i64) -> String {
    let secure = is_secure(&cx.app.cfg, req);
    format!("{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_sec}{}", cookie_name(secure), if secure { "; Secure" } else { "" })
}

fn token(cx: Cx, req: &Req) -> Option<String> {
    cookie(req, cookie_name(is_secure(&cx.app.cfg, req)))
}

pub fn load(cx: Cx, req: &Req) -> Res<Option<Session>> {
    let Some(token) = token(cx, req) else { return Ok(None) };
    if token.len() != 43 || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Ok(None);
    }
    let id_hash = sha256(&token);
    let row = db::one(
        cx.db,
        "SELECT s.stage, s.csrf_token, s.created_at, s.last_seen, s.user_id,
                u.username, u.email, u.role, u.disabled, u.must_change_password, u.totp_enabled
         FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?",
        [&id_hash],
        |r| {
            let role: String = r.get("role")?;
            Ok((
                r.get::<_, i64>("last_seen")?,
                r.get::<_, bool>("disabled")?,
                Session {
                    id_hash: id_hash.clone(),
                    stage: r.get("stage")?,
                    csrf: r.get("csrf_token")?,
                    created_at: r.get("created_at")?,
                    user: User {
                        id: r.get("user_id")?,
                        username: r.get("username")?,
                        email: r.get("email")?,
                        is_admin: role == "admin",
                        role,
                        must_change_password: r.get("must_change_password")?,
                        totp_enabled: r.get("totp_enabled")?,
                    },
                },
            ))
        },
    )?;
    let Some((last_seen, disabled, session)) = row else { return Ok(None) };

    let t = now();
    let ttl = if session.stage == "mfa" { MFA_PENDING_MS } else { SESSION_IDLE_MS };
    if disabled || t - last_seen > ttl || t - session.created_at > SESSION_ABSOLUTE_MS {
        db::exec(cx.db, "DELETE FROM sessions WHERE id_hash = ?", [&id_hash])?;
        return Ok(None);
    }
    // Touch at most once a minute to keep writes down.
    if t - last_seen > 60_000 {
        db::exec(cx.db, "UPDATE sessions SET last_seen = ? WHERE id_hash = ?", params![t, id_hash])?;
    }
    Ok(Some(session))
}

/// Always issues a brand-new session id (prevents session fixation).
/// Returns the new id hash and the Set-Cookie value.
pub fn start(cx: Cx, req: &Req, user_id: i64, stage: &str) -> Res<(String, String)> {
    if let Some(old) = token(cx, req) {
        db::exec(cx.db, "DELETE FROM sessions WHERE id_hash = ?", [sha256(&old)])?;
    }
    let token = random_token();
    let id_hash = sha256(&token);
    let t = now();
    let agent: String = req.header("user-agent").chars().take(200).collect();
    db::exec(
        cx.db,
        "INSERT INTO sessions (id_hash, user_id, stage, csrf_token, created_at, last_seen, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        params![id_hash, user_id, stage, random_token(), t, t, client_ip(&cx.app.cfg, req), agent],
    )?;
    Ok((id_hash, set_cookie(cx, req, &token, SESSION_ABSOLUTE_MS / 1000)))
}

/// Deletes the session and returns the Set-Cookie value that clears the cookie.
pub fn end(cx: Cx, req: &Req, session: Option<&Session>) -> Res<String> {
    if let Some(s) = session {
        db::exec(cx.db, "DELETE FROM sessions WHERE id_hash = ?", [&s.id_hash])?;
    }
    Ok(set_cookie(cx, req, "", 0))
}

pub fn revoke_user_sessions(cx: Cx, user_id: i64, except_id_hash: Option<&str>) -> Res<()> {
    db::exec(cx.db, "DELETE FROM sessions WHERE user_id = ? AND id_hash IS NOT ?", params![user_id, except_id_hash])?;
    Ok(())
}

pub fn check_csrf(session: Option<&Session>, form: &Input) -> Res<()> {
    match session {
        Some(sess) if safe_equal(s(form.get("_csrf")).as_bytes(), sess.csrf.as_bytes()) => Ok(()),
        _ => http(403, "Your form expired. Reload the page and try again."),
    }
}

// Flash messages live in the session row, not a cookie, so they can't be forged.
pub fn set_flash(cx: Cx, id_hash: &str, kind: &str, message: &str) -> Res<()> {
    let flash = serde_json::json!({ "type": kind, "message": message }).to_string();
    db::exec(cx.db, "UPDATE sessions SET flash = ? WHERE id_hash = ?", params![flash, id_hash])?;
    Ok(())
}

pub fn take_flash(cx: Cx, session: &Session) -> Res<Option<Flash>> {
    let stored: Option<String> = db::one(cx.db, "SELECT flash FROM sessions WHERE id_hash = ?", [&session.id_hash], |r| r.get(0))?.flatten();
    let Some(stored) = stored else { return Ok(None) };
    db::exec(cx.db, "UPDATE sessions SET flash = NULL WHERE id_hash = ?", [&session.id_hash])?;
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&stored) else { return Ok(None) };
    Ok(Some(Flash { kind: v["type"].as_str().unwrap_or("ok").into(), message: v["message"].as_str().unwrap_or("").into() }))
}
