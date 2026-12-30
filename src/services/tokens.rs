// API tokens act as the user who created them, with exactly that user's permissions.
// Format: wn_<43 base64url chars>. Only the SHA-256 is stored; the token is shown once.

use super::{audit, audit_as, Actor};
use crate::crypto::{random_token, sha256};
use crate::db;
use crate::error::{http, invalid, Error, Res};
use crate::session::User;
use crate::sys::{iso, now};
use crate::validate::{self as v, Input};
use crate::Cx;
use rusqlite::{params, Row};
use serde_json::{json, Value};
use std::net::IpAddr;

const MAX_TOKENS: i64 = 20;

pub struct Token {
    pub id: i64,
    pub name: String,
    pub prefix: String,
    pub allowed_ips: Vec<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub last_used_ip: Option<String>,
}

fn map(r: &Row) -> rusqlite::Result<Token> {
    let ips: String = r.get("allowed_ips")?;
    Ok(Token {
        id: r.get("id")?,
        name: r.get("name")?,
        prefix: r.get("prefix")?,
        allowed_ips: serde_json::from_str(&ips).unwrap_or_default(),
        created_at: r.get("created_at")?,
        expires_at: r.get("expires_at")?,
        last_used_at: r.get("last_used_at")?,
        last_used_ip: r.get("last_used_ip")?,
    })
}

pub fn serialize(t: &Token) -> Value {
    json!({
        "id": t.id,
        "name": t.name,
        "prefix": t.prefix,
        "allowed_ips": t.allowed_ips,
        "created_at": iso(t.created_at),
        "expires_at": t.expires_at.map(iso),
        "last_used_at": t.last_used_at.map(iso),
        "last_used_ip": t.last_used_ip,
    })
}

/// "203.0.113.5, 198.51.100.0/24, 2001:db8::/32" (or a JSON array) -> validated list
pub fn parse_allowed_ips(value: Option<&Value>) -> Res<Vec<String>> {
    let items: Vec<String> = match value {
        Some(Value::Array(a)) => a.iter().map(|x| v::s(Some(x)).trim().to_string()).collect(),
        other => v::s(other).split(|c: char| c.is_whitespace() || c == ',').map(str::to_string).collect(),
    };
    let items: Vec<String> = items.into_iter().filter(|s| !s.is_empty()).collect();
    if items.len() > 20 {
        return invalid("At most 20 IP entries per token.");
    }
    items
        .iter()
        .map(|item| {
            let item = item.to_lowercase();
            match parse_range(&item) {
                Some(_) => Ok(item),
                None => invalid(format!("\"{}\" is not an IP address or CIDR range.", item.chars().take(60).collect::<String>())),
            }
        })
        .collect()
}

/// "ip" or "ip/bits" -> (address as 128 bits, mask, is_v4)
fn parse_range(entry: &str) -> Option<(u128, u128, bool)> {
    let (ip, bits) = match entry.split_once('/') {
        Some((ip, bits)) => (ip, Some(bits)),
        None => (entry, None),
    };
    let ip: IpAddr = ip.parse().ok()?;
    let (addr, width) = match ip {
        IpAddr::V4(a) => (u32::from(a) as u128, 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    };
    let bits: u32 = match bits {
        Some(b) if (1..=3).contains(&b.len()) && b.bytes().all(|c| c.is_ascii_digit()) => b.parse().ok().filter(|n| *n <= width)?,
        Some(_) => return None,
        None => width,
    };
    let mask = if bits == 0 { 0 } else { (u128::MAX << (width - bits)) & if width == 32 { u32::MAX as u128 } else { u128::MAX } };
    Some((addr, mask, width == 32))
}

fn ip_allowed(ip: &str, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let Ok(ip) = ip.parse::<IpAddr>() else { return false };
    let (addr, v4) = match ip {
        IpAddr::V4(a) => (u32::from(a) as u128, true),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(mapped) => (u32::from(mapped) as u128, true),
            None => (u128::from(a), false),
        },
    };
    allowed.iter().filter_map(|e| parse_range(e)).any(|(base, mask, base_v4)| base_v4 == v4 && addr & mask == base & mask)
}

pub fn list(cx: Cx, actor: &Actor) -> Res<Vec<Token>> {
    db::all(cx.db, "SELECT * FROM api_tokens WHERE user_id = ? ORDER BY id DESC", [actor.user.id], map)
}

/// Returns the stored row and the token itself, which is never shown again.
pub fn create(cx: Cx, actor: &Actor, input: &Input) -> Res<(Token, String)> {
    let name = v::s(input.get("name")).trim().to_string();
    if !(1..=60).contains(&name.chars().count()) || !name.chars().all(|c| c.is_ascii_alphanumeric() || "_ .-".contains(c)) {
        return invalid("Token names are 1–60 letters, numbers, spaces, dots, dashes or underscores.");
    }
    let allowed = parse_allowed_ips(input.get("allowed_ips"))?;
    let days = if v::filled(input, "expires_in_days") { Some(v::int(&v::s(input.get("expires_in_days")), 1, 3650, "expiry")?) } else { None };
    if db::count(cx.db, "SELECT COUNT(*) FROM api_tokens WHERE user_id = ?", [actor.user.id])? >= MAX_TOKENS {
        return invalid(format!("You can have at most {MAX_TOKENS} API tokens."));
    }
    let token = format!("wn_{}", random_token());
    let prefix = &token[..10];
    let t = now();
    db::exec(
        cx.db,
        "INSERT INTO api_tokens (user_id, name, token_hash, prefix, allowed_ips, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![actor.user.id, name, sha256(&token), prefix, json!(allowed).to_string(), t, days.map(|d| t + d * 86_400_000)],
    )?;
    let id = cx.db.last_insert_rowid();
    let ips = if allowed.is_empty() { String::new() } else { format!(" ips={}", allowed.join(",")) };
    audit(cx, actor, "api_token.create", Some(&format!("{name} ({prefix}…){ips}")))?;
    let row = db::one(cx.db, "SELECT * FROM api_tokens WHERE id = ?", [id], map)?.ok_or_else(|| Error::Internal("token row vanished".into()))?;
    Ok((row, token))
}

pub fn revoke(cx: Cx, actor: &Actor, id: i64) -> Res<Token> {
    let Some(row) = db::one(cx.db, "SELECT * FROM api_tokens WHERE id = ? AND user_id = ?", [id, actor.user.id], map)? else {
        return http(404, "Not found.");
    };
    db::exec(cx.db, "DELETE FROM api_tokens WHERE id = ?", [row.id])?;
    audit(cx, actor, "api_token.revoke", Some(&format!("{} ({}…)", row.name, row.prefix)))?;
    Ok(row)
}

fn valid_format(token: &str) -> bool {
    token.strip_prefix("wn_").is_some_and(|rest| rest.len() == 43 && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

/// Returns (token id, token name, user) or a 401. Same error for every failure mode.
pub fn authenticate(cx: Cx, header: &str, ip: &str) -> Res<(i64, String, User)> {
    let fail = || http(401, "Missing or invalid API token.");
    let Some(token) = header.strip_prefix("Bearer ").filter(|t| valid_format(t)) else { return fail() };
    let row = db::one(
        cx.db,
        "SELECT t.*, u.username, u.email, u.role, u.disabled FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?",
        [sha256(token)],
        |r| {
            let role: String = r.get("role")?;
            let user = User {
                id: r.get("user_id")?,
                username: r.get("username")?,
                email: r.get("email")?,
                is_admin: role == "admin",
                role,
                must_change_password: false,
                totp_enabled: false,
            };
            Ok((map(r)?, user, r.get::<_, bool>("disabled")?))
        },
    )?;
    let t = now();
    let Some((row, user, disabled)) = row else { return fail() };
    if disabled || row.expires_at.is_some_and(|e| e <= t) {
        return fail();
    }
    if !ip_allowed(ip, &row.allowed_ips) {
        audit_as(cx, Some((user.id, &user.username)), ip, "api", "api.ip_denied", Some(&format!("{} ({}…)", row.name, row.prefix)))?;
        return fail();
    }
    if row.last_used_at.is_none_or(|last| t - last > 60_000) || row.last_used_ip.as_deref() != Some(ip) {
        db::exec(cx.db, "UPDATE api_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?", params![t, ip, row.id])?;
    }
    Ok((row.id, row.name, user))
}
