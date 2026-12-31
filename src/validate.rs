// Allow-list validators. Every value that ends up in a generated config file,
// a filesystem path or a page passes through one of these first.

use crate::error::{invalid, Res};
use serde_json::{Map, Value};

/// Form fields and JSON bodies both arrive as this.
pub type Input = Map<String, Value>;

/// The value as text: strings as they are, numbers and booleans printed,
/// missing or null as "". Objects and arrays become text no validator accepts.
pub fn s(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(_) => "[object]".into(),
    }
}

pub fn has(input: &Input, key: &str) -> bool {
    input.contains_key(key)
}

/// Present and not an empty string or null.
pub fn filled(input: &Input, key: &str) -> bool {
    !matches!(input.get(key), None | Some(Value::Null)) && s(input.get(key)) != ""
}

/// Public SSH keys, one per line: a type, the key and at most a short comment. Nothing may stand in front
/// of the type, so no options (command=, permitopen=) get through. The agent checks the same again.
pub fn ssh_keys(text: &str) -> Res<Vec<String>> {
    let mut keys = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.split(' ').collect();
        let b64 = parts.get(1).copied().unwrap_or_default().trim_end_matches('=');
        let ok = matches!(parts.len(), 2 | 3)
            && ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"].contains(&parts[0])
            && (60..=1000).contains(&b64.len())
            && parts[1].len() - b64.len() <= 2
            && b64.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
            && parts.get(2).is_none_or(|c| (1..=64).contains(&c.len()) && c.chars().all(|c| c.is_ascii_alphanumeric() || "@._+-".contains(c)));
        if !ok {
            return invalid("Each line must be one public SSH key, such as: ssh-ed25519 AAAA… name. Never paste a private key.");
        }
        keys.push(line.to_string());
    }
    if keys.len() > 10 {
        return invalid("A site can have at most 10 SSH keys.");
    }
    Ok(keys)
}

const COMMON_PASSWORDS: [&str; 20] = [
    "password", "password1", "password123", "123456789012", "qwertyuiop", "letmein", "welcome",
    "administrator", "changeme", "iloveyou", "trustno1", "passw0rd", "qwerty123456", "webnoobs",
    "correcthorsebatterystaple", "adminadmin", "rootroot", "hosting", "plesk", "whmcs",
];

pub fn password(value: &str, username: Option<&str>) -> Res<String> {
    let len = value.chars().count();
    if len < 12 {
        return invalid("Passwords need at least 12 characters.");
    }
    if len > 256 {
        return invalid("Passwords can be at most 256 characters.");
    }
    let lower = value.to_lowercase();
    let first = value.chars().next();
    if COMMON_PASSWORDS.contains(&lower.as_str()) || value.chars().all(|c| Some(c) == first) {
        return invalid("That password is too easy to guess.");
    }
    if username.is_some_and(|u| lower.contains(&u.to_lowercase())) {
        return invalid("Passwords can't contain the username.");
    }
    Ok(value.to_string())
}

fn lower_alnum(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

pub fn username(value: &str) -> Res<String> {
    let v = value.trim().to_lowercase();
    let ok = (3..=32).contains(&v.len())
        && v.starts_with(|c: char| c.is_ascii_lowercase())
        && v.chars().all(|c| lower_alnum(c) || c == '_' || c == '-');
    if !ok {
        return invalid("Usernames are 3–32 characters: a–z, 0–9, _ and -, starting with a letter.");
    }
    Ok(v)
}

pub fn email(value: &str) -> Res<String> {
    let v = value.trim();
    let ok = v.len() <= 254
        && v.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !local.chars().any(|c| c.is_whitespace() || "@<>\"'".contains(c))
                && domain.rsplit_once('.').is_some_and(|(host, tld)| {
                    !host.is_empty()
                        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                        && tld.len() >= 2
                        && tld.chars().all(|c| c.is_ascii_alphabetic())
                })
        });
    if !ok {
        return invalid("Enter a valid email address.");
    }
    Ok(v.to_string())
}

pub fn hostname(value: &str) -> Res<String> {
    let v = value.trim().to_lowercase();
    if v.len() < 4 || v.len() > 253 {
        return invalid("Domain names are 4–253 characters.");
    }
    let labels: Vec<&str> = v.split('.').collect();
    if labels.len() < 2 {
        return invalid("Use a full domain name such as example.com.");
    }
    for label in &labels {
        let ok = (1..=63).contains(&label.len())
            && label.chars().all(|c| lower_alnum(c) || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return invalid("Domain labels use a–z, 0–9 and hyphens, and cannot start or end with a hyphen. Use punycode (xn--) for IDNs.");
        }
    }
    let tld = labels[labels.len() - 1];
    let alpha = (2..=63).contains(&tld.len()) && tld.chars().all(|c| c.is_ascii_lowercase());
    let puny = tld.strip_prefix("xn--").is_some_and(|rest| (1..=59).contains(&rest.len()));
    if !alpha && !puny {
        return invalid("That top-level domain is not valid.");
    }
    Ok(v)
}

pub fn domain_name(value: &str) -> Res<String> {
    let v = hostname(value)?;
    if v.starts_with("www.") {
        return invalid("Add the domain without \"www.\" — the www alias is created for you.");
    }
    Ok(v)
}

pub fn one_of(value: &str, allowed: &[&str], label: &str) -> Res<String> {
    if !allowed.contains(&value) {
        return invalid(format!("Choose a valid {label}."));
    }
    Ok(value.to_string())
}

pub fn int(value: &str, min: i64, max: i64, label: &str) -> Res<i64> {
    let v = value.trim();
    if v.is_empty() || v.len() > 10 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return invalid(format!("Enter a whole number for {label}."));
    }
    let n: i64 = v.parse().unwrap_or(i64::MAX);
    if n < min || n > max {
        let mut chars = label.chars();
        let capitalised: String = chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default();
        return invalid(format!("{capitalised} must be between {min} and {max}."));
    }
    Ok(n)
}

/// Accepts HTML checkbox values and JSON booleans alike.
pub fn boolean(value: Option<&Value>, label: &str) -> Res<bool> {
    match s(value).as_str() {
        "true" | "1" | "on" => Ok(true),
        "false" | "0" | "" => Ok(false),
        _ => invalid(format!("{label} must be true or false.")),
    }
}

pub fn mail_local_part(value: &str) -> Res<String> {
    let v = value.trim().to_lowercase();
    let ok = (1..=64).contains(&v.len())
        && v.chars().all(|c| lower_alnum(c) || "._-".contains(c))
        && v.starts_with(lower_alnum)
        && v.ends_with(lower_alnum)
        && !v.contains("..");
    if !ok {
        return invalid("Mailbox names use a–z, 0–9, dots, hyphens and underscores (max 64).");
    }
    Ok(v)
}

/// MySQL identifiers: kept to a strict subset so they never need quoting.
pub fn db_identifier(value: &str) -> Res<String> {
    let v = value.trim().to_lowercase();
    let ok = (2..=16).contains(&v.len())
        && v.starts_with(|c: char| c.is_ascii_lowercase())
        && v.chars().all(|c| lower_alnum(c) || c == '_');
    if !ok {
        return invalid("The database name uses 2–16 characters: a–z, 0–9 and _, starting with a letter.");
    }
    Ok(v)
}

pub fn rel_path(value: &str) -> Res<&str> {
    if value.len() > 1024 || value.contains('\0') || value.contains('\\') {
        return invalid("That path is not allowed.");
    }
    Ok(value)
}

pub fn file_name(value: &str) -> Res<String> {
    let v = value.trim();
    let ok = (1..=128).contains(&v.len())
        && v.chars().all(|c| c.is_ascii_alphanumeric() || "._ -".contains(c))
        && v != "."
        && v != ".."
        && !v.ends_with('.');
    if !ok {
        return invalid("File names use letters, numbers, spaces, dots, dashes and underscores.");
    }
    Ok(v.to_string())
}
