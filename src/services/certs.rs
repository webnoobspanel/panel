// A certificate the customer brings for their site, instead of the one from
// Let's Encrypt. The panel only checks the shape; the agent checks that
// certificate and key belong together and to this site, and installs them.
use super::domains::{domain_for, writable_domain_for, Domain};
use super::{audit, Actor};
use crate::error::{invalid, Res};
use crate::provision::write_cert_job;
use crate::validate::{self as v, Input};
use crate::Cx;
use serde_json::{json, Value};

/// What the agent last reported. `installed` is false when there is only an error to show.
pub struct Status {
    pub installed: bool,
    pub names: Vec<String>,
    /// The day it runs out (YYYY-MM-DD). Nothing renews it.
    pub expires: String,
    pub issuer: String,
    pub error: String,
}

pub fn status(cx: Cx, domain: &Domain) -> Option<Status> {
    let raw = std::fs::read_to_string(cx.app.cfg.status_dir.join("certs").join(format!("{}.json", domain.name))).ok()?;
    let report: Value = serde_json::from_str(&raw).ok()?;
    let text = |key: &str, max: usize| report[key].as_str().unwrap_or_default().chars().take(max).collect::<String>();
    Some(Status {
        installed: report["state"] == "installed",
        names: report["names"].as_array().map(|a| a.iter().filter_map(|n| n.as_str()).take(100).map(String::from).collect()).unwrap_or_default(),
        expires: text("not_after", 10),
        issuer: text("issuer", 100),
        error: text("error", 500),
    })
}

/// The names the site answers to that the certificate does not cover: browsers warn on those.
pub fn uncovered(cx: Cx, domain: &Domain, status: &Status) -> Res<Vec<String>> {
    if !status.installed {
        return Ok(vec![]);
    }
    let mut names = vec![domain.name.clone()];
    names.extend(crate::db::all(cx.db, "SELECT name FROM domain_aliases WHERE domain_id = ? ORDER BY name", [domain.id], |r| r.get::<_, String>(0))?);
    let covers = |name: &str| status.names.iter().any(|c| c.eq_ignore_ascii_case(name) || c.strip_prefix("*.").is_some_and(|rest| name.split_once('.').is_some_and(|(_, tail)| tail.eq_ignore_ascii_case(rest))));
    Ok(names.iter().flat_map(|n| [n.clone(), format!("www.{n}")]).filter(|n| !covers(n)).collect())
}

pub fn serialize(s: Option<&Status>, uncovered: &[String]) -> Value {
    match s {
        Some(s) => json!({ "uncovered": uncovered, "installed": s.installed, "names": s.names, "expires": s.expires, "issuer": s.issuer, "error": (!s.error.is_empty()).then_some(&s.error) }),
        None => json!({ "uncovered": uncovered, "installed": false, "names": [], "expires": null, "issuer": null, "error": null }),
    }
}

pub fn get(cx: Cx, actor: &Actor, domain_id: i64) -> Res<(Domain, Option<Status>)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let status = status(cx, &domain);
    Ok((domain, status))
}

pub fn install(cx: Cx, actor: &Actor, domain_id: i64, input: &Input) -> Res<Domain> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let pem = |field: &str| v::s(input.get(field)).replace("\r\n", "\n").trim().to_string() + "\n";
    let (cert, key) = (pem("certificate"), pem("private_key"));
    if !cert.starts_with("-----BEGIN CERTIFICATE-----") || cert.len() > 64 << 10 {
        return invalid("Paste the certificate as PEM text: it starts with -----BEGIN CERTIFICATE-----. Put the intermediate certificates below it.");
    }
    if key.contains("ENCRYPTED") {
        return invalid("The private key is protected with a password. Remove the password first, for example with: openssl pkey -in key.pem -out plain.pem");
    }
    if !key.starts_with("-----BEGIN ") || !key.contains("PRIVATE KEY-----") || key.len() > 16 << 10 {
        return invalid("Paste the private key as PEM text: it starts with -----BEGIN PRIVATE KEY-----.");
    }
    write_cert_job(cx, &domain.name, Some((&cert, &key)))?;
    audit(cx, actor, "cert.install", Some(&domain.name))?;
    Ok(domain)
}

pub fn remove(cx: Cx, actor: &Actor, domain_id: i64) -> Res<Domain> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    write_cert_job(cx, &domain.name, None)?;
    audit(cx, actor, "cert.remove", Some(&domain.name))?;
    Ok(domain)
}
