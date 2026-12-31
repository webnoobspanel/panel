use super::domains::{domain_for, writable_domain_for, Domain};
use super::{audit, Actor};
use crate::error::{http, invalid, Res};
use crate::files::{self, Entry};
use crate::provision::docroot;
use crate::validate as v;
use crate::Cx;
use serde_json::Value;

/// Paths are always relative to the domain's httpdocs and normalised to "a/b/c".
pub fn clean(rel: &str) -> Res<String> {
    Ok(files::segments(rel)?.join("/"))
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

pub fn list(cx: Cx, actor: &Actor, domain_id: i64, dir: &str) -> Res<(Domain, String, Vec<Entry>)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let rel = clean(dir)?;
    let root = docroot(&cx.app.cfg, &domain.name)?;
    files::ensure_root(&root)?;
    let entries = files::list_dir(&root, &rel)?;
    Ok((domain, rel, entries))
}

pub fn read(cx: Cx, actor: &Actor, domain_id: i64, path: &str) -> Res<(Domain, String, String)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let rel = clean(path)?;
    if rel.is_empty() {
        return http(400, "Pick a file.");
    }
    let contents = files::read_text(&docroot(&cx.app.cfg, &domain.name)?, &rel)?;
    Ok((domain, rel, contents))
}

pub fn write(cx: Cx, actor: &Actor, domain_id: i64, path: &str, contents: Option<&Value>, create: bool) -> Res<(Domain, String)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let rel = clean(path)?;
    if rel.is_empty() {
        return http(400, "Pick a file.");
    }
    let Some(Value::String(contents)) = contents else { return invalid("contents must be a string.") };
    // Saving an existing file stays possible at the limit: it is how a customer repairs or empties one.
    if create {
        super::plan::check_disk(cx, domain.user_id)?;
    }
    files::write_text(&docroot(&cx.app.cfg, &domain.name)?, &rel, &contents.replace("\r\n", "\n"), create)?;
    audit(cx, actor, if create { "file.create" } else { "file.save" }, Some(&format!("{}/{rel}", domain.name)))?;
    Ok((domain, rel))
}

pub fn create_file(cx: Cx, actor: &Actor, domain_id: i64, dir: &str, name: &str) -> Res<(Domain, String)> {
    let path = join(&clean(dir)?, &v::file_name(name)?);
    write(cx, actor, domain_id, &path, Some(&Value::String(String::new())), true)
}

/// Stores an uploaded file in `dir`, replacing a file of the same name.
pub fn upload(cx: Cx, actor: &Actor, domain_id: i64, dir: &str, upload: Option<&(String, Vec<u8>)>) -> Res<(Domain, String)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let Some((name, bytes)) = upload.filter(|(name, _)| !name.is_empty()) else { return invalid("Pick a file to upload.") };
    if bytes.len() > crate::config::MAX_UPLOAD_BYTES {
        return http(413, "Request is too large.");
    }
    super::plan::check_disk(cx, domain.user_id)?;
    // Some browsers send the whole local path.
    let name = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let rel = join(&clean(dir)?, &v::file_name(name)?);
    let root = docroot(&cx.app.cfg, &domain.name)?;
    match files::write_bytes(&root, &rel, bytes, true) {
        Err(e) if e.status() == 409 => files::write_bytes(&root, &rel, bytes, false)?,
        other => other?,
    }
    audit(cx, actor, "file.upload", Some(&format!("{}/{rel}", domain.name)))?;
    Ok((domain, rel))
}

pub fn download(cx: Cx, actor: &Actor, domain_id: i64, path: &str) -> Res<(String, Vec<u8>)> {
    let domain = domain_for(cx, &actor.user, domain_id)?;
    let rel = clean(path)?;
    if rel.is_empty() {
        return http(400, "Pick a file.");
    }
    let bytes = files::read_bytes(&docroot(&cx.app.cfg, &domain.name)?, &rel)?;
    Ok((rel, bytes))
}

pub fn make_dir(cx: Cx, actor: &Actor, domain_id: i64, dir: &str, name: &str) -> Res<(Domain, String)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let rel = join(&clean(dir)?, &v::file_name(name)?);
    files::make_dir(&docroot(&cx.app.cfg, &domain.name)?, &rel)?;
    audit(cx, actor, "file.mkdir", Some(&format!("{}/{rel}", domain.name)))?;
    Ok((domain, rel))
}

pub fn rename(cx: Cx, actor: &Actor, domain_id: i64, path: &str, name: &str) -> Res<(Domain, String)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let rel = clean(path)?;
    let name = v::file_name(name)?;
    files::rename(&docroot(&cx.app.cfg, &domain.name)?, &rel, &name)?;
    let new = join(rel.rsplit_once('/').map_or("", |(dir, _)| dir), &name);
    audit(cx, actor, "file.rename", Some(&format!("{}/{rel} → {name}", domain.name)))?;
    Ok((domain, new))
}

/// A copy of a file under another name in its folder (a backup before an edit, say).
/// shortcut: files up to the upload limit only, and no folders; copy on disk if more is wanted.
pub fn copy(cx: Cx, actor: &Actor, domain_id: i64, path: &str, name: &str) -> Res<(Domain, String)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let rel = clean(path)?;
    let new = join(rel.rsplit_once('/').map_or("", |(dir, _)| dir), &v::file_name(name)?);
    super::plan::check_disk(cx, domain.user_id)?;
    let root = docroot(&cx.app.cfg, &domain.name)?;
    files::write_bytes(&root, &new, &files::read_bytes(&root, &rel)?, true)?;
    audit(cx, actor, "file.copy", Some(&format!("{}/{rel} → {new}", domain.name)))?;
    Ok((domain, new))
}

/// Asks the server to unpack an uploaded archive into the folder it lies in.
/// The agent does it as the site's own account; files that exist are kept.
pub fn extract(cx: Cx, actor: &Actor, domain_id: i64, path: &str) -> Res<(Domain, String)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let rel = clean(path)?;
    let lower = rel.to_ascii_lowercase();
    if ![".zip", ".tar.gz", ".tgz"].iter().any(|ext| lower.ends_with(ext)) {
        return invalid("Only .zip and .tar.gz archives can be unpacked.");
    }
    let file = files::resolve_inside(&docroot(&cx.app.cfg, &domain.name)?, &rel)?;
    if !std::fs::symlink_metadata(&file).is_ok_and(|m| m.is_file()) {
        return http(404, "File not found.");
    }
    super::plan::check_disk(cx, domain.user_id)?;
    crate::provision::write_extract_job(cx, &domain.name, &rel)?;
    audit(cx, actor, "file.extract", Some(&format!("{}/{rel}", domain.name)))?;
    Ok((domain, rel))
}

pub fn move_into(cx: Cx, actor: &Actor, domain_id: i64, path: &str, dir: &str) -> Res<(Domain, String)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let (rel, dir) = (clean(path)?, clean(dir)?);
    files::move_into(&docroot(&cx.app.cfg, &domain.name)?, &rel, &dir)?;
    let new = join(&dir, rel.rsplit('/').next().unwrap_or_default());
    audit(cx, actor, "file.move", Some(&format!("{}/{rel} → {new}", domain.name)))?;
    Ok((domain, new))
}

pub fn remove(cx: Cx, actor: &Actor, domain_id: i64, path: &str) -> Res<(Domain, String)> {
    let domain = writable_domain_for(cx, &actor.user, domain_id)?;
    let rel = clean(path)?;
    if rel.is_empty() {
        return http(400, "The web root itself cannot be deleted.");
    }
    files::remove(&docroot(&cx.app.cfg, &domain.name)?, &rel)?;
    audit(cx, actor, "file.delete", Some(&format!("{}/{rel}", domain.name)))?;
    Ok((domain, rel))
}
