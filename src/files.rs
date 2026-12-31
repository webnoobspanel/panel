// Confines every file-manager operation to one docroot:
//   1. the relative path is split and each segment validated (no "..", no NUL, no backslashes)
//   2. no existing ancestor may be a symlink
//   3. the real path (symlinks resolved) must also stay under the root
//   4. symlinks themselves are never opened, written through or followed

use crate::config::{MAX_EDITABLE_FILE_BYTES, MAX_UPLOAD_BYTES};
use crate::error::{http, Error, Res};
use crate::validate::{file_name, rel_path};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub struct Entry {
    pub name: String,
    /// "dir", "file" or "link"
    pub kind: &'static str,
    pub size: u64,
    pub mtime: i64,
}

pub fn segments(rel: &str) -> Res<Vec<String>> {
    let mut parts = Vec::new();
    for part in rel_path(rel)?.split('/').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." {
            return http(400, "That path is not allowed.");
        }
        match file_name(part) {
            Ok(name) if name == part => parts.push(name),
            _ => return http(400, "That path is not allowed."),
        }
    }
    Ok(parts)
}

fn not_found(what: &'static str) -> impl Fn(std::io::Error) -> Error {
    move |e| if e.kind() == ErrorKind::NotFound { Error::new(404, what) } else { e.into() }
}

pub fn resolve_inside(root: &Path, rel: &str) -> Res<PathBuf> {
    let base = std::path::absolute(root)?;
    let mut target = base.clone();
    for part in segments(rel)? {
        target.push(part);
        // Existing ancestors (and the target itself) must not be symlinks.
        match fs::symlink_metadata(&target) {
            Ok(st) if st.file_type().is_symlink() => return http(400, "Symbolic links cannot be opened from the panel."),
            _ => {}
        }
    }
    let real_base = fs::canonicalize(&base).map_err(not_found("Folder not found."))?;
    let real_target = match fs::canonicalize(&target) {
        Ok(p) => p,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            // The target does not exist yet (new file): its parent must, and must be inside.
            let parent = target.parent().unwrap_or(&base);
            fs::canonicalize(parent).map_err(not_found("Folder not found."))?.join(target.file_name().unwrap_or_default())
        }
        Err(e) => return Err(e.into()),
    };
    if !real_target.starts_with(&real_base) {
        return http(400, "That path is not allowed.");
    }
    Ok(target)
}

fn dir_builder() -> fs::DirBuilder {
    #[allow(unused_mut)]
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    // Group-writable on purpose: inside a site these bits are the ACL mask, and the site's own account
    // (PHP) gets its access through an ACL. Without ACLs the group is only the panel's own.
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o770);
    b
}

pub fn ensure_root(root: &Path) -> Res<()> {
    Ok(dir_builder().recursive(true).create(root)?)
}

fn open_options() -> fs::OpenOptions {
    #[allow(unused_mut)]
    let mut o = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW).mode(0o660); // see dir_builder
    }
    o
}

pub fn list_dir(root: &Path, rel: &str) -> Res<Vec<Entry>> {
    let dir = resolve_inside(root, rel)?;
    if !fs::metadata(&dir).map(|m| m.is_dir()).unwrap_or(false) {
        return http(404, "Folder not found.");
    }
    let mut entries = Vec::new();
    for e in fs::read_dir(&dir)? {
        let e = e?;
        let Ok(name) = e.file_name().into_string() else { continue };
        // Names the panel could not address anyway are not listed.
        if !file_name(&name).is_ok_and(|n| n == name) {
            continue;
        }
        let st = fs::symlink_metadata(e.path())?;
        let kind = if st.file_type().is_symlink() { "link" } else if st.is_dir() { "dir" } else { "file" };
        let mtime = st.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0);
        entries.push(Entry { name, kind, size: st.len(), mtime });
    }
    entries.sort_by(|a, b| (b.kind == "dir").cmp(&(a.kind == "dir")).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())).then_with(|| a.name.cmp(&b.name)));
    Ok(entries)
}

pub fn read_text(root: &Path, rel: &str) -> Res<String> {
    let file = resolve_inside(root, rel)?;
    let mut f = open_options().read(true).open(&file).map_err(not_found("File not found."))?;
    let st = f.metadata()?;
    if !st.is_file() {
        return http(400, "Only regular files can be edited.");
    }
    if st.len() > MAX_EDITABLE_FILE_BYTES {
        return http(400, "This file is too large to edit in the browser.");
    }
    let mut buf = Vec::with_capacity(st.len() as usize);
    f.read_to_end(&mut buf)?;
    if buf.contains(&0) {
        return http(400, "Binary files cannot be edited in the browser.");
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// The whole file, for a download.
/// shortcut: read into memory, so capped at the upload limit; stream it if larger downloads are wanted.
pub fn read_bytes(root: &Path, rel: &str) -> Res<Vec<u8>> {
    let file = resolve_inside(root, rel)?;
    let mut f = open_options().read(true).open(&file).map_err(not_found("File not found."))?;
    let st = f.metadata()?;
    if !st.is_file() {
        return http(400, "Only regular files can be downloaded.");
    }
    if st.len() > MAX_UPLOAD_BYTES as u64 {
        return http(400, "This file is too large to download here. Use SFTP.");
    }
    let mut buf = Vec::with_capacity(st.len() as usize);
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

pub fn write_text(root: &Path, rel: &str, contents: &str, create: bool) -> Res<()> {
    if contents.len() as u64 > MAX_EDITABLE_FILE_BYTES {
        return http(400, "That file is too large.");
    }
    write_bytes(root, rel, contents.as_bytes(), create)
}

/// create: the file must not exist yet. Otherwise it must, and is replaced.
pub fn write_bytes(root: &Path, rel: &str, contents: &[u8], create: bool) -> Res<()> {
    let file = resolve_inside(root, rel)?;
    // No truncate flag here: we only truncate after confirming the target is a regular file.
    let mut f = open_options().write(true).create_new(create).open(&file).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => Error::new(409, "A file with that name already exists."),
        ErrorKind::NotFound => Error::new(404, "File not found."),
        _ => e.into(),
    })?;
    if !f.metadata()?.is_file() {
        return http(400, "Only regular files can be edited.");
    }
    f.set_len(0)?;
    f.write_all(contents)?;
    Ok(())
}

pub fn make_dir(root: &Path, rel: &str) -> Res<()> {
    let dir = resolve_inside(root, rel)?;
    dir_builder().create(&dir).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => Error::new(409, "Something with that name already exists."),
        _ => e.into(),
    })
}

/// Gives a file or folder another name in the folder it is in.
pub fn rename(root: &Path, rel: &str, name: &str) -> Res<()> {
    let parts = segments(rel)?;
    let Some((old, parent)) = parts.split_last() else { return http(400, "The web root itself cannot be renamed.") };
    // As in remove: the folder is resolved strictly, the entry itself may be a link and is never followed.
    let dir = resolve_inside(root, &parent.join("/"))?;
    fs::symlink_metadata(dir.join(old)).map_err(not_found("File not found."))?;
    // shortcut: check then rename, so a file created in between is replaced; it is the same customer's own folder.
    if fs::symlink_metadata(dir.join(name)).is_ok() {
        return http(409, "Something with that name already exists.");
    }
    Ok(fs::rename(dir.join(old), dir.join(name))?)
}

/// Moves a file or folder into another folder of the same web root, keeping its name.
pub fn move_into(root: &Path, rel: &str, dir: &str) -> Res<()> {
    let parts = segments(rel)?;
    let Some((name, parent)) = parts.split_last() else { return http(400, "The web root itself cannot be moved.") };
    let from = resolve_inside(root, &parent.join("/"))?.join(name);
    fs::symlink_metadata(&from).map_err(not_found("File not found."))?;
    // The target is resolved strictly: an existing folder inside the root, reached through no link.
    let to_dir = resolve_inside(root, dir)?;
    if !fs::symlink_metadata(&to_dir).map_err(not_found("Folder not found."))?.is_dir() {
        return http(400, "The target is not a folder.");
    }
    if to_dir.starts_with(&from) {
        return http(400, "A folder cannot be moved into itself.");
    }
    // shortcut: check then rename, as in rename above.
    if fs::symlink_metadata(to_dir.join(name)).is_ok() {
        return http(409, "Something with that name already exists.");
    }
    Ok(fs::rename(from, to_dir.join(name))?)
}

pub fn remove(root: &Path, rel: &str) -> Res<()> {
    let parts = segments(rel)?;
    let Some((name, parent)) = parts.split_last() else { return http(400, "The web root itself cannot be deleted.") };
    // Only the folder it sits in is resolved strictly, so a symlink itself can be deleted (never followed).
    let target = resolve_inside(root, &parent.join("/"))?.join(name);
    let st = fs::symlink_metadata(&target).map_err(not_found("File not found."))?;
    if st.is_dir() && !st.file_type().is_symlink() {
        // remove_dir_all never follows symlinks inside the tree.
        fs::remove_dir_all(&target)?;
    } else {
        fs::remove_file(&target).or_else(|_| fs::remove_dir(&target))?;
    }
    Ok(())
}
