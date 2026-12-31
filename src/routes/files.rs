use super::domains::{domain_head, locked};
use super::{get, post, Routes};
use crate::html::{on, Html};
use crate::http::{url_encode, Resp};
use crate::services::domains::Domain;
use crate::services::files;
use crate::sys::{format_bytes, format_date};
use crate::views::{csrf_field, post_button, Btn};
use crate::html;
use serde_json::json;

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

fn parent_of(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(parent, _)| parent).unwrap_or("")
}

fn list_url(domain_id: i64, dir: &str) -> String {
    if dir.is_empty() { format!("/domains/{domain_id}/files") } else { format!("/domains/{domain_id}/files?path={}", url_encode(dir)) }
}

fn edit_url(domain_id: i64, rel: &str) -> String {
    format!("/domains/{domain_id}/files/edit?path={}", url_encode(rel))
}

fn breadcrumbs(domain: &Domain, dir: &str) -> Html {
    let parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    let crumbs: Vec<Html> = (0..parts.len()).map(|i| html!(r#"<span>/</span><a href="{}">{}</a>"#, list_url(domain.id, &parts[..=i].join("/")), parts[i])).collect();
    html!(
        r#"<nav class="crumbs mono" aria-label="Folder path">
    <a href="{}">httpdocs</a>
    {}
  </nav>"#,
        list_url(domain.id, ""),
        crumbs
    )
}

pub fn register(r: &mut Routes) {
    get(r, "/domains/:id/files", |rq| {
        let user = rq.user();
        let (domain, dir, entries) = files::list(rq.cx, &rq.actor(), rq.id("id"), &rq.req.query("path").unwrap_or_default())?;
        let locked = locked(&domain, user);
        let base = format!("/domains/{}/files", domain.id);

        let up = (!dir.is_empty()).then(|| html!(r#"<tr><td colspan="4"><a class="mono" href="{}">↰ ..</a></td></tr>"#, list_url(domain.id, parent_of(&dir))));
        let rows: Vec<Html> = entries
            .iter()
            .map(|e| {
                let rel = join(&dir, &e.name);
                let link = match e.kind {
                    "dir" => html!(r#"<a class="mono strong" href="{}">{}/</a>"#, list_url(domain.id, &rel), e.name),
                    "file" => html!(r#"<a class="mono" href="{}">{}</a>"#, edit_url(domain.id, &rel), e.name),
                    _ => html!(r#"<span class="mono muted" title="Symbolic links can't be opened from the panel">{} → link</span>"#, e.name),
                };
                let confirm = if e.kind == "dir" { format!("Delete the folder {rel} and everything in it?") } else { format!("Delete {rel}?") };
                html!(
                    r#"<tr>
                <td>{}</td>
                <td class="mono">{}</td>
                <td class="mono nowrap">{}</td>
                <td class="right nowrap">{} {}</td>
              </tr>"#,
                    link,
                    if e.kind == "file" { format_bytes(e.size) } else { "—".into() },
                    format_date(e.mtime),
                    (e.kind == "file").then(|| html!(r#"<a class="button small secondary" href="{}/download?path={}">Download</a>"#, base, url_encode(&rel))),
                    (!locked).then(|| post_button(rq, &format!("{base}/delete"), "Delete", Btn { cls: "danger", fields: &[("path", &rel)], confirm: &confirm }))
                )
            })
            .collect();
        let options: Vec<Html> = entries.iter().map(|e| html!(r#"<option value="{}">{}</option>"#, join(&dir, &e.name), e.name)).collect();
        // Only files can be copied.
        let file_options: Vec<Html> = entries.iter().filter(|e| e.kind == "file").map(|e| html!(r#"<option value="{}">{}</option>"#, join(&dir, &e.name), e.name)).collect();
        let archives: Vec<Html> = entries
            .iter()
            .filter(|e| [".zip", ".tar.gz", ".tgz"].iter().any(|ext| e.name.to_ascii_lowercase().ends_with(ext)))
            .map(|e| html!(r#"<option value="{}">{}</option>"#, join(&dir, &e.name), e.name))
            .collect();
        let empty = on(entries.is_empty() && dir.is_empty(), r#"<tr><td colspan="4" class="empty">This folder is empty.</td></tr>"#);

        let forms = (!locked).then(|| {
            html!(
                r#"<form method="post" action="{}/upload" enctype="multipart/form-data" class="card form">
        {}
        <input type="hidden" name="dir" value="{}">
        <h2>Upload a file</h2>
        <label>File <input type="file" name="file" required></label>
        <p class="hint">Up to 32 MB. A file with the same name is replaced. For more or larger files, use SFTP.</p>
        <div class="actions"><button class="button primary" type="submit">Upload</button></div>
      </form>
      <div class="split even">
        <form method="post" action="{}/new" class="card form">
          {}
          <input type="hidden" name="dir" value="{}">
          <h2>New file</h2>
          <label>File name <input name="name" required maxlength="128" class="mono" placeholder="index.php" spellcheck="false"></label>
          <div class="actions"><button class="button primary" type="submit">Create and edit</button></div>
        </form>
        <form method="post" action="{}/mkdir" class="card form">
          {}
          <input type="hidden" name="dir" value="{}">
          <h2>New folder</h2>
          <label>Folder name <input name="name" required maxlength="128" class="mono" placeholder="assets" spellcheck="false"></label>
          <div class="actions"><button class="button secondary" type="submit">Create folder</button></div>
        </form>
      </div>
      {}"#,
                base,
                csrf_field(rq),
                dir,
                base,
                csrf_field(rq),
                dir,
                base,
                csrf_field(rq),
                dir,
                (!entries.is_empty()).then(|| html!(
                    r#"<div class="split even"><form method="post" action="{}/rename" class="card form">
        {}
        <h2>Rename</h2>
        <div class="grid">
          <label>File or folder <select name="path" class="mono">{}</select></label>
          <label>New name <input name="name" required maxlength="128" class="mono" spellcheck="false"></label>
        </div>
        <div class="actions"><button class="button secondary" type="submit">Rename</button></div>
      </form>
      {}
      {}
      <form method="post" action="{}/move" class="card form">
        {}
        <h2>Move</h2>
        <div class="grid">
          <label>File or folder <select name="path" class="mono">{}</select></label>
          <label>Into the folder <input name="dir" maxlength="500" class="mono" spellcheck="false" placeholder="assets/images">
            <small>From the web root; leave empty for the web root itself. The folder must exist.</small></label>
        </div>
        <div class="actions"><button class="button secondary" type="submit">Move</button></div>
      </form></div>"#,
                    base,
                    csrf_field(rq),
                    options.clone(),
                    (!file_options.is_empty()).then(|| html!(
                        r#"<form method="post" action="{}/copy" class="card form">
        {}
        <h2>Copy a file</h2>
        <div class="grid">
          <label>File <select name="path" class="mono">{}</select></label>
          <label>Name of the copy <input name="name" required maxlength="255" class="mono" spellcheck="false">
            <small>The copy lands in the same folder.</small></label>
        </div>
        <div class="actions"><button class="button secondary" type="submit">Copy</button></div>
      </form>"#,
                        base,
                        csrf_field(rq),
                        file_options
                    )),
                    (!archives.is_empty()).then(|| html!(
                        r#"<form method="post" action="{}/extract" class="card form">
        {}
        <h2>Unpack an archive</h2>
        <div class="grid">
          <label>Archive (.zip, .tar.gz) <select name="path" class="mono">{}</select>
            <small>Unpacked into this folder within a few seconds. Files that already exist are kept.</small></label>
        </div>
        <div class="actions"><button class="button secondary" type="submit">Unpack</button></div>
      </form>"#,
                        base,
                        csrf_field(rq),
                        archives
                    )),
                    base,
                    csrf_field(rq),
                    options
                ))
            )
        });

        // An archive the agent gave up on: say so where the customer asked for it.
        let unpack_failed = crate::services::failed_jobs(&rq.cx.app.cfg).iter().any(|j| j.kind == "extract" && j.is_for(&domain.name)).then(|| {
            html!(r#"<div class="notice"><div><strong>The server could not unpack an archive.</strong> It may be damaged, too large, or the plan’s web space is used up. Unpack it on your computer and upload the files with SFTP.</div></div>"#)
        });
        let body = html!(
            r#"
      {}
      {}
      <section class="card">
        <div class="card-head">{}</div>
        <div class="table-wrap"><table>
          <thead><tr><th>Name</th><th>Size</th><th>Modified</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {}
            {}
            {}
          </tbody>
        </table></div>
      </section>

      {}"#,
            domain_head(&domain, "files", user),
            unpack_failed,
            breadcrumbs(&domain, &dir),
            up,
            rows,
            empty,
            forms
        );
        rq.page(&format!("Files · {}", domain.name), "domains", body)
    });

    get(r, "/domains/:id/files/edit", |rq| {
        let user = rq.user();
        let (domain, rel, contents) = files::read(rq.cx, &rq.actor(), rq.id("id"), &rq.req.query("path").unwrap_or_default())?;
        let locked = locked(&domain, user);
        // The newline after <textarea> is swallowed by the HTML parser, so a file
        // that starts with a blank line keeps it.
        let body = html!(
            r#"
      {}
      <form method="post" action="/domains/{}/files/save" class="card form editor">
        {}
        <input type="hidden" name="path" value="{}">
        <div class="card-head">{}</div>
        <label class="sr-only" for="contents">File contents</label>
        <textarea id="contents" name="contents" spellcheck="false" class="mono" wrap="off" {}>
{}</textarea>
        <div class="actions">
          {}
          <a class="button secondary" href="{}">Back to folder</a>
        </div>
      </form>"#,
            domain_head(&domain, "files", user),
            domain.id,
            csrf_field(rq),
            rel,
            breadcrumbs(&domain, &rel),
            on(locked, "readonly"),
            contents,
            on(!locked, r#"<button class="button primary" type="submit">Save file</button>"#),
            list_url(domain.id, parent_of(&rel))
        );
        rq.page(&format!("{rel} · {}", domain.name), "domains", body)
    });

    get(r, "/domains/:id/files/download", |rq| {
        let (rel, bytes) = files::download(rq.cx, &rq.actor(), rq.id("id"), &rq.req.query("path").unwrap_or_default())?;
        // File names the panel accepts hold nothing that needs escaping here; anything else becomes "_".
        let name: String = rel.rsplit('/').next().unwrap_or("file").chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
        let mut resp = Resp::new(200, "application/octet-stream", bytes);
        resp.headers.push(("Content-Disposition".into(), format!("attachment; filename=\"{name}\"")));
        Ok(resp)
    });

    post(r, "/domains/:id/files/upload", |rq| {
        let (domain, rel) = files::upload(rq.cx, &rq.actor(), rq.id("id"), &rq.f("dir"), rq.upload.as_ref())?;
        rq.set_flash("ok", &format!("{} uploaded.", rel))?;
        Ok(Resp::redirect(&list_url(domain.id, parent_of(&rel))))
    });

    post(r, "/domains/:id/files/save", |rq| {
        let (domain, rel) = files::write(rq.cx, &rq.actor(), rq.id("id"), &rq.f("path"), Some(&json!(rq.f("contents"))), false)?;
        rq.set_flash("ok", &format!("Saved {rel}."))?;
        Ok(Resp::redirect(&edit_url(domain.id, &rel)))
    });

    post(r, "/domains/:id/files/new", |rq| {
        let (domain, rel) = files::create_file(rq.cx, &rq.actor(), rq.id("id"), &rq.f("dir"), &rq.f("name"))?;
        Ok(Resp::redirect(&edit_url(domain.id, &rel)))
    });

    post(r, "/domains/:id/files/mkdir", |rq| {
        let (domain, rel) = files::make_dir(rq.cx, &rq.actor(), rq.id("id"), &rq.f("dir"), &rq.f("name"))?;
        rq.set_flash("ok", &format!("Created {rel}/."))?;
        Ok(Resp::redirect(&list_url(domain.id, parent_of(&rel))))
    });

    post(r, "/domains/:id/files/rename", |rq| {
        let (domain, rel) = files::rename(rq.cx, &rq.actor(), rq.id("id"), &rq.f("path"), &rq.f("name"))?;
        rq.set_flash("ok", &format!("Renamed to {rel}."))?;
        Ok(Resp::redirect(&list_url(domain.id, parent_of(&rel))))
    });

    post(r, "/domains/:id/files/copy", |rq| {
        let (domain, rel) = files::copy(rq.cx, &rq.actor(), rq.id("id"), &rq.f("path"), &rq.f("name"))?;
        rq.set_flash("ok", &format!("Copied to {rel}."))?;
        Ok(Resp::redirect(&list_url(domain.id, parent_of(&rel))))
    });

    post(r, "/domains/:id/files/extract", |rq| {
        let (domain, rel) = files::extract(rq.cx, &rq.actor(), rq.id("id"), &rq.f("path"))?;
        rq.set_flash("ok", "The server unpacks the archive within a few seconds.")?;
        Ok(Resp::redirect(&list_url(domain.id, parent_of(&rel))))
    });

    post(r, "/domains/:id/files/move", |rq| {
        let (domain, rel) = files::move_into(rq.cx, &rq.actor(), rq.id("id"), &rq.f("path"), &rq.f("dir"))?;
        rq.set_flash("ok", &format!("Moved to {rel}."))?;
        Ok(Resp::redirect(&list_url(domain.id, parent_of(&rel))))
    });

    post(r, "/domains/:id/files/delete", |rq| {
        let (domain, rel) = files::remove(rq.cx, &rq.actor(), rq.id("id"), &rq.f("path"))?;
        rq.set_flash("ok", &format!("Deleted {rel}."))?;
        Ok(Resp::redirect(&list_url(domain.id, parent_of(&rel))))
    });
}
