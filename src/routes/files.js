import { html } from '../lib/html.js';
import { HttpError, redirect, send } from '../lib/http.js';
import { domainFor, writableDomainFor } from '../lib/access.js';
import { audit } from '../lib/audit.js';
import { setFlash } from '../lib/session.js';
import * as files from '../lib/files.js';
import * as v from '../lib/validate.js';
import { docroot } from '../provision/index.js';
import { csrfField, formatBytes, formatDate, page, postButton } from '../views/layout.js';
import { domainHead } from './domains.js';

const clean = (rel) => files.segments(rel || '').join('/');
const join = (dir, name) => (dir ? `${dir}/${name}` : name);
const parentOf = (rel) => rel.split('/').slice(0, -1).join('/');
const listUrl = (domain, dir) => `/domains/${domain.id}/files${dir ? `?path=${encodeURIComponent(dir)}` : ''}`;

function breadcrumbs(domain, dir) {
  const parts = dir ? dir.split('/') : [];
  return html`<nav class="crumbs mono" aria-label="Folder path">
    <a href="${listUrl(domain, '')}">httpdocs</a>
    ${parts.map((p, i) => html`<span>/</span><a href="${listUrl(domain, parts.slice(0, i + 1).join('/'))}">${p}</a>`)}
  </nav>`;
}

export default function fileRoutes(router) {
  router.get('/domains/:id/files', ({ req, res, params, query, flash }) => {
    const user = req.session.user;
    const domain = domainFor(user, params.id);
    const locked = domain.status === 'suspended' && !user.isAdmin;
    const dir = clean(query.get('path'));
    const root = docroot(domain.name);
    files.ensureRoot(root);
    const entries = files.listDir(root, dir);

    const body = html`
      ${domainHead(domain, 'files', user)}
      <section class="card">
        <div class="card-head">${breadcrumbs(domain, dir)}</div>
        <div class="table-wrap"><table>
          <thead><tr><th>Name</th><th>Size</th><th>Modified</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            ${dir ? html`<tr><td colspan="4"><a class="mono" href="${listUrl(domain, parentOf(dir))}">↰ ..</a></td></tr>` : ''}
            ${entries.map((e) => {
              const rel = join(dir, e.name);
              const link = e.type === 'dir'
                ? html`<a class="mono strong" href="${listUrl(domain, rel)}">${e.name}/</a>`
                : e.type === 'file'
                  ? html`<a class="mono" href="/domains/${domain.id}/files/edit?path=${encodeURIComponent(rel)}">${e.name}</a>`
                  : html`<span class="mono muted" title="Symbolic links can't be opened from the panel">${e.name} → link</span>`;
              return html`<tr>
                <td>${link}</td>
                <td class="mono">${e.type === 'file' ? formatBytes(e.size) : '—'}</td>
                <td class="mono nowrap">${formatDate(e.mtime)}</td>
                <td class="right">${locked ? '' : postButton(req, `/domains/${domain.id}/files/delete`, 'Delete', {
                  cls: 'danger', fields: { path: rel },
                  confirm: e.type === 'dir' ? `Delete the folder ${rel} and everything in it?` : `Delete ${rel}?`,
                })}</td>
              </tr>`;
            })}
            ${entries.length || dir ? '' : html`<tr><td colspan="4" class="empty">This folder is empty.</td></tr>`}
          </tbody>
        </table></div>
      </section>

      ${locked ? '' : html`<div class="split even">
        <form method="post" action="/domains/${domain.id}/files/new" class="card form">
          ${csrfField(req)}
          <input type="hidden" name="dir" value="${dir}">
          <h2>New file</h2>
          <label>File name <input name="name" required maxlength="128" class="mono" placeholder="index.php" spellcheck="false"></label>
          <div class="actions"><button class="button primary" type="submit">Create and edit</button></div>
        </form>
        <form method="post" action="/domains/${domain.id}/files/mkdir" class="card form">
          ${csrfField(req)}
          <input type="hidden" name="dir" value="${dir}">
          <h2>New folder</h2>
          <label>Folder name <input name="name" required maxlength="128" class="mono" placeholder="assets" spellcheck="false"></label>
          <div class="actions"><button class="button secondary" type="submit">Create folder</button></div>
        </form>
      </div>`}`;
    send(res, 200, page(req, { title: `Files · ${domain.name}`, active: 'domains', body, flash }));
  });

  router.get('/domains/:id/files/edit', ({ req, res, params, query, flash }) => {
    const user = req.session.user;
    const domain = domainFor(user, params.id);
    const locked = domain.status === 'suspended' && !user.isAdmin;
    const rel = clean(query.get('path'));
    if (!rel) throw new HttpError(400, 'Pick a file to edit.');
    const contents = files.readText(docroot(domain.name), rel);

    const body = html`
      ${domainHead(domain, 'files', user)}
      <form method="post" action="/domains/${domain.id}/files/save" class="card form editor">
        ${csrfField(req)}
        <input type="hidden" name="path" value="${rel}">
        <div class="card-head">${breadcrumbs(domain, rel)}</div>
        <label class="sr-only" for="contents">File contents</label>
        <textarea id="contents" name="contents" spellcheck="false" class="mono" wrap="off" ${locked ? 'readonly' : ''}>
${contents}</textarea>
        <div class="actions">
          ${locked ? '' : html`<button class="button primary" type="submit">Save file</button>`}
          <a class="button secondary" href="${listUrl(domain, parentOf(rel))}">Back to folder</a>
        </div>
      </form>`;
    send(res, 200, page(req, { title: `${rel} · ${domain.name}`, active: 'domains', body, flash }));
  });

  router.post('/domains/:id/files/save', ({ req, res, params, form }) => {
    const domain = writableDomainFor(req.session.user, params.id);
    const rel = clean(form.path);
    if (!rel) throw new HttpError(400, 'Pick a file to save.');
    // Browsers submit textarea newlines as CRLF; keep files Unix-style.
    files.writeText(docroot(domain.name), rel, String(form.contents ?? '').replace(/\r\n/g, '\n'));
    audit(req, 'file.save', `${domain.name}/${rel}`);
    setFlash(req.session, 'ok', `Saved ${rel}.`);
    redirect(res, `/domains/${domain.id}/files/edit?path=${encodeURIComponent(rel)}`);
  });

  router.post('/domains/:id/files/new', ({ req, res, params, form }) => {
    const domain = writableDomainFor(req.session.user, params.id);
    const rel = join(clean(form.dir), v.fileName(form.name));
    files.writeText(docroot(domain.name), rel, '', { create: true });
    audit(req, 'file.create', `${domain.name}/${rel}`);
    redirect(res, `/domains/${domain.id}/files/edit?path=${encodeURIComponent(rel)}`);
  });

  router.post('/domains/:id/files/mkdir', ({ req, res, params, form }) => {
    const domain = writableDomainFor(req.session.user, params.id);
    const dir = clean(form.dir);
    const rel = join(dir, v.fileName(form.name));
    files.makeDir(docroot(domain.name), rel);
    audit(req, 'file.mkdir', `${domain.name}/${rel}`);
    setFlash(req.session, 'ok', `Created ${rel}/.`);
    redirect(res, listUrl(domain, dir));
  });

  router.post('/domains/:id/files/delete', ({ req, res, params, form }) => {
    const domain = writableDomainFor(req.session.user, params.id);
    const rel = clean(form.path);
    if (!rel) throw new HttpError(400, 'The web root itself cannot be deleted.');
    files.remove(docroot(domain.name), rel);
    audit(req, 'file.delete', `${domain.name}/${rel}`);
    setFlash(req.session, 'ok', `Deleted ${rel}.`);
    redirect(res, listUrl(domain, parentOf(rel)));
  });
}
