import { html } from '../lib/html.js';
import { redirect, send } from '../lib/http.js';
import { webActor } from '../lib/audit.js';
import { setFlash } from '../lib/session.js';
import * as files from '../services/files.js';
import { csrfField, formatBytes, formatDate, page, postButton } from '../views/layout.js';
import { domainHead } from './domains.js';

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
    const { domain, path: dir, entries } = files.list(webActor(req), params.id, query.get('path'));
    const locked = domain.status === 'suspended' && !user.isAdmin;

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
    const { domain, path: rel, contents } = files.read(webActor(req), params.id, query.get('path'));
    const locked = domain.status === 'suspended' && !user.isAdmin;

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
    const { path: rel } = files.write(webActor(req), params.id, form.path, String(form.contents ?? ''));
    setFlash(req.session, 'ok', `Saved ${rel}.`);
    redirect(res, `/domains/${params.id}/files/edit?path=${encodeURIComponent(rel)}`);
  });

  router.post('/domains/:id/files/new', ({ req, res, params, form }) => {
    const { path: rel } = files.createFile(webActor(req), params.id, form.dir, form.name);
    redirect(res, `/domains/${params.id}/files/edit?path=${encodeURIComponent(rel)}`);
  });

  router.post('/domains/:id/files/mkdir', ({ req, res, params, form }) => {
    const { domain, path: rel } = files.makeDir(webActor(req), params.id, form.dir, form.name);
    setFlash(req.session, 'ok', `Created ${rel}/.`);
    redirect(res, listUrl(domain, parentOf(rel)));
  });

  router.post('/domains/:id/files/delete', ({ req, res, params, form }) => {
    const { domain, path: rel } = files.remove(webActor(req), params.id, form.path);
    setFlash(req.session, 'ok', `Deleted ${rel}.`);
    redirect(res, listUrl(domain, parentOf(rel)));
  });
}
