import { config } from '../config.js';
import { getDb } from '../db.js';
import { html } from '../lib/html.js';
import { redirect, send } from '../lib/http.js';
import { webActor } from '../lib/audit.js';
import { setFlash } from '../lib/session.js';
import * as domains from '../services/domains.js';
import { docroot } from '../provision/index.js';
import { csrfField, formatDate, page, pageHead, postButton } from '../views/layout.js';

export function domainTabs(domain, active) {
  const tabs = [
    ['', 'Settings', 'settings'],
    ['/mail', 'Mail', 'mail'],
    ['/files', 'Files', 'files'],
  ];
  return html`<nav class="tabs" aria-label="Domain sections">
    ${tabs.map(([suffix, label, key]) => html`<a href="/domains/${domain.id}${suffix}"${key === active ? html` aria-current="page"` : ''}>${label}</a>`)}
  </nav>`;
}

export function domainHead(domain, active, user) {
  return html`
    ${pageHead(html`<span class="mono-title">${domain.name}</span>`, {
      kicker: html`<a href="/domains">Domains</a> / ${user.isAdmin ? html`owned by <span class="mono">${domain.owner}</span>` : 'your domain'}`,
      actions: html`${domain.status === 'suspended' ? html`<em class="pill red big">suspended</em>` : html`<em class="pill lime big">active</em>`}`,
    })}
    ${domainTabs(domain, active)}`;
}

export default function domainRoutes(router) {
  router.get('/domains', ({ req, res, flash }) => {
    const user = req.session.user;
    const rows = domains.list(webActor(req));
    const body = html`
      ${pageHead('Domains', {
        intro: 'Each domain gets a web root, PHP, HTTPS and mailboxes. DNS stays with your registrar.',
        actions: html`<a class="button primary" href="/domains/new">Add a domain</a>`,
      })}
      <section class="card">
        ${rows.length ? html`<div class="table-wrap"><table>
          <thead><tr><th>Domain</th>${user.isAdmin ? html`<th>Owner</th>` : ''}<th>PHP</th><th>HTTPS</th><th>Mailboxes</th><th>Status</th></tr></thead>
          <tbody>
            ${rows.map((d) => html`<tr>
              <td><a class="mono strong" href="/domains/${d.id}">${d.name}</a></td>
              ${user.isAdmin ? html`<td class="mono">${d.owner}</td>` : ''}
              <td class="mono">${d.php_version}</td>
              <td>${d.ssl_enabled ? html`<em class="pill lime">on</em>` : html`<em class="pill">off</em>`}</td>
              <td class="mono">${d.mailbox_count}</td>
              <td>${d.status === 'suspended' ? html`<em class="pill red">suspended</em>` : html`<em class="pill">active</em>`}</td>
            </tr>`)}
          </tbody>
        </table></div>` : html`<p class="empty">No domains yet.</p>`}
      </section>`;
    send(res, 200, page(req, { title: 'Domains', active: 'domains', body, flash }));
  });

  router.get('/domains/new', ({ req, res, flash }) => {
    const user = req.session.user;
    const owners = user.isAdmin ? getDb().prepare('SELECT id, username FROM users WHERE disabled = 0 ORDER BY username').all() : [];
    const body = html`
      ${pageHead('Add a domain', { kicker: html`<a href="/domains">Domains</a> / new`, intro: `We create the web root and the nginx config. DNS stays with the domain’s registrar: point its records at ${config.serverIp} to go live.` })}
      <form method="post" action="/domains" class="card form narrow-form">
        ${csrfField(req)}
        <label>Domain name
          <input name="name" required maxlength="253" placeholder="example.com" autocapitalize="none" spellcheck="false" class="mono">
          <small>Without www. Internationalised names in punycode (xn--…).</small>
        </label>
        ${user.isAdmin ? html`<label>Owner
          <select name="owner_id">${owners.map((o) => html`<option value="${o.id}"${o.id === user.id ? ' selected' : ''}>${o.username}</option>`)}</select>
        </label>` : ''}
        <label>PHP version
          <select name="php_version">${config.phpVersions.map((p) => html`<option${p === config.phpVersions.at(-1) ? ' selected' : ''}>${p}</option>`)}</select>
        </label>
        <div class="actions"><button class="button primary" type="submit">Add domain</button><a class="button secondary" href="/domains">Cancel</a></div>
      </form>`;
    send(res, 200, page(req, { title: 'Add a domain', active: 'domains', body, flash }));
  });

  router.post('/domains', ({ req, res, form }) => {
    const domain = domains.create(webActor(req), form);
    setFlash(req.session, 'ok', `${domain.name} is set up. Point its DNS at ${config.serverIp} to go live.`);
    redirect(res, `/domains/${domain.id}`);
  });

  router.get('/domains/:id', ({ req, res, params, flash }) => {
    const user = req.session.user;
    const domain = domains.get(webActor(req), params.id);
    const locked = domain.status === 'suspended' && !user.isAdmin;
    const body = html`
      ${domainHead(domain, 'settings', user)}
      <div class="split">
        <form method="post" action="/domains/${domain.id}/settings" class="card form">
          ${csrfField(req)}
          <h2>Hosting settings</h2>
          <fieldset ${locked ? 'disabled' : ''}>
            <label>PHP version
              <select name="php_version">${config.phpVersions.map((p) => html`<option${p === domain.php_version ? ' selected' : ''}>${p}</option>`)}</select>
            </label>
            <label class="check"><input type="checkbox" name="ssl_enabled"${domain.ssl_enabled ? ' checked' : ''}> Serve over HTTPS (Let’s Encrypt)</label>
            <label class="check"><input type="checkbox" name="force_https"${domain.force_https ? ' checked' : ''}> Redirect all HTTP traffic to HTTPS</label>
            <div class="actions"><button class="button primary" type="submit">Save settings</button></div>
          </fieldset>
        </form>
        <section class="card">
          <h2>Details</h2>
          <dl class="facts">
            <dt>Web root</dt><dd class="mono clip">${docroot(domain.name)}</dd>
            <dt>Server IP</dt><dd class="mono">${config.serverIp}</dd>
            <dt>Created</dt><dd class="mono">${formatDate(domain.created_at)}</dd>
            <dt>Website</dt><dd><a class="mono" href="${domain.ssl_enabled ? 'https' : 'http'}://${domain.name}/" rel="noopener noreferrer" target="_blank">${domain.name} ↗</a></dd>
          </dl>
        </section>
      </div>

      <section class="card danger-zone">
        <h2>Danger zone</h2>
        <div class="row-actions">
          ${user.isAdmin ? (domain.status === 'suspended'
            ? postButton(req, `/domains/${domain.id}/status`, 'Unsuspend domain', { fields: { status: 'active' } })
            : postButton(req, `/domains/${domain.id}/status`, 'Suspend domain', { cls: 'danger', fields: { status: 'suspended' }, confirm: `Suspend ${domain.name}? The site will return 503 and the owner can't change it.` }))
            : ''}
          ${locked ? '' : postButton(req, `/domains/${domain.id}/delete`, 'Delete domain', { cls: 'danger', confirm: `Delete ${domain.name} and all its mailboxes? Web files are archived, not wiped.` })}
        </div>
      </section>`;
    send(res, 200, page(req, { title: domain.name, active: 'domains', body, flash }));
  });

  router.post('/domains/:id/settings', ({ req, res, params, form }) => {
    // An unticked checkbox isn't submitted at all, so spell both out for the partial update.
    domains.update(webActor(req), params.id, {
      php_version: form.php_version,
      ssl_enabled: form.ssl_enabled === 'on',
      force_https: form.force_https === 'on',
    });
    setFlash(req.session, 'ok', 'Settings saved. The config agent picks the change up within a minute.');
    redirect(res, `/domains/${params.id}`);
  });

  router.post('/domains/:id/status', ({ req, res, params, form }) => {
    const domain = domains.setStatus(webActor(req), params.id, form.status);
    setFlash(req.session, 'ok', `${domain.name} is now ${domain.status}.`);
    redirect(res, `/domains/${domain.id}`);
  });

  router.post('/domains/:id/delete', ({ req, res, params }) => {
    const domain = domains.remove(webActor(req), params.id);
    setFlash(req.session, 'ok', `${domain.name} was removed.`);
    redirect(res, '/domains');
  });
}
