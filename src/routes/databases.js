import { getDb, now } from '../db.js';
import { html } from '../lib/html.js';
import { HttpError, redirect, send } from '../lib/http.js';
import { domainsFor } from '../lib/access.js';
import { audit } from '../lib/audit.js';
import { generatePassword } from '../lib/crypto.js';
import { setFlash } from '../lib/session.js';
import * as v from '../lib/validate.js';
import { writeDatabaseJob } from '../provision/index.js';
import { csrfField, formatDate, page, pageHead, postButton } from '../views/layout.js';

const MAX_DATABASES = 20;

const prefixFor = (username) => username.replace(/-/g, '_').slice(0, 8);

function databaseFor(user, id) {
  const row = getDb().prepare('SELECT db.*, u.username AS owner FROM databases db JOIN users u ON u.id = db.user_id WHERE db.id = ?').get(id);
  if (!row || (!user.isAdmin && row.user_id !== user.id)) throw new HttpError(404, 'Not found.');
  return row;
}

// Credentials are rendered straight from the POST response and never stored by the panel.
function credentialsPage(req, { title, db, password }) {
  const body = html`
    ${pageHead(title, { kicker: html`<a href="/databases">Databases</a> / ${db.name}`, intro: 'Copy the password now. It is not stored anywhere in the panel, so this is the only time you will see it.' })}
    <section class="card secret-card">
      <dl class="facts">
        <dt>Host</dt><dd class="mono">localhost</dd>
        <dt>Database</dt><dd class="mono">${db.name}</dd>
        <dt>User</dt><dd class="mono">${db.db_user}</dd>
        <dt>Password</dt><dd><code class="secret" id="db-secret">${password}</code> <button class="button small secondary" type="button" data-copy="db-secret">Copy</button></dd>
      </dl>
      <div class="actions"><a class="button primary" href="/databases">I saved it</a></div>
    </section>`;
  return page(req, { title, active: 'databases', body });
}

export default function databaseRoutes(router) {
  router.get('/databases', ({ req, res, flash }) => {
    const user = req.session.user;
    const db = getDb();
    const rows = user.isAdmin
      ? db.prepare('SELECT db.*, u.username AS owner, d.name AS domain FROM databases db JOIN users u ON u.id = db.user_id LEFT JOIN domains d ON d.id = db.domain_id ORDER BY db.name').all()
      : db.prepare('SELECT db.*, d.name AS domain FROM databases db LEFT JOIN domains d ON d.id = db.domain_id WHERE db.user_id = ? ORDER BY db.name').all(user.id);
    const domains = domainsFor(user).filter((d) => d.user_id === user.id);
    const prefix = prefixFor(user.username);

    const body = html`
      ${pageHead('Databases', { intro: 'MySQL databases with one dedicated user each. Names are prefixed with your username so they never collide.' })}
      <section class="card">
        ${rows.length ? html`<div class="table-wrap"><table>
          <thead><tr><th>Database</th><th>User</th>${user.isAdmin ? html`<th>Owner</th>` : ''}<th>Domain</th><th>Created</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            ${rows.map((r) => html`<tr>
              <td class="mono strong">${r.name}</td>
              <td class="mono">${r.db_user}</td>
              ${user.isAdmin ? html`<td class="mono">${r.owner}</td>` : ''}
              <td class="mono">${r.domain ?? '—'}</td>
              <td class="mono nowrap">${formatDate(r.created_at)}</td>
              <td class="right nowrap">
                ${postButton(req, `/databases/${r.id}/password`, 'New password', { confirm: `Generate a new password for ${r.db_user}? Apps using the old one will stop connecting.` })}
                ${postButton(req, `/databases/${r.id}/delete`, 'Delete', { cls: 'danger', confirm: `Drop ${r.name} and all of its data? This can't be undone.` })}
              </td>
            </tr>`)}
          </tbody>
        </table></div>` : html`<p class="empty">No databases yet.</p>`}
      </section>

      <form method="post" action="/databases" class="card form">
        ${csrfField(req)}
        <h2>New database</h2>
        <div class="grid-fields">
          <label class="span-2">Name
            <span class="affix"><span class="mono">${prefix}_</span><input name="name" required maxlength="16" class="mono" placeholder="shop" autocapitalize="none" spellcheck="false"></span>
          </label>
          <label class="span-2">Used by
            <select name="domain_id"><option value="">No specific domain</option>${domains.map((d) => html`<option value="${d.id}">${d.name}</option>`)}</select>
          </label>
        </div>
        <p class="hint">We generate a strong password for the database user and show it once.</p>
        <div class="actions"><button class="button primary" type="submit">Create database</button></div>
      </form>`;
    send(res, 200, page(req, { title: 'Databases', active: 'databases', body, flash }));
  });

  router.post('/databases', ({ req, res, form }) => {
    const user = req.session.user;
    const db = getDb();
    const name = `${prefixFor(user.username)}_${v.dbIdentifier(form.name)}`;
    let domainId = null;
    if (form.domain_id) {
      domainId = v.int(form.domain_id, { min: 1, max: 1e12, label: 'domain' });
      const domain = db.prepare('SELECT user_id FROM domains WHERE id = ?').get(domainId);
      if (!domain || domain.user_id !== user.id) throw new v.ValidationError('Pick one of your own domains.');
    }
    if (db.prepare('SELECT COUNT(*) AS n FROM databases WHERE user_id = ?').get(user.id).n >= MAX_DATABASES) {
      throw new v.ValidationError(`You can have at most ${MAX_DATABASES} databases.`);
    }
    if (db.prepare('SELECT 1 FROM databases WHERE name = ?').get(name)) throw new v.ValidationError('A database with that name already exists.');

    const password = generatePassword(24);
    db.prepare('INSERT INTO databases (user_id, domain_id, name, db_user, created_at) VALUES (?, ?, ?, ?, ?)').run(user.id, domainId, name, name, now());
    writeDatabaseJob('create', { name, user: name, password });
    audit(req, 'database.create', name);
    send(res, 200, credentialsPage(req, { title: 'Database created', db: { name, db_user: name }, password }));
  });

  router.post('/databases/:id/password', ({ req, res, params }) => {
    const row = databaseFor(req.session.user, params.id);
    const password = generatePassword(24);
    writeDatabaseJob('password', { name: row.name, user: row.db_user, password });
    audit(req, 'database.password', row.name);
    send(res, 200, credentialsPage(req, { title: 'New password', db: row, password }));
  });

  router.post('/databases/:id/delete', ({ req, res, params }) => {
    const row = databaseFor(req.session.user, params.id);
    getDb().prepare('DELETE FROM databases WHERE id = ?').run(row.id);
    writeDatabaseJob('drop', { name: row.name, user: row.db_user });
    audit(req, 'database.delete', row.name);
    setFlash(req.session, 'ok', `${row.name} will be dropped.`);
    redirect(res, '/databases');
  });
}
