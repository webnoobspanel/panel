import { getDb, now } from '../db.js';
import { html } from '../lib/html.js';
import { HttpError, redirect, send } from '../lib/http.js';
import { requireAdmin } from '../lib/access.js';
import { audit } from '../lib/audit.js';
import { generatePassword, hashPassword } from '../lib/crypto.js';
import { revokeUserSessions, setFlash } from '../lib/session.js';
import * as v from '../lib/validate.js';
import { removeDomainConfig, writeDatabaseJob } from '../provision/index.js';
import { csrfField, page, pageHead, postButton, timeAgo } from '../views/layout.js';

function oneTimePasswordPage(req, { title, username, password }) {
  const body = html`
    ${pageHead(title, { kicker: html`<a href="/users">Users</a> / ${username}`, intro: 'Send this to the user over a channel you trust. They must change it the first time they sign in, and it is not stored in plain text anywhere.' })}
    <section class="card secret-card">
      <dl class="facts">
        <dt>Username</dt><dd class="mono">${username}</dd>
        <dt>Temporary password</dt><dd><code class="secret" id="tmp-secret">${password}</code> <button class="button small secondary" type="button" data-copy="tmp-secret">Copy</button></dd>
      </dl>
      <div class="actions"><a class="button primary" href="/users">Done</a></div>
    </section>`;
  return page(req, { title, active: 'users', body });
}

function targetUser(req, id) {
  const row = getDb().prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!row) throw new HttpError(404, 'Not found.');
  if (row.id === req.session.user.id) throw new v.ValidationError('Use the Account page to change your own account.');
  return row;
}

export default function userRoutes(router) {
  router.get('/users', ({ req, res, flash }) => {
    requireAdmin(req.session.user);
    const users = getDb().prepare(`
      SELECT u.*, (SELECT COUNT(*) FROM domains d WHERE d.user_id = u.id) AS domain_count,
        (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.stage = 'full') AS session_count
      FROM users u ORDER BY u.role, u.username`).all();
    const t = now();

    const body = html`
      ${pageHead('Users', { intro: 'Admins manage the whole server. Customers only ever see their own domains, mail and databases.' })}
      <section class="card">
        <div class="table-wrap"><table>
          <thead><tr><th>User</th><th>Role</th><th>Domains</th><th>2FA</th><th>Last sign-in</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            ${users.map((u) => html`<tr>
              <td><span class="mono strong">${u.username}</span><br><small class="muted">${u.email}</small></td>
              <td>${u.role === 'admin' ? html`<em class="pill lime">admin</em>` : html`<em class="pill">customer</em>`}</td>
              <td class="mono">${u.domain_count}${u.role === 'customer' ? ` / ${u.max_domains}` : ''}</td>
              <td>${u.totp_enabled ? html`<em class="pill lime">on</em>` : html`<em class="pill red">off</em>`}</td>
              <td class="mono nowrap">${u.last_login_at ? timeAgo(u.last_login_at) : 'never'}</td>
              <td>${u.disabled ? html`<em class="pill red">disabled</em>` : u.locked_until > t ? html`<em class="pill red">locked</em>` : html`<em class="pill">active</em>`}</td>
              <td class="right nowrap">${u.id === req.session.user.id ? html`<a class="button small secondary" href="/account">You</a>` : html`
                ${u.locked_until > t ? postButton(req, `/users/${u.id}/unlock`, 'Unlock') : ''}
                ${postButton(req, `/users/${u.id}/reset`, 'Reset password', { confirm: `Generate a new temporary password for ${u.username}? They will be signed out everywhere.` })}
                ${u.disabled
                  ? postButton(req, `/users/${u.id}/enable`, 'Enable')
                  : postButton(req, `/users/${u.id}/disable`, 'Disable', { cls: 'danger', confirm: `Disable ${u.username}? They are signed out immediately.` })}
                ${postButton(req, `/users/${u.id}/delete`, 'Delete', { cls: 'danger', confirm: `Delete ${u.username} and ALL of their domains, mailboxes and databases?` })}`}
              </td>
            </tr>`)}
          </tbody>
        </table></div>
      </section>

      <form method="post" action="/users" class="card form">
        ${csrfField(req)}
        <h2>New user</h2>
        <div class="grid-fields">
          <label>Username <input name="username" required maxlength="32" class="mono" autocapitalize="none" spellcheck="false"></label>
          <label>Email <input name="email" type="email" required maxlength="254"></label>
          <label>Role
            <select name="role"><option value="customer">Customer</option><option value="admin">Admin</option></select>
          </label>
          <label>Domain limit <input name="max_domains" value="5" inputmode="numeric" maxlength="4" class="mono"></label>
        </div>
        <p class="hint">We generate a temporary password and show it once. The user has to replace it at first sign-in.</p>
        <div class="actions"><button class="button primary" type="submit">Create user</button></div>
      </form>`;
    send(res, 200, page(req, { title: 'Users', active: 'users', body, flash }));
  });

  router.post('/users', ({ req, res, form }) => {
    requireAdmin(req.session.user);
    const db = getDb();
    const username = v.username(form.username);
    const email = v.email(form.email);
    const role = v.oneOf(form.role, ['customer', 'admin'], 'role');
    const maxDomains = v.int(form.max_domains || '5', { min: 0, max: 1000, label: 'domain limit' });
    if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) throw new v.ValidationError('That username is taken.');
    const password = generatePassword(20);
    db.prepare(`INSERT INTO users (username, email, password_hash, role, must_change_password, max_domains, created_at)
                VALUES (?, ?, ?, ?, 1, ?, ?)`).run(username, email, hashPassword(password), role, maxDomains, now());
    audit(req, 'user.create', `${username} (${role})`);
    send(res, 200, oneTimePasswordPage(req, { title: 'User created', username, password }));
  });

  router.post('/users/:id/reset', ({ req, res, params }) => {
    requireAdmin(req.session.user);
    const u = targetUser(req, params.id);
    const password = generatePassword(20);
    getDb().prepare('UPDATE users SET password_hash = ?, must_change_password = 1, failed_logins = 0, locked_until = 0 WHERE id = ?').run(hashPassword(password), u.id);
    revokeUserSessions(u.id);
    audit(req, 'user.password_reset', u.username);
    send(res, 200, oneTimePasswordPage(req, { title: 'Password reset', username: u.username, password }));
  });

  router.post('/users/:id/unlock', ({ req, res, params }) => {
    requireAdmin(req.session.user);
    const u = targetUser(req, params.id);
    getDb().prepare('UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?').run(u.id);
    audit(req, 'user.unlock', u.username);
    setFlash(req.session, 'ok', `${u.username} is unlocked.`);
    redirect(res, '/users');
  });

  for (const [action, disabled] of [['disable', 1], ['enable', 0]]) {
    router.post(`/users/:id/${action}`, ({ req, res, params }) => {
      requireAdmin(req.session.user);
      const u = targetUser(req, params.id);
      getDb().prepare('UPDATE users SET disabled = ? WHERE id = ?').run(disabled, u.id);
      if (disabled) revokeUserSessions(u.id);
      audit(req, `user.${action}`, u.username);
      setFlash(req.session, 'ok', `${u.username} is ${disabled ? 'disabled and signed out' : 'enabled again'}.`);
      redirect(res, '/users');
    });
  }

  router.post('/users/:id/delete', ({ req, res, params }) => {
    requireAdmin(req.session.user);
    const u = targetUser(req, params.id);
    const db = getDb();
    const domains = db.prepare('SELECT name FROM domains WHERE user_id = ?').all(u.id);
    const databases = db.prepare('SELECT name, db_user FROM databases WHERE user_id = ?').all(u.id);
    db.prepare('DELETE FROM users WHERE id = ?').run(u.id);
    for (const d of domains) removeDomainConfig(d.name);
    for (const d of databases) writeDatabaseJob('drop', { name: d.name, user: d.db_user });
    audit(req, 'user.delete', `${u.username} (${domains.length} domains)`);
    setFlash(req.session, 'ok', `${u.username} was deleted.`);
    redirect(res, '/users');
  });
}

