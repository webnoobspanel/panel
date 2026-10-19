import { now } from '../db.js';
import { html } from '../lib/html.js';
import { redirect, send } from '../lib/http.js';
import { webActor } from '../lib/audit.js';
import { setFlash } from '../lib/session.js';
import * as usersService from '../services/users.js';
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

export default function userRoutes(router) {
  router.get('/users', ({ req, res, flash }) => {
    const users = usersService.list(webActor(req));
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
              <td>${u.disabled ? html`<em class="pill red">suspended</em>` : u.locked_until > t ? html`<em class="pill red">locked</em>` : html`<em class="pill">active</em>`}</td>
              <td class="right nowrap">${u.id === req.session.user.id ? html`<a class="button small secondary" href="/account">You</a>` : html`
                ${u.locked_until > t ? postButton(req, `/users/${u.id}/unlock`, 'Unlock') : ''}
                ${postButton(req, `/users/${u.id}/reset`, 'Reset password', { confirm: `Generate a new temporary password for ${u.username}? They will be signed out everywhere.` })}
                ${u.disabled
                  ? postButton(req, `/users/${u.id}/unsuspend`, 'Unsuspend')
                  : postButton(req, `/users/${u.id}/suspend`, 'Suspend', { cls: 'danger', confirm: `Suspend ${u.username}? They are signed out, their API tokens stop working, and all of their sites go offline.` })}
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
    // The web form always issues a temporary password; the API can also set one.
    const { row, password } = usersService.create(webActor(req), { username: form.username, email: form.email, role: form.role, max_domains: form.max_domains });
    send(res, 200, oneTimePasswordPage(req, { title: 'User created', username: row.username, password }));
  });

  router.post('/users/:id/reset', ({ req, res, params }) => {
    const { row, password } = usersService.resetPassword(webActor(req), params.id);
    send(res, 200, oneTimePasswordPage(req, { title: 'Password reset', username: row.username, password }));
  });

  router.post('/users/:id/unlock', ({ req, res, params }) => {
    const row = usersService.unlock(webActor(req), params.id);
    setFlash(req.session, 'ok', `${row.username} is unlocked.`);
    redirect(res, '/users');
  });

  for (const [action, suspended] of [['suspend', true], ['unsuspend', false]]) {
    router.post(`/users/:id/${action}`, ({ req, res, params }) => {
      const row = usersService.setSuspended(webActor(req), params.id, suspended);
      setFlash(req.session, 'ok', `${row.username} is ${suspended ? 'suspended, signed out and offline' : 'active again'}.`);
      redirect(res, '/users');
    });
  }

  router.post('/users/:id/delete', ({ req, res, params }) => {
    const row = usersService.remove(webActor(req), params.id);
    setFlash(req.session, 'ok', `${row.username} was deleted.`);
    redirect(res, '/users');
  });
}
