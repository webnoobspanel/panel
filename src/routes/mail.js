import { getDb, now } from '../db.js';
import { html } from '../lib/html.js';
import { HttpError, redirect, send } from '../lib/http.js';
import { domainFor, writableDomainFor } from '../lib/access.js';
import { audit } from '../lib/audit.js';
import { hashPassword } from '../lib/crypto.js';
import { setFlash } from '../lib/session.js';
import * as v from '../lib/validate.js';
import { csrfField, formatDate, page, postButton } from '../views/layout.js';
import { domainHead } from './domains.js';

const MAX_MAILBOXES = 100;

export default function mailRoutes(router) {
  router.get('/domains/:id/mail', ({ req, res, params, flash }) => {
    const user = req.session.user;
    const domain = domainFor(user, params.id);
    const boxes = getDb().prepare('SELECT * FROM mailboxes WHERE domain_id = ? ORDER BY local_part').all(domain.id);
    const locked = domain.status === 'suspended' && !user.isAdmin;

    const body = html`
      ${domainHead(domain, 'mail', user)}
      <section class="card">
        <div class="card-head"><h2>Mailboxes</h2><span class="muted mono">IMAP/SMTP host: mail.${domain.name}</span></div>
        ${boxes.length ? html`<div class="table-wrap"><table>
          <thead><tr><th>Address</th><th>Quota</th><th>Created</th><th><span class="sr-only">Actions</span></th></tr></thead>
          <tbody>
            ${boxes.map((b) => html`<tr>
              <td class="mono strong">${b.local_part}@${domain.name}</td>
              <td class="mono">${b.quota_mb} MB</td>
              <td class="mono">${formatDate(b.created_at)}</td>
              <td class="right">${locked ? '' : html`
                <details class="pop">
                  <summary class="button small secondary">Reset password</summary>
                  <form method="post" action="/domains/${domain.id}/mail/${b.id}/password" class="form pop-body">
                    ${csrfField(req)}
                    <label>New password <input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password"></label>
                    <button class="button small primary" type="submit">Save</button>
                  </form>
                </details>
                ${postButton(req, `/domains/${domain.id}/mail/${b.id}/delete`, 'Delete', { cls: 'danger', confirm: `Delete ${b.local_part}@${domain.name} and all of its mail?` })}`}
              </td>
            </tr>`)}
          </tbody>
        </table></div>` : html`<p class="empty">No mailboxes yet.</p>`}
      </section>

      ${locked ? '' : html`<form method="post" action="/domains/${domain.id}/mail" class="card form">
        ${csrfField(req)}
        <h2>New mailbox</h2>
        <div class="grid-fields">
          <label class="span-2">Address
            <span class="affix"><input name="local_part" required maxlength="64" class="mono" placeholder="hello" autocapitalize="none" spellcheck="false"><span class="mono">@${domain.name}</span></span>
          </label>
          <label>Password
            <input type="password" name="password" required minlength="12" maxlength="256" autocomplete="new-password">
          </label>
          <label>Quota (MB)
            <input name="quota_mb" value="1024" inputmode="numeric" maxlength="6" class="mono">
          </label>
        </div>
        <div class="actions"><button class="button primary" type="submit">Create mailbox</button></div>
      </form>`}`;
    send(res, 200, page(req, { title: `Mail · ${domain.name}`, active: 'domains', body, flash }));
  });

  router.post('/domains/:id/mail', ({ req, res, params, form }) => {
    const domain = writableDomainFor(req.session.user, params.id);
    const db = getDb();
    const local = v.mailLocalPart(form.local_part);
    const password = v.password(form.password, { username: local });
    const quota = v.int(form.quota_mb, { min: 50, max: 102400, label: 'quota' });
    if (db.prepare('SELECT COUNT(*) AS n FROM mailboxes WHERE domain_id = ?').get(domain.id).n >= MAX_MAILBOXES) {
      throw new v.ValidationError(`A domain can have at most ${MAX_MAILBOXES} mailboxes.`);
    }
    if (db.prepare('SELECT 1 FROM mailboxes WHERE domain_id = ? AND local_part = ?').get(domain.id, local)) {
      throw new v.ValidationError('That mailbox already exists.');
    }
    db.prepare('INSERT INTO mailboxes (domain_id, local_part, password_hash, quota_mb, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(domain.id, local, hashPassword(password), quota, now());
    audit(req, 'mail.create', `${local}@${domain.name}`);
    setFlash(req.session, 'ok', `${local}@${domain.name} is ready.`);
    redirect(res, `/domains/${domain.id}/mail`);
  });

  function mailboxIn(domain, id) {
    const box = getDb().prepare('SELECT * FROM mailboxes WHERE id = ? AND domain_id = ?').get(id, domain.id);
    if (!box) throw new HttpError(404, 'Not found.');
    return box;
  }

  router.post('/domains/:id/mail/:boxId/password', ({ req, res, params, form }) => {
    const domain = writableDomainFor(req.session.user, params.id);
    const box = mailboxIn(domain, params.boxId);
    const password = v.password(form.password, { username: box.local_part });
    getDb().prepare('UPDATE mailboxes SET password_hash = ? WHERE id = ?').run(hashPassword(password), box.id);
    audit(req, 'mail.password', `${box.local_part}@${domain.name}`);
    setFlash(req.session, 'ok', 'Mailbox password changed.');
    redirect(res, `/domains/${domain.id}/mail`);
  });

  router.post('/domains/:id/mail/:boxId/delete', ({ req, res, params }) => {
    const domain = writableDomainFor(req.session.user, params.id);
    const box = mailboxIn(domain, params.boxId);
    getDb().prepare('DELETE FROM mailboxes WHERE id = ?').run(box.id);
    audit(req, 'mail.delete', `${box.local_part}@${domain.name}`);
    setFlash(req.session, 'ok', 'Mailbox deleted.');
    redirect(res, `/domains/${domain.id}/mail`);
  });
}
