import { html } from '../lib/html.js';
import { redirect, send } from '../lib/http.js';
import { webActor } from '../lib/audit.js';
import { setFlash } from '../lib/session.js';
import * as mailboxes from '../services/mailboxes.js';
import { csrfField, formatDate, page, postButton } from '../views/layout.js';
import { domainHead } from './domains.js';

export default function mailRoutes(router) {
  router.get('/domains/:id/mail', ({ req, res, params, flash }) => {
    const user = req.session.user;
    const { domain, boxes } = mailboxes.list(webActor(req), params.id);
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
    const { domain, box } = mailboxes.create(webActor(req), params.id, form);
    setFlash(req.session, 'ok', `${box.local_part}@${domain.name} is ready.`);
    redirect(res, `/domains/${domain.id}/mail`);
  });

  router.post('/domains/:id/mail/:boxId/password', ({ req, res, params, form }) => {
    mailboxes.update(webActor(req), params.id, params.boxId, { password: form.password ?? '' });
    setFlash(req.session, 'ok', 'Mailbox password changed.');
    redirect(res, `/domains/${params.id}/mail`);
  });

  router.post('/domains/:id/mail/:boxId/delete', ({ req, res, params }) => {
    mailboxes.remove(webActor(req), params.id, params.boxId);
    setFlash(req.session, 'ok', 'Mailbox deleted.');
    redirect(res, `/domains/${params.id}/mail`);
  });
}
