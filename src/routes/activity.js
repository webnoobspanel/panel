import { getDb } from '../db.js';
import { html } from '../lib/html.js';
import { send } from '../lib/http.js';
import { formatDate, page, pageHead } from '../views/layout.js';

const PAGE_SIZE = 50;

export function activityTable(rows, { showUser }) {
  if (!rows.length) return html`<p class="empty">Nothing logged yet.</p>`;
  return html`<div class="table-wrap"><table>
    <thead><tr><th>When</th>${showUser ? html`<th>User</th>` : ''}<th>Action</th><th>Target</th><th>Via</th><th>IP</th></tr></thead>
    <tbody>
      ${rows.map((r) => html`<tr class="${r.action.includes('fail') || r.action.includes('lock') || r.action.includes('rate') ? 'warn' : ''}">
        <td class="mono nowrap">${formatDate(r.created_at)}</td>
        ${showUser ? html`<td class="mono">${r.username ?? '—'}</td>` : ''}
        <td class="mono">${r.action}</td>
        <td class="mono clip">${r.target ?? ''}</td>
        <td>${r.source === 'web' ? html`<em class="pill">web</em>` : html`<em class="pill lime">${r.source}</em>`}</td>
        <td class="mono">${r.ip}</td>
      </tr>`)}
    </tbody>
  </table></div>`;
}

export default function activityRoutes(router) {
  router.get('/activity', ({ req, res, query, flash }) => {
    const user = req.session.user;
    const db = getDb();
    const before = /^\d{1,12}$/.test(query.get('before') || '') ? Number(query.get('before')) : Number.MAX_SAFE_INTEGER;
    const rows = user.isAdmin
      ? db.prepare('SELECT * FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT ?').all(before, PAGE_SIZE)
      : db.prepare('SELECT * FROM audit_log WHERE user_id = ? AND id < ? ORDER BY id DESC LIMIT ?').all(user.id, before, PAGE_SIZE);
    const body = html`
      ${pageHead('Activity', { intro: user.isAdmin ? 'Every sign-in and change on this server, newest first. Failed and blocked sign-ins are highlighted.' : 'Everything done on your account, newest first.' })}
      <section class="card">${activityTable(rows, { showUser: user.isAdmin })}</section>
      ${rows.length === PAGE_SIZE ? html`<div class="actions"><a class="button secondary" href="/activity?before=${rows.at(-1).id}">Older entries</a></div>` : ''}
    `;
    send(res, 200, page(req, { title: 'Activity', active: 'activity', body, flash }));
  });
}
