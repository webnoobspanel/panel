import os from 'node:os';
import fs from 'node:fs';
import { config } from '../config.js';
import { getDb } from '../db.js';
import { html } from '../lib/html.js';
import { send } from '../lib/http.js';
import { domainsFor } from '../lib/access.js';
import { formatBytes, page, pageHead, timeAgo } from '../views/layout.js';
import { receipt } from '../views/receipt.js';
import { activityTable } from './activity.js';

function uptime(sec) {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  return d ? `${d}d ${h}h` : `${h}h ${Math.floor((sec % 3600) / 60)}m`;
}

function disk() {
  try {
    fs.mkdirSync(config.vhostsRoot, { recursive: true });
    const s = fs.statfsSync(config.vhostsRoot);
    return `${formatBytes(s.bavail * s.bsize)} free`;
  } catch {
    return 'n/a';
  }
}

export default function dashboardRoutes(router) {
  router.get('/', ({ req, res, flash }) => {
    const db = getDb();
    const user = req.session.user;
    const domains = domainsFor(user);
    const scope = user.isAdmin ? '' : 'WHERE d.user_id = ?';
    const args = user.isAdmin ? [] : [user.id];
    const mailboxes = db.prepare(`SELECT COUNT(*) AS n FROM mailboxes m JOIN domains d ON d.id = m.domain_id ${scope}`).get(...args).n;
    const databases = db.prepare(`SELECT COUNT(*) AS n FROM databases ${user.isAdmin ? '' : 'WHERE user_id = ?'}`).get(...args).n;
    const customers = user.isAdmin ? db.prepare(`SELECT COUNT(*) AS n FROM users WHERE role = 'customer'`).get().n : null;
    const recent = user.isAdmin
      ? db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 8').all()
      : db.prepare('SELECT * FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 8').all(user.id);
    const me = db.prepare('SELECT totp_enabled FROM users WHERE id = ?').get(user.id);
    // The sign-in before this one, so an unexpected login stands out.
    const previous = db.prepare(`SELECT created_at, ip FROM audit_log WHERE user_id = ? AND action = 'login.success'
                                 ORDER BY id DESC LIMIT 1 OFFSET 1`).get(user.id);

    const load = os.loadavg();
    const mem = os.totalmem();
    const free = os.freemem();

    const stats = [
      ['Domains', domains.length, '/domains'],
      ['Mailboxes', mailboxes, '/domains'],
      ['Databases', databases, '/databases'],
      ...(user.isAdmin ? [['Customers', customers, '/users']] : []),
    ];

    const body = html`
      ${pageHead(html`Hey, <span class="lime">${user.username}</span>.`, {
        intro: user.isAdmin ? 'Here is what this server is doing.' : 'Here is everything on your plan.',
        actions: html`<a class="button primary" href="/domains/new">Add a domain</a>`,
      })}

      ${me.totp_enabled ? '' : html`<div class="notice">
        <div><strong>Two-factor sign-in is off.</strong> A password alone is one phishing email away from someone else running your server.</div>
        <a class="button small primary" href="/account#2fa">Turn it on</a>
      </div>`}

      <section class="stats">
        ${stats.map(([label, n, href]) => html`<a class="stat" href="${href}"><span class="n">${n}</span><span class="label">${label}</span></a>`)}
      </section>

      <div class="split">
        <section class="card">
          <div class="card-head"><h2>Domains</h2><a class="more" href="/domains">All domains →</a></div>
          ${domains.length ? html`<ul class="domain-list">
            ${domains.slice(0, 6).map((d) => html`<li>
              <a href="/domains/${d.id}" class="mono">${d.name}</a>
              <span class="pills">
                ${d.status === 'suspended' ? html`<em class="pill red">suspended</em>` : ''}
                <em class="pill ${d.ssl_enabled ? 'lime' : ''}">${d.ssl_enabled ? 'https' : 'http only'}</em>
                <em class="pill">php ${d.php_version}</em>
              </span>
            </li>`)}
          </ul>` : html`<p class="empty">No domains yet. <a href="/domains/new">Add the first one.</a></p>`}
        </section>

        ${receipt({
          title: os.hostname().toLowerCase(),
          meta: `Server receipt · ${new Date().toISOString().slice(0, 10)}`,
          label: 'Server status summary',
          animate: false,
          slogan: false,
          lines: [
            ['Uptime', uptime(os.uptime())],
            ['Load (1/5/15)', load.map((l) => l.toFixed(2)).join(' ')],
            ['Memory used', `${Math.round(((mem - free) / mem) * 100)}%`],
            ['Disk', disk()],
            ['Node.js', process.version],
            ['License fees', '0.00'],
          ],
          total: ['Due', '€ 0.00'],
          thanks: previous ? `Previous sign-in ${timeAgo(previous.created_at)} from ${previous.ip}.` : 'First sign-in. Welcome.',
        })}
      </div>

      <section class="card">
        <div class="card-head"><h2>Recent activity</h2><a class="more" href="/activity">Full log →</a></div>
        ${activityTable(recent, { showUser: user.isAdmin })}
      </section>
    `;
    send(res, 200, page(req, { title: 'Dashboard', active: 'dashboard', body, flash }));
  });
}
