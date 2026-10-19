import { html } from '../lib/html.js';

export const csrfField = (req) => html`<input type="hidden" name="_csrf" value="${req.session.csrf}">`;

// A one-button form for state-changing actions. Never a GET link.
export function postButton(req, action, label, { cls = 'secondary', confirm = '', fields = {} } = {}) {
  return html`<form method="post" action="${action}" class="inline"${confirm ? html` data-confirm="${confirm}"` : ''}>
    ${csrfField(req)}
    ${Object.entries(fields).map(([k, v]) => html`<input type="hidden" name="${k}" value="${v}">`)}
    <button class="button small ${cls}" type="submit">${label}</button>
  </form>`;
}

export function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
  return `${n.toFixed(n < 10 ? 1 : 0)} ${units[i]}`;
}

export function formatDate(ms) {
  if (!ms) return '—';
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

export function timeAgo(ms) {
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

function nav(req, active) {
  const user = req.session.user;
  const items = [
    ['/', 'Dashboard', 'dashboard'],
    ['/domains', 'Domains', 'domains'],
    ['/databases', 'Databases', 'databases'],
    ['/activity', 'Activity', 'activity'],
    ...(user.isAdmin ? [['/users', 'Users', 'users']] : []),
    ['/account', 'Account', 'account'],
  ];
  return html`<nav class="links" aria-label="Main navigation">
    ${items.map(([href, label, key]) => html`<a href="${href}"${key === active ? html` aria-current="page"` : ''}>${label}</a>`)}
  </nav>`;
}

function flashBanner(flash) {
  if (!flash) return '';
  return html`<div class="flash ${flash.type === 'error' ? 'error' : 'ok'}" role="${flash.type === 'error' ? 'alert' : 'status'}">
    <div class="wrap">${flash.message}</div>
  </div>`;
}

function document({ title, body, bodyClass = '' }) {
  return html`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="theme-color" content="#0F1012">
  <meta name="robots" content="noindex, nofollow">
  <title>${title} · webnoobs</title>
  <link rel="preload" href="/static/fonts/bricolage-grotesque.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="stylesheet" href="/static/app.css">
  <link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
  <script src="/static/app.js" defer></script>
</head>
<body class="${bodyClass}">
${body}
</body>
</html>`;
}

export function page(req, { title, active, body, flash }) {
  const user = req.session.user;
  return document({
    title,
    body: html`
  <a class="skip" href="#main">Skip to content</a>
  <header class="topbar">
    <div class="wrap nav">
      <a class="brand" href="/" aria-label="webnoobs dashboard"><span>&gt;_</span>webnoobs</a>
      ${nav(req, active)}
      <div class="who">
        <span class="mono">${user.username}${user.isAdmin ? html` <em class="tag">admin</em>` : ''}</span>
        <form method="post" action="/logout" class="inline">
          ${csrfField(req)}
          <button class="button small secondary" type="submit">Log out</button>
        </form>
      </div>
    </div>
  </header>
  ${flashBanner(flash)}
  <main id="main" class="wrap main">
    ${body}
  </main>
  <footer>
    <div class="wrap footer-inner">
      <span class="footer-brand">webnoobs</span>
      <span class="disclaimer">Not affiliated with WebPros. Obviously.</span>
      <span class="mono">session expires after 30 min idle</span>
    </div>
  </footer>`,
  });
}

// Pages for people who aren't signed in (login, 2FA, errors).
export function bare({ title, body }) {
  return document({
    title,
    bodyClass: 'bare',
    body: html`
  <header class="topbar plain">
    <div class="wrap nav">
      <a class="brand" href="/" aria-label="webnoobs"><span>&gt;_</span>webnoobs</a>
    </div>
  </header>
  <main id="main">${body}</main>
  <footer>
    <div class="wrap footer-inner">
      <span class="footer-brand">webnoobs</span>
      <span class="disclaimer">Not affiliated with WebPros. Obviously.</span>
    </div>
  </footer>`,
  });
}

export function pageHead(title, { kicker, intro, actions } = {}) {
  return html`<div class="page-head">
    <div>
      ${kicker ? html`<p class="kicker">${kicker}</p>` : ''}
      <h1>${title}</h1>
      ${intro ? html`<p class="intro">${intro}</p>` : ''}
    </div>
    ${actions ? html`<div class="actions">${actions}</div>` : ''}
  </div>`;
}

export function errorPage(req, status, message) {
  const body = html`<section class="wrap error-page">
    <p class="kicker mono">HTTP ${status}</p>
    <h1>${status === 404 ? 'Nothing here.' : status === 403 ? 'Not allowed.' : status >= 500 ? 'Something broke.' : 'That didn’t work.'}</h1>
    <p class="intro">${message}</p>
    <div class="actions"><a class="button primary" href="/">Back to the dashboard</a></div>
  </section>`;
  if (req.session?.stage === 'full') return page(req, { title: `Error ${status}`, body });
  return bare({ title: `Error ${status}`, body });
}
