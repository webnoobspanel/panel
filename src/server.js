import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { config } from './config.js';
import { openDb, getDb, now } from './db.js';
import { HttpError, Router, SECURITY_HEADERS, isSecureRequest, readForm, redirect, send } from './lib/http.js';
import { checkCsrf, loadSession, setFlash, takeFlash } from './lib/session.js';
import { errorPage } from './views/layout.js';

import authRoutes from './routes/auth.js';
import dashboardRoutes from './routes/dashboard.js';
import domainRoutes from './routes/domains.js';
import mailRoutes from './routes/mail.js';
import fileRoutes from './routes/files.js';
import databaseRoutes from './routes/databases.js';
import userRoutes from './routes/users.js';
import activityRoutes from './routes/activity.js';
import accountRoutes from './routes/account.js';
import apiReferenceRoutes from './routes/api-reference.js';
import { handleApi, sweepIdempotencyKeys } from './api/index.js';

// ---- static files: loaded once into memory, looked up by exact name -------
// No request path is ever joined onto the filesystem, so there is nothing to traverse.

const TYPES = { '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };

function loadStatic(dir, prefix = '/static/') {
  const files = new Map();
  for (const entry of fs.readdirSync(dir, { withFileTypes: true, recursive: true })) {
    if (!entry.isFile()) continue;
    const full = path.join(entry.parentPath, entry.name);
    const type = TYPES[path.extname(entry.name)];
    if (!type) continue;
    const rel = path.relative(dir, full).split(path.sep).join('/');
    files.set(prefix + rel, { body: fs.readFileSync(full), type, immutable: rel.startsWith('fonts/') });
  }
  return files;
}

// ---- request pipeline ------------------------------------------------------

const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function expectedOrigin(req) {
  if (config.origin) return config.origin;
  return `${isSecureRequest(req) ? 'https' : 'http'}://${req.headers.host}`;
}

// CSRF layer 1 of 3 (the others are SameSite=Strict cookies and per-session tokens).
function checkOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin') throw new HttpError(403, 'Cross-site request blocked.');
  const origin = req.headers.origin;
  if (origin ? origin !== expectedOrigin(req) : !site) throw new HttpError(403, 'Cross-site request blocked.');
}

// Host allow-list. Stops DNS-rebinding pages from talking to a panel bound to
// localhost: their requests carry the attacker's hostname, not ours.
const LOOPBACK_HOST = /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/;
function checkHost(req) {
  const host = String(req.headers.host || '').toLowerCase();
  const ok = config.origin ? host === new URL(config.origin).host : LOOPBACK_HOST.test(host);
  if (!ok) throw new HttpError(421, 'Unknown host. Set PANEL_ORIGIN to the address you use to reach the panel.');
}

function backPath(req) {
  try {
    const ref = new URL(req.headers.referer);
    if (ref.origin === expectedOrigin(req)) return ref.pathname + ref.search + ref.hash;
  } catch { /* no or malformed referer */ }
  return '/';
}

export function createApp() {
  openDb();
  const router = new Router();
  for (const register of [authRoutes, dashboardRoutes, domainRoutes, mailRoutes, fileRoutes, databaseRoutes, userRoutes, activityRoutes, accountRoutes, apiReferenceRoutes]) {
    register(router);
  }
  const statics = loadStatic(path.join(config.root, 'public'));

  async function handle(req, res) {
    for (const [k, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, value);
    if (isSecureRequest(req)) res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');

    checkHost(req);

    const url = new URL(req.url, 'http://panel.invalid');
    const { pathname } = url;

    if (pathname.startsWith('/static/')) {
      const file = statics.get(pathname);
      if (!file || (req.method !== 'GET' && req.method !== 'HEAD')) throw new HttpError(404, 'Not found.');
      res.writeHead(200, {
        'Content-Type': file.type,
        'Content-Length': file.body.length,
        'Cache-Control': file.immutable ? 'public, max-age=31536000, immutable' : 'public, max-age=300',
      });
      return res.end(file.body);
    }

    // The API never looks at cookies, so it skips sessions and CSRF entirely.
    if (pathname === '/api' || pathname.startsWith('/api/')) return handleApi(req, res, url);

    req.session = loadSession(req);
    const match = router.match(req.method, pathname);
    if (!match) throw new HttpError(404, 'That page doesn’t exist.');
    if (match.methodNotAllowed) throw new HttpError(405, 'Method not allowed.');
    const { route, params } = match;
    const stage = route.opts.public ? 'none' : route.opts.stage || 'full';

    let form = Object.create(null);
    if (UNSAFE.has(req.method)) {
      checkOrigin(req);
      form = await readForm(req);
      if (stage !== 'none') checkCsrf(req.session, form);
    }

    if (stage === 'full' && req.session?.stage !== 'full') {
      if (req.session?.stage === 'mfa') return redirect(res, '/login/2fa');
      if (req.method === 'GET') return redirect(res, '/login');
      throw new HttpError(401, 'Your session ended. Sign in again.');
    }
    if (stage === 'mfa' && req.session?.stage !== 'mfa') return redirect(res, req.session ? '/' : '/login');
    if (stage === 'any' && !req.session) return redirect(res, '/login');

    if (stage === 'full' && req.session.user.mustChangePassword && !route.opts.allowPasswordChange && pathname !== '/logout') {
      return redirect(res, '/account/password');
    }

    const flash = req.method === 'GET' && req.session?.stage === 'full' ? takeFlash(req.session) : null;
    await route.handler({ req, res, params, form, query: url.searchParams, flash });
  }

  return async function app(req, res) {
    const started = Date.now();
    try {
      await handle(req, res);
    } catch (err) {
      if (res.headersSent) {
        res.destroy();
      } else if (err.expose && UNSAFE.has(req.method) && req.session?.stage === 'full' && (err.status ?? 400) < 500 && err.status !== 403) {
        // Validation errors on a form go back to that form with a message.
        setFlash(req.session, 'error', err.message);
        redirect(res, backPath(req));
      } else {
        const status = err.expose ? err.status ?? 400 : err instanceof URIError ? 400 : 500;
        if (status >= 500) console.error(new Date().toISOString(), req.method, req.url, err);
        send(res, status, errorPage(req, status, err.expose ? err.message : 'The error was logged. Try again, and tell your admin if it keeps happening.'));
      }
    } finally {
      if (process.env.NODE_ENV !== 'test') {
        console.log(`${new Date().toISOString()} ${req.method} ${req.url.split('?')[0]} ${res.statusCode} ${Date.now() - started}ms`);
      }
    }
  };
}

function sweep() {
  const t = now();
  getDb().prepare('DELETE FROM sessions WHERE last_seen < ? OR created_at < ?')
    .run(t - Math.max(config.session.idleMs, config.session.mfaPendingMs), t - config.session.absoluteMs);
  sweepIdempotencyKeys();
}

export function start() {
  const app = createApp();
  const tls = config.tlsKey && config.tlsCert;
  const loopback = ['127.0.0.1', '::1', 'localhost'].includes(config.host);

  if (!tls && !loopback && !config.trustProxy) {
    console.error('Refusing to serve plain HTTP on a public interface. Set PANEL_TLS_KEY/PANEL_TLS_CERT, '
      + 'or put the panel behind a TLS proxy and set PANEL_TRUST_PROXY=1.');
    process.exit(1);
  }
  if (!loopback && !config.origin) {
    console.error('Set PANEL_ORIGIN (e.g. https://panel.example.com) when listening on a non-loopback address.');
    process.exit(1);
  }

  const server = tls
    ? https.createServer({ key: fs.readFileSync(config.tlsKey), cert: fs.readFileSync(config.tlsCert), minVersion: 'TLSv1.2' }, app)
    : http.createServer(app);
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 64;

  setInterval(sweep, 5 * 60 * 1000).unref();
  sweep();

  server.listen(config.port, config.host, () => {
    const userCount = getDb().prepare('SELECT COUNT(*) AS n FROM users').get().n;
    console.log(`webnoobs panel on ${tls ? 'https' : 'http'}://${config.host}:${config.port}`);
    if (!userCount) console.log('No users yet. Create the first admin with: npm run create-admin -- <username> <email>');
  });
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) start();
