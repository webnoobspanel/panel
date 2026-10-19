import os from 'node:os';
import { config } from '../config.js';
import { getDb, now, schemaVersion } from '../db.js';
import { HttpError, RateLimiter, Router, clientIp } from '../lib/http.js';
import { decryptSecret, encryptSecret, sha256 } from '../lib/crypto.js';
import { ValidationError } from '../lib/validate.js';
import * as v from '../lib/validate.js';
import * as domains from '../services/domains.js';
import * as mailboxes from '../services/mailboxes.js';
import * as databases from '../services/databases.js';
import * as users from '../services/users.js';
import * as files from '../services/files.js';
import * as tokens from '../services/tokens.js';

// JSON API for scripts and billing systems.
//  - Bearer tokens only. Cookies are ignored here, so there is no CSRF surface.
//  - No CORS headers, so browsers on other sites can't read responses.
//  - Every handler goes through the same services (and permission checks) as the web UI.
//  - POSTs accept an Idempotency-Key header; a retry with the same key replays the first response.

const ipLimiter = new RateLimiter({ limit: 600, windowMs: 60_000 });
const tokenLimiter = new RateLimiter({ limit: 300, windowMs: 60_000 });

const CODES = {
  400: 'bad_request', 401: 'unauthorized', 403: 'forbidden', 404: 'not_found', 405: 'method_not_allowed',
  409: 'conflict', 413: 'payload_too_large', 415: 'unsupported_media_type', 422: 'validation_failed',
  429: 'rate_limited', 500: 'internal_error',
};

export const routes = [];
const router = new Router();

function def(method, path, description, handler, { admin = false } = {}) {
  router.add(method, `/api/v1${path}`, handler, { admin });
  routes.push({ method, path: `/api/v1${path}`, description, admin });
}

const ok = (data, status = 200) => ({ status, body: { data } });
const ownerFilter = (query) => (query.has('owner_id') ? v.int(query.get('owner_id'), { min: 1, max: 1e12, label: 'owner_id' }) : null);
const adminOnly = (actor) => { if (!actor.user.isAdmin) throw new HttpError(404, 'Not found.'); };

// ---- account ----------------------------------------------------------------

def('GET', '/me', 'The user this token belongs to.', ({ actor }) => {
  const row = getDb().prepare('SELECT * FROM users WHERE id = ?').get(actor.user.id);
  return ok({ ...users.serialize(row), token: actor.token.name });
});

def('GET', '/server', 'Server status: uptime, load, memory, versions.', ({ actor }) => {
  adminOnly(actor);
  return ok({
    hostname: os.hostname(),
    ip: config.serverIp,
    uptime_seconds: Math.round(os.uptime()),
    load: os.loadavg(),
    memory: { total: os.totalmem(), free: os.freemem() },
    node: process.version,
    schema_version: schemaVersion(),
    php_versions: config.phpVersions,
  });
}, { admin: true });

// ---- users (admin) ----------------------------------------------------------------

def('GET', '/users', 'List all users.', ({ actor }) => ok(users.list(actor).map(users.serialize)), { admin: true });

def('POST', '/users', 'Create a user. Body: username, email, role?, max_domains?, password?. Without a password, a temporary one is returned once.', ({ actor, body }) => {
  const { row, password } = users.create(actor, body);
  return ok({ ...users.serialize(row), temporary_password: password ?? undefined }, 201);
}, { admin: true });

def('GET', '/users/:id', 'Get a user.', ({ actor, params }) => ok(users.serialize(users.get(actor, params.id))), { admin: true });

def('PATCH', '/users/:id', 'Update email and/or max_domains.', ({ actor, params, body }) => ok(users.serialize(users.update(actor, params.id, body))), { admin: true });

def('POST', '/users/:id/suspend', 'Suspend: signs out, blocks login and tokens, takes all sites offline.', ({ actor, params }) => ok(users.serialize(users.setSuspended(actor, params.id, true))), { admin: true });

def('POST', '/users/:id/unsuspend', 'Lift an account suspension.', ({ actor, params }) => ok(users.serialize(users.setSuspended(actor, params.id, false))), { admin: true });

def('POST', '/users/:id/reset-password', 'Issue a temporary password (returned once). Signs the user out.', ({ actor, params }) => {
  const { row, password } = users.resetPassword(actor, params.id);
  return ok({ ...users.serialize(row), temporary_password: password });
}, { admin: true });

def('POST', '/users/:id/unlock', 'Clear a login lockout.', ({ actor, params }) => ok(users.serialize(users.unlock(actor, params.id))), { admin: true });

def('DELETE', '/users/:id', 'Delete a user with all domains, mailboxes and databases.', ({ actor, params }) => ok(users.serialize(users.remove(actor, params.id))), { admin: true });

// ---- domains ----------------------------------------------------------------

def('GET', '/domains', 'List domains. Admins may filter with ?owner_id=.', ({ actor, query }) => ok(domains.list(actor, { ownerId: ownerFilter(query) }).map(domains.serialize)));

def('POST', '/domains', 'Create a domain. Body: name, php_version?, owner_id? (admin).', ({ actor, body }) => ok(domains.serialize(domains.create(actor, body)), 201));

def('GET', '/domains/:id', 'Get a domain.', ({ actor, params }) => ok(domains.serialize(domains.get(actor, params.id))));

def('PATCH', '/domains/:id', 'Update php_version, ssl_enabled, force_https.', ({ actor, params, body }) => ok(domains.serialize(domains.update(actor, params.id, body))));

def('POST', '/domains/:id/suspend', 'Suspend one domain (site returns 503).', ({ actor, params }) => ok(domains.serialize(domains.setStatus(actor, params.id, 'suspended'))), { admin: true });

def('POST', '/domains/:id/unsuspend', 'Unsuspend one domain.', ({ actor, params }) => ok(domains.serialize(domains.setStatus(actor, params.id, 'active'))), { admin: true });

def('DELETE', '/domains/:id', 'Delete a domain and its mailboxes.', ({ actor, params }) => ok(domains.serialize(domains.remove(actor, params.id))));

// ---- mailboxes ----------------------------------------------------------------

def('GET', '/domains/:id/mailboxes', 'List mailboxes of a domain.', ({ actor, params }) => {
  const { domain, boxes } = mailboxes.list(actor, params.id);
  return ok(boxes.map((b) => mailboxes.serialize(b, domain)));
});

def('POST', '/domains/:id/mailboxes', 'Create a mailbox. Body: local_part, password, quota_mb?.', ({ actor, params, body }) => {
  const { domain, box } = mailboxes.create(actor, params.id, body);
  return ok(mailboxes.serialize(box, domain), 201);
});

def('GET', '/domains/:id/mailboxes/:boxId', 'Get a mailbox.', ({ actor, params }) => {
  const { domain, box } = mailboxes.get(actor, params.id, params.boxId);
  return ok(mailboxes.serialize(box, domain));
});

def('PATCH', '/domains/:id/mailboxes/:boxId', 'Change password and/or quota_mb.', ({ actor, params, body }) => {
  const { domain, box } = mailboxes.update(actor, params.id, params.boxId, body);
  return ok(mailboxes.serialize(box, domain));
});

def('DELETE', '/domains/:id/mailboxes/:boxId', 'Delete a mailbox.', ({ actor, params }) => {
  const { domain, box } = mailboxes.remove(actor, params.id, params.boxId);
  return ok(mailboxes.serialize(box, domain));
});

// ---- files ----------------------------------------------------------------

const entry = (e) => ({ name: e.name, type: e.type, size: e.type === 'file' ? e.size : null, modified_at: new Date(e.mtime).toISOString() });

def('GET', '/domains/:id/files', 'List a folder. ?path= relative to httpdocs.', ({ actor, params, query }) => {
  const { path, entries } = files.list(actor, params.id, query.get('path'));
  return ok({ path, entries: entries.map(entry) });
});

def('GET', '/domains/:id/files/content', 'Read a text file. ?path=', ({ actor, params, query }) => {
  const { path, contents } = files.read(actor, params.id, query.get('path'));
  return ok({ path, contents });
});

def('PUT', '/domains/:id/files/content', 'Write a text file. Body: path, contents, create? (true = must not exist yet).', ({ actor, params, body }) => {
  const { path } = files.write(actor, params.id, body.path, body.contents, { create: v.bool(body.create, 'create') === 1 });
  return ok({ path });
});

def('POST', '/domains/:id/files/directories', 'Create a folder. Body: path (the new folder).', ({ actor, params, body }) => {
  const parts = files.clean(body.path).split('/');
  const { path } = files.makeDir(actor, params.id, parts.slice(0, -1).join('/'), parts.at(-1));
  return ok({ path }, 201);
});

def('DELETE', '/domains/:id/files', 'Delete a file or folder (recursive). ?path=', ({ actor, params, query }) => ok({ path: files.remove(actor, params.id, query.get('path')).path }));

// ---- databases ----------------------------------------------------------------

def('GET', '/databases', 'List databases. Admins may filter with ?owner_id=.', ({ actor, query }) => ok(databases.list(actor, { ownerId: ownerFilter(query) }).map(databases.serialize)));

def('POST', '/databases', 'Create a database. Body: name, domain_id?, owner_id? (admin). The password is returned once.', ({ actor, body }) => {
  const { row, password } = databases.create(actor, body);
  return ok({ ...databases.serialize(row), password }, 201);
});

def('GET', '/databases/:id', 'Get a database.', ({ actor, params }) => ok(databases.serialize(databases.get(actor, params.id))));

def('POST', '/databases/:id/reset-password', 'Generate a new password (returned once).', ({ actor, params }) => {
  const { row, password } = databases.resetPassword(actor, params.id);
  return ok({ ...databases.serialize(row), password });
});

def('DELETE', '/databases/:id', 'Drop a database and its user.', ({ actor, params }) => ok(databases.serialize(databases.remove(actor, params.id))));

// ---- activity ----------------------------------------------------------------

def('GET', '/activity', 'Audit log, newest first. ?limit= (max 200), ?before= (id cursor).', ({ actor, query }) => {
  const limit = query.has('limit') ? v.int(query.get('limit'), { min: 1, max: 200, label: 'limit' }) : 50;
  const before = query.has('before') ? v.int(query.get('before'), { min: 1, max: Number.MAX_SAFE_INTEGER, label: 'before' }) : Number.MAX_SAFE_INTEGER;
  const db = getDb();
  const rows = actor.user.isAdmin
    ? db.prepare('SELECT * FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT ?').all(before, limit)
    : db.prepare('SELECT * FROM audit_log WHERE user_id = ? AND id < ? ORDER BY id DESC LIMIT ?').all(actor.user.id, before, limit);
  return ok(rows.map((r) => ({ id: r.id, at: new Date(r.created_at).toISOString(), user: r.username, action: r.action, target: r.target, source: r.source, ip: r.ip })));
});

// ---- pipeline ----------------------------------------------------------------

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > config.maxBodyBytes) throw new HttpError(413, 'Request body is too large.');
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) return { raw: '', body: Object.create(null) };
  const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (type !== 'application/json') throw new HttpError(415, 'Send JSON with Content-Type: application/json.');
  let parsed;
  try { parsed = JSON.parse(raw); } catch { throw new HttpError(400, 'The body is not valid JSON.'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new HttpError(400, 'The body must be a JSON object.');
  return { raw, body: Object.assign(Object.create(null), parsed) };
}

function sendJson(res, status, body, headers = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(payload);
}

export function errorBody(err) {
  const status = err instanceof ValidationError ? 422 : err.expose ? err.status ?? 400 : err instanceof URIError ? 400 : 500;
  const message = err.expose ? err.message : status === 400 ? 'Malformed request.' : 'Internal error. It was logged.';
  return { status, body: { error: { status, code: err.code ?? CODES[status] ?? 'error', message } } };
}

const IDEMPOTENCY_TTL = 24 * 60 * 60 * 1000;

export function sweepIdempotencyKeys() {
  getDb().prepare('DELETE FROM idempotency_keys WHERE created_at < ?').run(now() - IDEMPOTENCY_TTL);
}

export async function handleApi(req, res, url) {
  try {
    const ip = clientIp(req);
    if (!ipLimiter.take(ip)) throw new HttpError(429, 'Too many requests.');
    const auth = tokens.authenticate(req.headers.authorization, ip);
    if (!tokenLimiter.take(auth.token.id)) throw new HttpError(429, 'Too many requests for this token. Limit: 300/min.');

    const match = router.match(req.method, url.pathname);
    if (!match) throw new HttpError(404, 'No such endpoint. See /api-reference in the panel.');
    if (match.methodNotAllowed) throw new HttpError(405, 'Method not allowed on this endpoint.');

    const { raw, body } = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) ? await readJson(req) : { raw: '', body: Object.create(null) };
    const actor = { user: auth.user, ip, source: 'api', token: auth.token };

    const key = req.headers['idempotency-key'];
    if (key !== undefined && req.method === 'POST') {
      if (!/^[\x21-\x7e]{1,255}$/.test(key)) throw new HttpError(400, 'Idempotency-Key must be 1–255 printable ASCII characters.');
      const requestHash = sha256(`${req.method} ${url.pathname}${url.search}\n${raw}`);
      const db = getDb();
      const seen = db.prepare('SELECT * FROM idempotency_keys WHERE token_id = ? AND key = ? AND created_at > ?').get(auth.token.id, key, now() - IDEMPOTENCY_TTL);
      if (seen) {
        if (seen.request_hash !== requestHash) {
          throw Object.assign(new HttpError(422, 'This Idempotency-Key was already used for a different request.'), { code: 'idempotency_key_reused' });
        }
        // Stored responses can hold one-time passwords, so they are encrypted at rest.
        return sendJson(res, seen.status, JSON.parse(decryptSecret(seen.response)), { 'Idempotent-Replayed': 'true' });
      }
      const result = await match.route.handler({ actor, params: match.params, body, query: url.searchParams });
      db.prepare('INSERT OR REPLACE INTO idempotency_keys (token_id, key, request_hash, status, response, created_at) VALUES (?, ?, ?, ?, ?, ?)')
        .run(auth.token.id, key, requestHash, result.status, encryptSecret(JSON.stringify(result.body)), now());
      return sendJson(res, result.status, result.body);
    }

    const result = await match.route.handler({ actor, params: match.params, body, query: url.searchParams });
    sendJson(res, result.status, result.body);
  } catch (err) {
    const { status, body } = errorBody(err);
    if (status >= 500) console.error(new Date().toISOString(), req.method, req.url, err);
    if (res.headersSent) return res.destroy();
    sendJson(res, status, body, status === 401 ? { 'WWW-Authenticate': 'Bearer' } : {});
  }
}
