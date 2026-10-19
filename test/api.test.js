// End-to-end tests for the JSON API, written the way a billing system would call it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wn-api-'));
process.env.PANEL_DATA_DIR = dataDir;
process.env.NODE_ENV = 'test';
process.env.PANEL_LOGIN_IP_LIMIT = '100';

const { createApp } = await import('../src/server.js');
const { getDb, now } = await import('../src/db.js');
const c = await import('../src/lib/crypto.js');

let server, base, adminToken;

async function web(cookieJar, method, url, form) {
  const headers = { origin: base };
  if (cookieJar.cookie) headers.cookie = cookieJar.cookie;
  let body;
  if (form) {
    headers['content-type'] = 'application/x-www-form-urlencoded';
    body = new URLSearchParams({ _csrf: cookieJar.csrf ?? '', ...form }).toString();
  }
  const res = await fetch(base + url, { method, headers, body, redirect: 'manual' });
  const set = res.headers.get('set-cookie');
  if (set) cookieJar.cookie = set.split(';')[0];
  const text = await res.text();
  const m = text.match(/name="_csrf" value="([^"]+)"/);
  if (m) cookieJar.csrf = m[1];
  return { status: res.status, text, location: res.headers.get('location') };
}

async function tokenFor(username, extra = {}, password = `${username} long password!`) {
  const jar = {};
  await web(jar, 'POST', '/login', { username, password });
  await web(jar, 'GET', '/account');
  const r = await web(jar, 'POST', '/account/tokens', { name: 'test', password, ...extra });
  const m = r.text.match(/id="api-token">(wn_[A-Za-z0-9_-]{43})</);
  return { token: m?.[1], jar, page: r };
}

async function api(token, method, url, body, headers = {}) {
  const h = { ...headers };
  if (token) h.authorization = `Bearer ${token}`;
  if (body !== undefined) h['content-type'] ??= 'application/json';
  const res = await fetch(base + '/api/v1' + url, { method, headers: h, body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body) });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  return { status: res.status, json, text, headers: res.headers };
}

before(async () => {
  server = http.createServer(createApp());
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
  for (const [username, role] of [['root', 'admin'], ['carol', 'customer']]) {
    getDb().prepare(`INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)`)
      .run(username, `${username}@example.com`, c.hashPassword(`${username} long password!`), role, now());
  }
  adminToken = (await tokenFor('root')).token;
});

after(() => server.close());

test('creating a token needs the account password and shows it once', async () => {
  const jar = {};
  await web(jar, 'POST', '/login', { username: 'root', password: 'root long password!' });
  await web(jar, 'GET', '/account');
  const wrong = await web(jar, 'POST', '/account/tokens', { name: 'nope', password: 'not my password' });
  assert.equal(wrong.status, 303);
  assert.equal(getDb().prepare(`SELECT COUNT(*) AS n FROM api_tokens WHERE name = 'nope'`).get().n, 0);

  assert.match(adminToken, /^wn_/);
  const row = getDb().prepare('SELECT * FROM api_tokens LIMIT 1').get();
  assert.ok(!JSON.stringify(row).includes(adminToken.slice(3)), 'only a hash is stored');
  const account = await web(jar, 'GET', '/account');
  assert.ok(!account.text.includes(adminToken), 'the account page never shows it again');
});

test('no token, bad token, or a browser cookie: 401 with a JSON error', async () => {
  for (const auth of [undefined, 'Bearer nope', `Bearer ${adminToken}x`, `Basic ${adminToken}`, `bearer ${adminToken}`]) {
    const r = await fetch(`${base}/api/v1/me`, { headers: auth ? { authorization: auth } : {} });
    assert.equal(r.status, 401, String(auth));
    assert.equal(r.headers.get('www-authenticate'), 'Bearer');
    assert.equal((await r.json()).error.code, 'unauthorized');
  }
  // A logged-in browser session gets nothing from the API (no CSRF surface).
  const jar = {};
  await web(jar, 'POST', '/login', { username: 'root', password: 'root long password!' });
  const r = await fetch(`${base}/api/v1/me`, { headers: { cookie: jar.cookie } });
  assert.equal(r.status, 401);
});

test('no CORS: cross-origin browsers cannot read responses', async () => {
  const r = await fetch(`${base}/api/v1/me`, { method: 'OPTIONS', headers: { origin: 'https://evil.example', 'access-control-request-method': 'GET' } });
  assert.equal(r.headers.get('access-control-allow-origin'), null);
  const me = await api(adminToken, 'GET', '/me', undefined, { origin: 'https://evil.example' });
  assert.equal(me.headers.get('access-control-allow-origin'), null);
});

let customerId, domainId;

test('billing flow: create customer, create domain, idempotent retries', async () => {
  const user = await api(adminToken, 'POST', '/users', { username: 'dave', email: 'dave@example.com', max_domains: 2 }, { 'idempotency-key': 'order-1-user' });
  assert.equal(user.status, 201);
  customerId = user.json.data.id;
  assert.equal(user.json.data.status, 'active');
  assert.equal(user.json.data.must_change_password, true);
  assert.equal(user.json.data.temporary_password.length, 20);
  assert.equal(user.json.data.password_hash, undefined);

  // A retry with the same key replays the first answer instead of failing or duplicating.
  const retry = await api(adminToken, 'POST', '/users', { username: 'dave', email: 'dave@example.com', max_domains: 2 }, { 'idempotency-key': 'order-1-user' });
  assert.equal(retry.status, 201);
  assert.equal(retry.headers.get('idempotent-replayed'), 'true');
  assert.deepEqual(retry.json, user.json);
  assert.equal(getDb().prepare(`SELECT COUNT(*) AS n FROM users WHERE username = 'dave'`).get().n, 1);
  const stored = getDb().prepare(`SELECT response FROM idempotency_keys WHERE key = 'order-1-user'`).get().response;
  assert.ok(!stored.includes(user.json.data.temporary_password), 'replayed responses are encrypted at rest');

  const misuse = await api(adminToken, 'POST', '/users', { username: 'erin', email: 'erin@example.com' }, { 'idempotency-key': 'order-1-user' });
  assert.equal(misuse.status, 422);
  assert.equal(misuse.json.error.code, 'idempotency_key_reused');

  const domain = await api(adminToken, 'POST', '/domains', { name: 'dave-shop.com', owner_id: customerId, php_version: '8.3' }, { 'idempotency-key': 'order-1-domain' });
  assert.equal(domain.status, 201);
  domainId = domain.json.data.id;
  assert.equal(domain.json.data.owner, 'dave');
  assert.equal(domain.json.data.ssl_enabled, false);

  const patched = await api(adminToken, 'PATCH', `/domains/${domainId}`, { ssl_enabled: true, force_https: true });
  assert.equal(patched.json.data.ssl_enabled, true);
  assert.equal(patched.json.data.php_version, '8.3', 'PATCH leaves other fields alone');

  const listed = await api(adminToken, 'GET', `/domains?owner_id=${customerId}`);
  assert.deepEqual(listed.json.data.map((d) => d.name), ['dave-shop.com']);

  const dup = await api(adminToken, 'POST', '/domains', { name: 'dave-shop.com', owner_id: customerId });
  assert.equal(dup.status, 409);
  assert.equal(dup.json.error.code, 'conflict');

  const log = getDb().prepare(`SELECT source FROM audit_log WHERE action = 'domain.create' AND target = 'dave-shop.com'`).get();
  assert.equal(log.source, 'api');
});

test('suspending an account takes its sites offline and blocks its tokens', async () => {
  // Dave signs in once, sets his own password, and makes a token for himself.
  const temp = (await api(adminToken, 'POST', `/users/${customerId}/reset-password`)).json.data.temporary_password;
  const jar = {};
  await web(jar, 'POST', '/login', { username: 'dave', password: temp });
  await web(jar, 'GET', '/account/password');
  await web(jar, 'POST', '/account/password', { current: temp, password: 'a sturdy pass phrase', confirm: 'a sturdy pass phrase' });
  const daveToken = (await tokenFor('dave', {}, 'a sturdy pass phrase')).token;
  assert.equal((await api(daveToken, 'GET', '/me')).json.data.username, 'dave');

  const conf = () => fs.readFileSync(path.join(dataDir, 'generated', 'nginx', 'dave-shop.com.conf'), 'utf8');
  assert.ok(!conf().includes('return 503'));
  const s = await api(adminToken, 'POST', `/users/${customerId}/suspend`);
  assert.equal(s.json.data.status, 'suspended');
  assert.ok(conf().includes('return 503'), 'site is offline');
  assert.equal((await api(daveToken, 'GET', '/me')).status, 401, 'token stops working');
  assert.equal((await api(adminToken, 'GET', `/domains/${domainId}`)).json.data.status, 'active', 'domain keeps its own status');

  await api(adminToken, 'POST', `/users/${customerId}/unsuspend`);
  assert.ok(!conf().includes('return 503'), 'site is back');
  assert.equal((await api(daveToken, 'GET', '/me')).status, 200);
});

test('customer tokens only reach the customer’s own things', async () => {
  const carol = (await tokenFor('carol')).token;
  assert.equal((await api(carol, 'GET', '/users')).status, 404);
  assert.equal((await api(carol, 'GET', `/users/${customerId}`)).status, 404);
  assert.equal((await api(carol, 'GET', '/server')).status, 404);
  assert.equal((await api(carol, 'GET', `/domains/${domainId}`)).status, 404);
  assert.equal((await api(carol, 'DELETE', `/domains/${domainId}`)).status, 404);
  assert.equal((await api(carol, 'GET', `/domains/${domainId}/files`)).status, 404);
  assert.equal((await api(carol, 'POST', `/domains/${domainId}/mailboxes`, { local_part: 'x', password: 'carol was here ok' })).status, 404);
  assert.equal((await api(carol, 'POST', '/domains', { name: 'carol-steals.com', owner_id: customerId })).status, 403);
  assert.equal((await api(carol, 'POST', `/users/${customerId}/suspend`)).status, 404);
  assert.deepEqual((await api(carol, 'GET', `/domains?owner_id=${customerId}`)).json.data, []);
  const own = await api(carol, 'POST', '/domains', { name: 'carol.dev' });
  assert.equal(own.status, 201);
  assert.equal((await api(carol, 'POST', `/domains/${own.json.data.id}/suspend`)).status, 404, 'only admins suspend');
});

test('input errors come back as structured JSON', async () => {
  const bad = await api(adminToken, 'POST', '/domains', { name: 'not a domain' });
  assert.equal(bad.status, 422);
  assert.equal(bad.json.error.code, 'validation_failed');
  assert.ok(bad.json.error.message.length > 5);
  assert.equal((await api(adminToken, 'POST', '/domains', 'name=x.com', { 'content-type': 'application/x-www-form-urlencoded' })).status, 415);
  assert.equal((await api(adminToken, 'POST', '/domains', '{"name": ')).status, 400);
  assert.equal((await api(adminToken, 'POST', '/domains', '[1,2]')).status, 400);
  assert.equal((await api(adminToken, 'POST', '/domains', { name: { $gt: '' } })).status, 422);
  assert.equal((await api(adminToken, 'POST', '/domains', '{"__proto__": {"isAdmin": true}, "name": "proto.com"}')).status, 201);
  assert.equal(({}).isAdmin, undefined, 'no prototype pollution');
  assert.equal((await api(adminToken, 'GET', '/nope')).status, 404);
  assert.equal((await api(adminToken, 'PUT', '/domains')).status, 405);
  assert.equal((await api(adminToken, 'GET', '/domains/abc')).status, 404);
});

test('files over the API stay inside the docroot', async () => {
  const put = await api(adminToken, 'PUT', `/domains/${domainId}/files/content`, { path: 'hello.php', contents: '<?php echo 1;', create: true });
  assert.equal(put.status, 200);
  assert.equal((await api(adminToken, 'GET', `/domains/${domainId}/files/content?path=hello.php`)).json.data.contents, '<?php echo 1;');
  assert.equal((await api(adminToken, 'PUT', `/domains/${domainId}/files/content`, { path: 'hello.php', contents: 'x', create: true })).status, 409);
  for (const p of ['../../secret.key', '..', 'a/../../b']) {
    assert.equal((await api(adminToken, 'GET', `/domains/${domainId}/files/content?path=${encodeURIComponent(p)}`)).status, 400, p);
    assert.equal((await api(adminToken, 'PUT', `/domains/${domainId}/files/content`, { path: p, contents: 'x' })).status, 400, p);
  }
  assert.equal((await api(adminToken, 'POST', `/domains/${domainId}/files/directories`, { path: 'assets/img' })).status, 404, 'parent must exist');
  assert.equal((await api(adminToken, 'POST', `/domains/${domainId}/files/directories`, { path: 'assets' })).status, 201);
  const listing = await api(adminToken, 'GET', `/domains/${domainId}/files`);
  assert.deepEqual(listing.json.data.entries.map((e) => e.name).sort(), ['assets', 'hello.php', 'index.html']);
  assert.equal((await api(adminToken, 'DELETE', `/domains/${domainId}/files?path=assets`)).status, 200);
});

test('databases and mailboxes: one-time passwords, no hashes in output', async () => {
  const db = await api(adminToken, 'POST', '/databases', { name: 'shop', owner_id: customerId, domain_id: domainId });
  assert.equal(db.status, 201);
  assert.equal(db.json.data.name, 'dave_shop');
  assert.equal(db.json.data.password.length, 24);
  assert.equal((await api(adminToken, 'GET', `/databases/${db.json.data.id}`)).json.data.password, undefined);

  const box = await api(adminToken, 'POST', `/domains/${domainId}/mailboxes`, { local_part: 'hello', password: 'a good mailbox pass', quota_mb: 500 });
  assert.equal(box.status, 201);
  assert.equal(box.json.data.address, 'hello@dave-shop.com');
  const changed = await api(adminToken, 'PATCH', `/domains/${domainId}/mailboxes/${box.json.data.id}`, { quota_mb: 2000 });
  assert.equal(changed.json.data.quota_mb, 2000);
  assert.ok(!JSON.stringify(changed.json).includes('scrypt'));
  const users = await api(adminToken, 'GET', '/users');
  assert.ok(!users.text.includes('scrypt') && !users.text.includes('totp_secret'));
});

test('IP allow-lists, expiry and revocation', async () => {
  const locked = await tokenFor('root', { allowed_ips: '192.0.2.10, 198.51.100.0/24' });
  assert.equal((await api(locked.token, 'GET', '/me')).status, 401);
  assert.ok(getDb().prepare(`SELECT 1 FROM audit_log WHERE action = 'api.ip_denied'`).get());
  const local = await tokenFor('root', { allowed_ips: '127.0.0.1, ::1' });
  assert.equal((await api(local.token, 'GET', '/me')).status, 200);

  const badIps = await tokenFor('root', { allowed_ips: '10.0.0.0/99' });
  assert.equal(badIps.token, undefined);

  const expiring = await tokenFor('root', { expires_in_days: '1' });
  assert.equal((await api(expiring.token, 'GET', '/me')).status, 200);
  getDb().prepare('UPDATE api_tokens SET expires_at = ? WHERE token_hash = ?').run(now() - 1, c.sha256(expiring.token));
  assert.equal((await api(expiring.token, 'GET', '/me')).status, 401);

  const id = getDb().prepare('SELECT id FROM api_tokens WHERE token_hash = ?').get(c.sha256(local.token)).id;
  await web(local.jar, 'GET', '/account');
  await web(local.jar, 'POST', `/account/tokens/${id}/revoke`, {});
  assert.equal((await api(local.token, 'GET', '/me')).status, 401);
});

test('the API reference page is generated from the route table', async () => {
  const jar = {};
  await web(jar, 'POST', '/login', { username: 'carol', password: 'carol long password!' });
  const page = await web(jar, 'GET', '/api-reference');
  assert.equal(page.status, 200);
  assert.ok(page.text.includes('/api/v1/domains/:id/mailboxes'));
  assert.ok(page.text.includes('domains \\\n  -H &quot;Authorization') || page.text.includes('domains \\\n  -H "Authorization'), 'curl example keeps its line breaks');
  assert.ok(!page.text.includes('/api/v1/users/:id/suspend'), 'customers only see endpoints they can use');
});
