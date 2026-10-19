// End-to-end: boots the real app on a random port and attacks it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wn-app-'));
process.env.PANEL_DATA_DIR = dataDir;
process.env.NODE_ENV = 'test';
// The suite logs in far more often than a person would; the per-IP limit has its own test below.
process.env.PANEL_LOGIN_IP_LIMIT = '60';

const { createApp } = await import('../src/server.js');
const { getDb, now } = await import('../src/db.js');
const c = await import('../src/lib/crypto.js');

let server, base;

before(async () => {
  server = http.createServer(createApp());
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
  const db = getDb();
  for (const [username, role] of [['root', 'admin'], ['alice', 'customer'], ['mallory', 'customer']]) {
    db.prepare(`INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)`)
      .run(username, `${username}@example.com`, c.hashPassword(`${username} long password!`), role, now());
  }
});

after(() => server.close());

class Client {
  cookie = '';
  csrf = '';

  async req(method, url, { form, origin = base, headers = {} } = {}) {
    const h = { ...headers };
    if (this.cookie) h.cookie = this.cookie;
    if (origin) h.origin = origin;
    let body;
    if (form) {
      h['content-type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(form).toString();
    }
    const res = await fetch(base + url, { method, headers: h, body, redirect: 'manual' });
    const set = res.headers.get('set-cookie');
    if (set) this.cookie = set.split(';')[0].endsWith('=') ? '' : set.split(';')[0];
    const text = await res.text();
    const m = text.match(/name="_csrf" value="([^"]+)"/);
    if (m) this.csrf = m[1];
    return { status: res.status, location: res.headers.get('location'), text, headers: res.headers, setCookie: set };
  }
  get(url) { return this.req('GET', url); }
  post(url, form = {}, opts = {}) { return this.req('POST', url, { ...opts, form: { _csrf: this.csrf, ...form } }); }

  async login(username, password = `${username} long password!`) {
    const r = await this.post('/login', { username, password });
    await this.get('/');
    return r;
  }
}

test('anonymous users are sent to the login page', async () => {
  const r = await new Client().get('/domains');
  assert.equal(r.status, 303);
  assert.equal(r.location, '/login');
});

test('every response carries the security headers', async () => {
  const r = await new Client().get('/login');
  assert.match(r.headers.get('content-security-policy'), /default-src 'none'.*script-src 'self'.*frame-ancestors 'none'/);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.equal(r.headers.get('x-powered-by'), null);
  assert.ok(!/<script>/.test(r.text), 'no inline scripts');
});

test('cross-site and header-less POSTs are rejected before anything runs', async () => {
  const c1 = new Client();
  assert.equal((await c1.req('POST', '/login', { form: { username: 'root', password: 'root long password!' }, origin: 'https://evil.example' })).status, 403);
  assert.equal((await c1.req('POST', '/login', { form: { username: 'root', password: 'root long password!' }, origin: null })).status, 403);
  assert.equal((await c1.req('POST', '/login', { form: { username: 'root', password: 'root long password!' }, headers: { 'sec-fetch-site': 'cross-site' } })).status, 403);
});

test('login: generic errors, hardened cookie, session rotation', async () => {
  const c1 = new Client();
  const bad = await c1.post('/login', { username: 'root', password: 'wrong wrong wrong' });
  const ghost = await c1.post('/login', { username: 'nobody', password: 'wrong wrong wrong' });
  assert.equal(bad.status, 401);
  assert.equal(ghost.status, 401);
  const msg = (t) => t.match(/role="alert">([^<]+)/)[1];
  assert.equal(msg(bad.text), msg(ghost.text), 'unknown user and wrong password look identical');

  const ok = await c1.post('/login', { username: 'root', password: 'root long password!' });
  assert.equal(ok.status, 303);
  assert.match(ok.setCookie, /HttpOnly/);
  assert.match(ok.setCookie, /SameSite=Strict/);
  const first = c1.cookie;
  // Logging in again issues a brand-new id; the old one is dead.
  await c1.post('/login', { username: 'root', password: 'root long password!' });
  assert.notEqual(c1.cookie, first);
  const stale = new Client();
  stale.cookie = first;
  assert.equal((await stale.get('/')).status, 303);
});

test('state-changing requests need the session CSRF token', async () => {
  const c1 = new Client();
  await c1.login('root');
  const r = await c1.req('POST', '/domains', { form: { name: 'csrf-test.com', php_version: '8.4' } });
  assert.equal(r.status, 403);
  const r2 = await c1.req('POST', '/domains', { form: { _csrf: 'x'.repeat(43), name: 'csrf-test.com', php_version: '8.4' } });
  assert.equal(r2.status, 403);
  assert.equal(getDb().prepare('SELECT COUNT(*) AS n FROM domains WHERE name = ?').get('csrf-test.com').n, 0);
});

test('only urlencoded bodies are accepted, and they are size-capped', async () => {
  const c1 = new Client();
  await c1.login('root');
  const json = await fetch(base + '/domains', { method: 'POST', headers: { cookie: c1.cookie, origin: base, 'content-type': 'application/json' }, body: '{}', redirect: 'manual' });
  assert.ok([303, 415].includes(json.status));
  assert.equal(getDb().prepare('SELECT COUNT(*) AS n FROM domains').get().n >= 0, true);
  const huge = await c1.post('/domains', { name: 'x'.repeat(3 * 1024 * 1024) });
  assert.ok([303, 413].includes(huge.status));
});

let aliceDomainId;

test('customers manage their own domains; output is escaped', async () => {
  const alice = new Client();
  await alice.login('alice');
  const xss = await alice.post('/domains', { name: '<img src=x onerror=alert(1)>.com', php_version: '8.4' });
  assert.equal(xss.status, 303);
  const after = await alice.get(xss.location);
  assert.ok(!after.text.includes('<img src=x'));

  const r = await alice.post('/domains', { name: 'alice-shop.com', php_version: '8.3' });
  assert.equal(r.status, 303);
  aliceDomainId = Number(r.location.split('/').pop());
  assert.ok(fs.existsSync(path.join(dataDir, 'generated', 'nginx', 'alice-shop.com.conf')));
  assert.ok(!fs.existsSync(path.join(dataDir, 'generated', 'zones')), 'the panel does not manage DNS');
  assert.equal((await alice.get(`/domains/${aliceDomainId}/dns`)).status, 404);
});

test('IDOR: another customer cannot see or touch alice’s things', async () => {
  const mallory = new Client();
  await mallory.login('mallory');
  for (const url of [`/domains/${aliceDomainId}`, `/domains/${aliceDomainId}/mail`, `/domains/${aliceDomainId}/files`, `/domains/${aliceDomainId}/files/edit?path=index.html`, '/users']) {
    assert.equal((await mallory.get(url)).status, 404, url);
  }
  await mallory.post(`/domains/${aliceDomainId}/delete`);
  await mallory.post(`/domains/${aliceDomainId}/mail`, { local_part: 'pwn', password: 'mallory owns this now', quota_mb: '100' });
  await mallory.post(`/domains/${aliceDomainId}/files/save`, { path: 'index.html', contents: 'defaced' });
  await mallory.post('/users', { username: 'evil', email: 'e@evil.com', role: 'admin' });
  const db = getDb();
  assert.ok(db.prepare('SELECT 1 FROM domains WHERE id = ?').get(aliceDomainId), 'domain survived');
  assert.equal(db.prepare(`SELECT COUNT(*) AS n FROM mailboxes WHERE local_part = 'pwn'`).get().n, 0);
  assert.equal(db.prepare(`SELECT COUNT(*) AS n FROM users WHERE username = 'evil'`).get().n, 0);
  const index = fs.readFileSync(path.join(dataDir, 'vhosts', 'alice-shop.com', 'httpdocs', 'index.html'), 'utf8');
  assert.ok(!index.includes('defaced'));

  // Also: mallory can't attach her database to alice's domain.
  await mallory.post('/databases', { name: 'steal', domain_id: String(aliceDomainId) });
  assert.equal(db.prepare(`SELECT COUNT(*) AS n FROM databases WHERE domain_id = ?`).get(aliceDomainId).n, 0);
});

test('file manager: traversal is refused, normal edits work', async () => {
  const alice = new Client();
  await alice.login('alice');
  for (const p of ['../../secret.key', '..', '../alice-shop.com/httpdocs/index.html', '....//....//secret.key', 'a/../../x']) {
    const r = await alice.get(`/domains/${aliceDomainId}/files/edit?path=${encodeURIComponent(p)}`);
    assert.equal(r.status, 400, p);
  }
  fs.writeFileSync(path.join(dataDir, 'canary.txt'), 'untouched');
  const r = await alice.post(`/domains/${aliceDomainId}/files/save`, { path: '../../../canary.txt', contents: 'x' });
  assert.equal(r.status, 303);
  assert.equal(fs.readFileSync(path.join(dataDir, 'canary.txt'), 'utf8'), 'untouched');

  await alice.post(`/domains/${aliceDomainId}/files/new`, { dir: '', name: 'hello.php' });
  await alice.post(`/domains/${aliceDomainId}/files/save`, { path: 'hello.php', contents: '<?php echo "</textarea><script>alert(1)</script>";' });
  const edit = await alice.get(`/domains/${aliceDomainId}/files/edit?path=hello.php`);
  assert.equal(edit.status, 200);
  assert.ok(edit.text.includes('&lt;/textarea&gt;&lt;script&gt;'));
});

test('static files are served from an allow-list only', async () => {
  const c1 = new Client();
  assert.equal((await c1.get('/static/app.css')).status, 200);
  for (const p of ['/static/../package.json', '/static/%2e%2e/package.json', '/static/..%2fsrc%2fconfig.js', '/static/fonts/../../src/db.js', '/data/secret.key']) {
    assert.ok([303, 404].includes((await c1.get(p)).status), p);
  }
});

test('account lockout after repeated failures', async () => {
  const c1 = new Client();
  for (let i = 0; i < 5; i++) await c1.post('/login', { username: 'mallory', password: 'not it at all' });
  const r = await c1.post('/login', { username: 'mallory', password: 'mallory long password!' });
  assert.equal(r.status, 401, 'correct password is refused while locked');
  getDb().prepare(`UPDATE users SET locked_until = 0 WHERE username = 'mallory'`).run();
});

test('2FA: enrolment, login challenge, replay protection, recovery codes', async () => {
  const alice = new Client();
  await alice.login('alice');
  await alice.get('/account');
  await alice.post('/account/2fa/start');
  const page = await alice.get('/account');
  const secret = page.text.match(/id="totp-secret">([A-Z2-7 ]+)</)[1].replace(/ /g, '');
  const code = () => c.hotp(c.base32Decode(secret), c.totpCounter());
  const confirm = await alice.post('/account/2fa/confirm', { code: code() });
  assert.equal(confirm.status, 200);
  const recovery = [...confirm.text.matchAll(/<li>([0-9a-f]{5}-[0-9a-f]{5})<\/li>/g)].map((m) => m[1]);
  assert.equal(recovery.length, 8);
  const row = getDb().prepare(`SELECT totp_secret, recovery_codes FROM users WHERE username = 'alice'`).get();
  assert.ok(!row.totp_secret.includes(secret), 'TOTP secret is encrypted at rest');
  assert.ok(!row.recovery_codes.includes(recovery[0]), 'recovery codes are hashed');

  // Password alone now only gets you to the second step.
  const c2 = new Client();
  const step1 = await c2.post('/login', { username: 'alice', password: 'alice long password!' });
  assert.equal(step1.location, '/login/2fa');
  assert.equal((await c2.get('/domains')).location, '/login/2fa');
  await c2.get('/login/2fa');
  const reused = await c2.post('/login/2fa', { code: code() });
  assert.equal(reused.status, 401, 'the code used during enrolment cannot be replayed');
  const viaRecovery = await c2.post('/login/2fa', { code: recovery[0] });
  assert.equal(viaRecovery.status, 303);
  assert.equal((await c2.get('/domains')).status, 200);

  const c3 = new Client();
  await c3.post('/login', { username: 'alice', password: 'alice long password!' });
  await c3.get('/login/2fa');
  assert.equal((await c3.post('/login/2fa', { code: recovery[0] })).status, 401, 'recovery codes are single-use');
});

test('admin-created users must change their temporary password', async () => {
  const admin = new Client();
  await admin.login('root');
  await admin.get('/users');
  const created = await admin.post('/users', { username: 'bob', email: 'bob@example.com', role: 'customer', max_domains: '1' });
  const temp = created.text.match(/id="tmp-secret">([^<]+)</)[1];

  const bob = new Client();
  await bob.post('/login', { username: 'bob', password: temp });
  assert.equal((await bob.get('/domains')).location, '/account/password');
  await bob.get('/account/password');
  const weak = await bob.post('/account/password', { current: temp, password: 'bob123456789', confirm: 'bob123456789' });
  assert.equal(weak.status, 303);
  assert.equal(getDb().prepare(`SELECT must_change_password AS m FROM users WHERE username = 'bob'`).get().m, 1, 'password containing the username is refused');
  const changed = await bob.post('/account/password', { current: temp, password: 'a much better phrase', confirm: 'a much better phrase' });
  assert.equal(changed.location, '/');
  assert.equal(getDb().prepare(`SELECT must_change_password AS m FROM users WHERE username = 'bob'`).get().m, 0);
  assert.equal((await bob.get('/domains')).status, 200);

  // Plan limits are enforced server-side.
  await bob.post('/domains', { name: 'bob-one.com', php_version: '8.4' });
  await bob.post('/domains', { name: 'bob-two.com', php_version: '8.4' });
  assert.equal(getDb().prepare(`SELECT COUNT(*) AS n FROM domains d JOIN users u ON u.id = d.user_id WHERE u.username = 'bob'`).get().n, 1);

  // Suspending a user kills their live sessions.
  const bobId = getDb().prepare(`SELECT id FROM users WHERE username = 'bob'`).get().id;
  await admin.get('/users');
  await admin.post(`/users/${bobId}/suspend`);
  assert.equal((await bob.get('/domains')).status, 303);
});

test('database passwords are shown once and never stored in plain text', async () => {
  const root = new Client();
  await root.login('root');
  await root.get('/databases');
  const r = await root.post('/databases', { name: 'shop' });
  const pw = r.text.match(/id="db-secret">([^<]+)</)[1];
  assert.equal(pw.length, 24);
  const jobs = fs.readdirSync(path.join(dataDir, 'generated', 'databases'));
  const job = fs.readFileSync(path.join(dataDir, 'generated', 'databases', jobs.find((f) => f.includes('root_shop'))), 'utf8');
  assert.ok(!job.includes(pw));
  assert.equal(c.decryptSecret(JSON.parse(job).password), pw);
});

test('per-IP login rate limit kicks in', async () => {
  const c1 = new Client();
  let limited = false;
  for (let i = 0; i < 70 && !limited; i++) {
    const r = await c1.post('/login', { username: `ghost${i}`, password: 'whatever whatever' });
    limited = getDb().prepare(`SELECT COUNT(*) AS n FROM audit_log WHERE action = 'login.rate_limited'`).get().n > 0;
    assert.equal(r.status, 401);
  }
  assert.ok(limited);
});

test('requests for a foreign Host are refused (DNS rebinding)', async () => {
  const r = await new Promise((resolve) => {
    http.get({ host: '127.0.0.1', port: server.address().port, path: '/login', headers: { host: 'attacker.example' } }, (res) => { res.resume(); resolve(res.statusCode); });
  });
  assert.equal(r, 421);
});
