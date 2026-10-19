import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.PANEL_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'wn-unit-'));
process.env.NODE_ENV = 'test';

const { html, raw } = await import('../src/lib/html.js');
const v = await import('../src/lib/validate.js');
const c = await import('../src/lib/crypto.js');
const files = await import('../src/lib/files.js');
const { nginxConfig } = await import('../src/provision/index.js');

test('html`` escapes every interpolation', () => {
  const evil = `"><script>alert(1)</script><a href='x' onclick=y>`;
  const out = String(html`<p title="${evil}">${evil}</p>`);
  assert.ok(!out.includes('<script>'));
  assert.ok(!out.includes(`"><`));
  assert.ok(!out.includes(`onclick=y`));
  assert.equal(String(html`${[html`<b>${'<i>'}</b>`, '<u>']}`), '<b>&lt;i&gt;</b>&lt;u&gt;');
  assert.equal(String(html`${raw('<br>')}`), '<br>');
  assert.equal(String(html`${null}${undefined}${false}${0}`), '0');
});

test('hostname validation rejects anything that could break a config file', () => {
  assert.equal(v.domainName('Example.COM'), 'example.com');
  assert.equal(v.domainName('xn--bcher-kva.example'), 'xn--bcher-kva.example');
  for (const bad of ['example', 'exa mple.com', 'ex;ample.com', 'example.com\nserver{', '-bad.com', 'bad-.com', '../etc.com', 'a..com', 'example.c0m', 'www.example.com', '<b>.com']) {
    assert.throws(() => v.domainName(bad), v.ValidationError, bad);
  }
});

test('nginx config refuses a domain name that did not pass validation', () => {
  assert.throws(() => nginxConfig({ name: 'evil.com; include /etc/passwd', php_version: '8.3', status: 'active' }));
  const conf = nginxConfig({ name: 'example.com', php_version: '9.9', status: 'active', ssl_enabled: 1, force_https: 1 });
  assert.ok(conf.includes('php8.4-fpm'), 'unknown PHP versions fall back to a known one');
  assert.ok(conf.includes('return 301 https://'));
});

test('passwords: policy, hashing, verification', () => {
  assert.throws(() => v.password('short'));
  assert.throws(() => v.password('aaaaaaaaaaaaaaaa'));
  assert.throws(() => v.password('password123'));
  assert.throws(() => v.password('alice-is-my-name', { username: 'alice' }));
  const hash = c.hashPassword('correct horse battery');
  assert.match(hash, /^scrypt\$32768\$8\$1\$/);
  assert.ok(c.verifyPassword('correct horse battery', hash));
  assert.ok(!c.verifyPassword('correct horse batterz', hash));
  assert.ok(!c.verifyPassword('anything', 'garbage'));
});

test('TOTP matches the RFC 6238 test vector and rejects replays', () => {
  const secret = c.base32Encode(Buffer.from('12345678901234567890'));
  assert.equal(c.hotp(c.base32Decode(secret), c.totpCounter(59_000)), '287082');
  const counter = c.verifyTotp(secret, '287082', 0, 59_000);
  assert.equal(counter, 1);
  assert.equal(c.verifyTotp(secret, '287082', counter, 59_000), null, 'same code cannot be used twice');
  assert.equal(c.verifyTotp(secret, '000000', 0, 59_000), null);
  assert.equal(c.verifyTotp(secret, '28708', 0, 59_000), null);
});

test('secrets at rest round-trip and detect tampering', () => {
  const blob = c.encryptSecret('JBSWY3DPEHPK3PXP');
  assert.equal(c.decryptSecret(blob), 'JBSWY3DPEHPK3PXP');
  const parts = blob.split('.');
  parts[3] = Buffer.from('tampered').toString('base64url');
  assert.throws(() => c.decryptSecret(parts.join('.')));
});

test('file manager cannot leave the docroot', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'wn-root-'));
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'wn-outside-'));
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'nope');
  fs.mkdirSync(path.join(root, 'sub'));

  for (const bad of ['../secret.txt', 'sub/../../x', '..', 'a\\..\\..\\x', `x\0y`, '/etc/passwd/../..', 'sub/./x']) {
    assert.throws(() => files.resolveInside(root, bad), undefined, JSON.stringify(bad));
  }
  assert.equal(files.resolveInside(root, '/sub/'), path.join(root, 'sub'));

  let symlinkOk = true;
  try { fs.symlinkSync(outside, path.join(root, 'escape'), 'junction'); } catch { symlinkOk = false; }
  if (symlinkOk) {
    assert.throws(() => files.resolveInside(root, 'escape/secret.txt'));
    assert.throws(() => files.readText(root, 'escape/secret.txt'));
    assert.equal(files.listDir(root, '').find((e) => e.name === 'escape').type, 'link');
  }

  files.writeText(root, 'sub/index.php', '<?php echo 1;', { create: true });
  assert.equal(files.readText(root, 'sub/index.php'), '<?php echo 1;');
  assert.throws(() => files.writeText(root, 'sub/index.php', 'x', { create: true }), /already exists/);
  fs.writeFileSync(path.join(root, 'bin'), Buffer.from([1, 0, 2]));
  assert.throws(() => files.readText(root, 'bin'), /Binary/);
  assert.throws(() => files.remove(root, ''), /cannot be deleted/);
});
