import { getDb, now } from '../db.js';
import { HttpError } from '../lib/http.js';
import { audit } from '../lib/audit.js';
import { generatePassword, hashPassword } from '../lib/crypto.js';
import { revokeUserSessions } from '../lib/session.js';
import * as v from '../lib/validate.js';
import { removeDomainConfig, syncDomain, writeDatabaseJob } from '../provision/index.js';

// Every function here is admin-only. Non-admins get 404, same as any other id they don't own.

export function serialize(u) {
  return {
    id: u.id,
    username: u.username,
    email: u.email,
    role: u.role,
    status: u.disabled ? 'suspended' : 'active',
    locked: u.locked_until > now(),
    two_factor: !!u.totp_enabled,
    must_change_password: !!u.must_change_password,
    max_domains: u.max_domains,
    domain_count: u.domain_count ?? undefined,
    created_at: new Date(u.created_at).toISOString(),
    last_login_at: u.last_login_at ? new Date(u.last_login_at).toISOString() : null,
  };
}

function requireAdmin(actor) {
  if (!actor.user?.isAdmin) throw new HttpError(404, 'Not found.');
}

const SELECT = `SELECT u.*, (SELECT COUNT(*) FROM domains d WHERE d.user_id = u.id) AS domain_count FROM users u`;

export function list(actor) {
  requireAdmin(actor);
  return getDb().prepare(`${SELECT} ORDER BY u.role, u.username`).all();
}

export function get(actor, id) {
  requireAdmin(actor);
  const row = getDb().prepare(`${SELECT} WHERE u.id = ?`).get(id);
  if (!row) throw new HttpError(404, 'Not found.');
  return row;
}

// Admins can't suspend, delete or reset themselves through these endpoints.
function other(actor, id) {
  const row = get(actor, id);
  if (row.id === actor.user.id) throw new v.ValidationError('Use the Account page to change your own account.');
  return row;
}

// If no password is given, a temporary one is generated and must be changed at first sign-in.
export function create(actor, input) {
  requireAdmin(actor);
  const db = getDb();
  const username = v.username(input.username);
  const email = v.email(input.email);
  const role = v.has(input, 'role') ? v.oneOf(input.role, ['customer', 'admin'], 'role') : 'customer';
  const maxDomains = v.has(input, 'max_domains') && input.max_domains !== '' ? v.int(input.max_domains, { min: 0, max: 1000, label: 'domain limit' }) : 5;
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) throw new HttpError(409, 'That username is taken.');

  const chosen = v.has(input, 'password') && input.password !== '';
  const password = chosen ? v.password(input.password, { username }) : generatePassword(20);
  const id = Number(db.prepare(`INSERT INTO users (username, email, password_hash, role, must_change_password, max_domains, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)`).run(username, email, hashPassword(password), role, chosen ? 0 : 1, maxDomains, now()).lastInsertRowid);
  audit(actor, 'user.create', `${username} (${role})`);
  return { row: get(actor, id), password: chosen ? null : password };
}

export function update(actor, id, input) {
  const row = get(actor, id);
  const db = getDb();
  const email = v.has(input, 'email') ? v.email(input.email) : row.email;
  const maxDomains = v.has(input, 'max_domains') ? v.int(input.max_domains, { min: 0, max: 1000, label: 'domain limit' }) : row.max_domains;
  db.prepare('UPDATE users SET email = ?, max_domains = ? WHERE id = ?').run(email, maxDomains, row.id);
  audit(actor, 'user.update', `${row.username} max_domains=${maxDomains}`);
  return get(actor, id);
}

// Suspending signs the user out everywhere and takes all of their sites offline.
export function setSuspended(actor, id, suspended) {
  const row = other(actor, id);
  const db = getDb();
  db.prepare('UPDATE users SET disabled = ? WHERE id = ?').run(suspended ? 1 : 0, row.id);
  if (suspended) revokeUserSessions(row.id);
  for (const d of db.prepare('SELECT id FROM domains WHERE user_id = ?').all(row.id)) syncDomain(d.id);
  audit(actor, suspended ? 'user.suspend' : 'user.unsuspend', row.username);
  return get(actor, id);
}

export function resetPassword(actor, id) {
  const row = other(actor, id);
  const password = generatePassword(20);
  getDb().prepare('UPDATE users SET password_hash = ?, must_change_password = 1, failed_logins = 0, locked_until = 0 WHERE id = ?').run(hashPassword(password), row.id);
  revokeUserSessions(row.id);
  audit(actor, 'user.password_reset', row.username);
  return { row: get(actor, id), password };
}

export function unlock(actor, id) {
  const row = other(actor, id);
  getDb().prepare('UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?').run(row.id);
  audit(actor, 'user.unlock', row.username);
  return get(actor, id);
}

export function remove(actor, id) {
  const row = other(actor, id);
  const db = getDb();
  const domains = db.prepare('SELECT name FROM domains WHERE user_id = ?').all(row.id);
  const databases = db.prepare('SELECT name, db_user FROM databases WHERE user_id = ?').all(row.id);
  db.prepare('DELETE FROM users WHERE id = ?').run(row.id);
  for (const d of domains) removeDomainConfig(d.name);
  for (const d of databases) writeDatabaseJob('drop', { name: d.name, user: d.db_user });
  audit(actor, 'user.delete', `${row.username} (${domains.length} domains)`);
  return row;
}
