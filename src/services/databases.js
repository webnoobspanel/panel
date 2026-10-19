import { getDb, now } from '../db.js';
import { HttpError } from '../lib/http.js';
import { audit } from '../lib/audit.js';
import { generatePassword } from '../lib/crypto.js';
import * as v from '../lib/validate.js';
import { writeDatabaseJob } from '../provision/index.js';

const MAX_DATABASES = 20;

export const prefixFor = (username) => username.replace(/-/g, '_').slice(0, 8);

export function serialize(row) {
  return {
    id: row.id,
    name: row.name,
    user: row.db_user,
    host: 'localhost',
    owner_id: row.user_id,
    owner: row.owner,
    domain_id: row.domain_id,
    domain: row.domain ?? null,
    created_at: new Date(row.created_at).toISOString(),
  };
}

const SELECT = `SELECT db.*, u.username AS owner, d.name AS domain
  FROM databases db JOIN users u ON u.id = db.user_id LEFT JOIN domains d ON d.id = db.domain_id`;

export function list(actor, { ownerId = null } = {}) {
  const db = getDb();
  if (!actor.user.isAdmin) return db.prepare(`${SELECT} WHERE db.user_id = ? ORDER BY db.name`).all(actor.user.id);
  return ownerId === null
    ? db.prepare(`${SELECT} ORDER BY db.name`).all()
    : db.prepare(`${SELECT} WHERE db.user_id = ? ORDER BY db.name`).all(ownerId);
}

export function get(actor, id) {
  const row = getDb().prepare(`${SELECT} WHERE db.id = ?`).get(id);
  if (!row || (!actor.user.isAdmin && row.user_id !== actor.user.id)) throw new HttpError(404, 'Not found.');
  return row;
}

// Returns the generated password alongside the row. It is never stored by the panel.
export function create(actor, input) {
  const db = getDb();
  let owner = actor.user;
  if (v.has(input, 'owner_id') && input.owner_id !== '') {
    if (!actor.user.isAdmin) throw new HttpError(403, 'Only admins can create databases for someone else.');
    owner = db.prepare('SELECT id, username FROM users WHERE id = ?').get(v.int(input.owner_id, { min: 1, max: 1e12, label: 'owner' }));
    if (!owner) throw new v.ValidationError('Pick an existing owner.');
  }
  const name = `${prefixFor(owner.username)}_${v.dbIdentifier(input.name)}`;
  let domainId = null;
  if (v.has(input, 'domain_id') && input.domain_id !== '' && input.domain_id !== null) {
    domainId = v.int(input.domain_id, { min: 1, max: 1e12, label: 'domain' });
    const domain = db.prepare('SELECT user_id FROM domains WHERE id = ?').get(domainId);
    if (!domain || domain.user_id !== owner.id) throw new v.ValidationError('The domain must belong to the database owner.');
  }
  if (db.prepare('SELECT COUNT(*) AS n FROM databases WHERE user_id = ?').get(owner.id).n >= MAX_DATABASES) {
    throw new v.ValidationError(`An account can have at most ${MAX_DATABASES} databases.`);
  }
  if (db.prepare('SELECT 1 FROM databases WHERE name = ?').get(name)) throw new HttpError(409, 'A database with that name already exists.');

  const password = generatePassword(24);
  const id = Number(db.prepare('INSERT INTO databases (user_id, domain_id, name, db_user, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(owner.id, domainId, name, name, now()).lastInsertRowid);
  writeDatabaseJob('create', { name, user: name, password });
  audit(actor, 'database.create', name);
  return { row: get(actor, id), password };
}

export function resetPassword(actor, id) {
  const row = get(actor, id);
  const password = generatePassword(24);
  writeDatabaseJob('password', { name: row.name, user: row.db_user, password });
  audit(actor, 'database.password', row.name);
  return { row, password };
}

export function remove(actor, id) {
  const row = get(actor, id);
  getDb().prepare('DELETE FROM databases WHERE id = ?').run(row.id);
  writeDatabaseJob('drop', { name: row.name, user: row.db_user });
  audit(actor, 'database.delete', row.name);
  return row;
}
