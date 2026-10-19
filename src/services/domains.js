import { config } from '../config.js';
import { getDb, now, tx } from '../db.js';
import { HttpError } from '../lib/http.js';
import { domainFor, domainsFor, writableDomainFor } from '../lib/access.js';
import { audit } from '../lib/audit.js';
import * as v from '../lib/validate.js';
import { createDocroot, docroot, removeDomainConfig, syncDomain } from '../provision/index.js';

export function serialize(d) {
  return {
    id: d.id,
    name: d.name,
    owner_id: d.user_id,
    owner: d.owner,
    php_version: d.php_version,
    ssl_enabled: !!d.ssl_enabled,
    force_https: !!d.force_https,
    status: d.status,
    mailbox_count: d.mailbox_count ?? undefined,
    docroot: docroot(d.name),
    server_ip: config.serverIp,
    created_at: new Date(d.created_at).toISOString(),
  };
}

export function list(actor, { ownerId = null } = {}) {
  const rows = domainsFor(actor.user);
  return ownerId === null ? rows : rows.filter((d) => d.user_id === ownerId);
}

export const get = (actor, id) => domainFor(actor.user, id);

export function create(actor, input) {
  const db = getDb();
  const user = actor.user;
  const name = v.domainName(input.name);
  const php = v.has(input, 'php_version') ? v.oneOf(input.php_version, config.phpVersions, 'PHP version') : config.phpVersions.at(-1);
  let ownerId = user.id;
  if (v.has(input, 'owner_id') && input.owner_id !== '') {
    if (!user.isAdmin) throw new HttpError(403, 'Only admins can create domains for someone else.');
    ownerId = v.int(input.owner_id, { min: 1, max: 1e12, label: 'owner' });
  }

  const id = tx(() => {
    const owner = db.prepare('SELECT max_domains, role FROM users WHERE id = ?').get(ownerId);
    if (!owner) throw new v.ValidationError('Pick an existing owner.');
    const count = db.prepare('SELECT COUNT(*) AS n FROM domains WHERE user_id = ?').get(ownerId).n;
    if (owner.role !== 'admin' && count >= owner.max_domains) throw new v.ValidationError(`This plan allows ${owner.max_domains} domains.`);
    if (db.prepare('SELECT 1 FROM domains WHERE name = ?').get(name)) throw new HttpError(409, 'That domain is already on this server.');
    return Number(db.prepare('INSERT INTO domains (user_id, name, php_version, created_at) VALUES (?, ?, ?, ?)').run(ownerId, name, php, now()).lastInsertRowid);
  });

  createDocroot(name);
  syncDomain(id);
  audit(actor, 'domain.create', name);
  return domainFor(user, id);
}

// Partial update: only the fields present in `input` change.
export function update(actor, id, input) {
  const domain = writableDomainFor(actor.user, id);
  const php = v.has(input, 'php_version') ? v.oneOf(input.php_version, config.phpVersions, 'PHP version') : domain.php_version;
  const ssl = v.has(input, 'ssl_enabled') ? v.bool(input.ssl_enabled, 'ssl_enabled') : domain.ssl_enabled;
  const force = ssl ? (v.has(input, 'force_https') ? v.bool(input.force_https, 'force_https') : domain.force_https) : 0;
  getDb().prepare('UPDATE domains SET php_version = ?, ssl_enabled = ?, force_https = ? WHERE id = ?').run(php, ssl, force, domain.id);
  syncDomain(domain.id);
  audit(actor, 'domain.settings', `${domain.name} php=${php} ssl=${ssl} force_https=${force}`);
  return domainFor(actor.user, id);
}

export function setStatus(actor, id, status) {
  if (!actor.user.isAdmin) throw new HttpError(404, 'Not found.');
  const domain = domainFor(actor.user, id);
  const s = v.oneOf(status, ['active', 'suspended'], 'status');
  getDb().prepare('UPDATE domains SET status = ? WHERE id = ?').run(s, domain.id);
  syncDomain(domain.id);
  audit(actor, `domain.${s === 'active' ? 'unsuspend' : 'suspend'}`, domain.name);
  return domainFor(actor.user, id);
}

export function remove(actor, id) {
  const domain = writableDomainFor(actor.user, id);
  getDb().prepare('DELETE FROM domains WHERE id = ?').run(domain.id);
  removeDomainConfig(domain.name);
  audit(actor, 'domain.delete', domain.name);
  return domain;
}
