import { getDb, now } from '../db.js';
import { HttpError } from '../lib/http.js';
import { domainFor, writableDomainFor } from '../lib/access.js';
import { audit } from '../lib/audit.js';
import { hashPassword } from '../lib/crypto.js';
import * as v from '../lib/validate.js';

const MAX_MAILBOXES = 100;

export function serialize(box, domain) {
  return {
    id: box.id,
    domain_id: domain.id,
    address: `${box.local_part}@${domain.name}`,
    local_part: box.local_part,
    quota_mb: box.quota_mb,
    created_at: new Date(box.created_at).toISOString(),
  };
}

export function list(actor, domainId) {
  const domain = domainFor(actor.user, domainId);
  return { domain, boxes: getDb().prepare('SELECT * FROM mailboxes WHERE domain_id = ? ORDER BY local_part').all(domain.id) };
}

function find(domain, id) {
  const box = getDb().prepare('SELECT * FROM mailboxes WHERE id = ? AND domain_id = ?').get(id, domain.id);
  if (!box) throw new HttpError(404, 'Not found.');
  return box;
}

export function get(actor, domainId, id) {
  const domain = domainFor(actor.user, domainId);
  return { domain, box: find(domain, id) };
}

export function create(actor, domainId, input) {
  const domain = writableDomainFor(actor.user, domainId);
  const db = getDb();
  const local = v.mailLocalPart(input.local_part);
  const password = v.password(input.password, { username: local });
  const quota = v.int(input.quota_mb ?? '1024', { min: 50, max: 102400, label: 'quota' });
  if (db.prepare('SELECT COUNT(*) AS n FROM mailboxes WHERE domain_id = ?').get(domain.id).n >= MAX_MAILBOXES) {
    throw new v.ValidationError(`A domain can have at most ${MAX_MAILBOXES} mailboxes.`);
  }
  if (db.prepare('SELECT 1 FROM mailboxes WHERE domain_id = ? AND local_part = ?').get(domain.id, local)) {
    throw new HttpError(409, 'That mailbox already exists.');
  }
  const id = Number(db.prepare('INSERT INTO mailboxes (domain_id, local_part, password_hash, quota_mb, created_at) VALUES (?, ?, ?, ?, ?)')
    .run(domain.id, local, hashPassword(password), quota, now()).lastInsertRowid);
  audit(actor, 'mail.create', `${local}@${domain.name}`);
  return { domain, box: find(domain, id) };
}

export function update(actor, domainId, id, input) {
  const domain = writableDomainFor(actor.user, domainId);
  const box = find(domain, id);
  const db = getDb();
  if (v.has(input, 'password')) {
    db.prepare('UPDATE mailboxes SET password_hash = ? WHERE id = ?').run(hashPassword(v.password(input.password, { username: box.local_part })), box.id);
    audit(actor, 'mail.password', `${box.local_part}@${domain.name}`);
  }
  if (v.has(input, 'quota_mb')) {
    const quota = v.int(input.quota_mb, { min: 50, max: 102400, label: 'quota' });
    db.prepare('UPDATE mailboxes SET quota_mb = ? WHERE id = ?').run(quota, box.id);
    audit(actor, 'mail.quota', `${box.local_part}@${domain.name} ${quota}MB`);
  }
  return { domain, box: find(domain, id) };
}

export function remove(actor, domainId, id) {
  const domain = writableDomainFor(actor.user, domainId);
  const box = find(domain, id);
  getDb().prepare('DELETE FROM mailboxes WHERE id = ?').run(box.id);
  audit(actor, 'mail.delete', `${box.local_part}@${domain.name}`);
  return { domain, box };
}
