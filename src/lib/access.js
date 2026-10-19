import { getDb } from '../db.js';
import { HttpError } from './http.js';

// Object-level authorization. Customers only ever see their own rows; anything
// else is a 404 so ids can't be used to probe what exists.

export function domainFor(user, domainId) {
  const row = getDb().prepare(`
    SELECT d.*, u.username AS owner FROM domains d JOIN users u ON u.id = d.user_id WHERE d.id = ?`).get(domainId);
  if (!row || (!user.isAdmin && row.user_id !== user.id)) throw new HttpError(404, 'Not found.');
  return row;
}

export function writableDomainFor(user, domainId) {
  const domain = domainFor(user, domainId);
  if (domain.status === 'suspended' && !user.isAdmin) throw new HttpError(403, 'This domain is suspended. Contact your administrator.');
  return domain;
}

export function domainsFor(user) {
  const db = getDb();
  const sql = `SELECT d.*, u.username AS owner,
      (SELECT COUNT(*) FROM mailboxes m WHERE m.domain_id = d.id) AS mailbox_count
    FROM domains d JOIN users u ON u.id = d.user_id`;
  return user.isAdmin
    ? db.prepare(`${sql} ORDER BY d.name`).all()
    : db.prepare(`${sql} WHERE d.user_id = ? ORDER BY d.name`).all(user.id);
}

export function requireAdmin(user) {
  if (!user.isAdmin) throw new HttpError(404, 'Not found.');
}
