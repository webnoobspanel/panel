import { getDb, now } from '../db.js';
import { clientIp } from './http.js';

export function audit(req, action, target = null, user = req.session?.user) {
  getDb().prepare('INSERT INTO audit_log (user_id, username, action, target, ip, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(user?.id ?? null, user?.username ?? null, action, target === null ? null : String(target).slice(0, 300), clientIp(req), now());
}
