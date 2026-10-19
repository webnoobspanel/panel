import { getDb, now } from '../db.js';
import { clientIp } from './http.js';

// An actor is who is doing something and from where. Services take one
// instead of a request, so the web UI, the API and the CLI share the same code.
//   { user: { id, username, role, isAdmin } | null, ip, source: 'web' | 'api' | 'cli' }

export const webActor = (req, user = req.session?.user ?? null) => ({ user, ip: clientIp(req), source: 'web' });

export function audit(actor, action, target = null) {
  getDb().prepare('INSERT INTO audit_log (user_id, username, action, target, ip, source, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(actor.user?.id ?? null, actor.user?.username ?? null, action, target === null ? null : String(target).slice(0, 300), actor.ip, actor.source, now());
}
