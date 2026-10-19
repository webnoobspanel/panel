import net from 'node:net';
import { getDb, now } from '../db.js';
import { HttpError } from '../lib/http.js';
import { audit } from '../lib/audit.js';
import { randomToken, sha256 } from '../lib/crypto.js';
import * as v from '../lib/validate.js';

// API tokens act as the user who created them, with exactly that user's permissions.
// Format: wn_<43 base64url chars>. Only the SHA-256 is stored; the token is shown once.

const TOKEN_RE = /^wn_[A-Za-z0-9_-]{43}$/;
const MAX_TOKENS = 20;

export function serialize(t) {
  return {
    id: t.id,
    name: t.name,
    prefix: t.prefix,
    allowed_ips: JSON.parse(t.allowed_ips),
    created_at: new Date(t.created_at).toISOString(),
    expires_at: t.expires_at ? new Date(t.expires_at).toISOString() : null,
    last_used_at: t.last_used_at ? new Date(t.last_used_at).toISOString() : null,
    last_used_ip: t.last_used_ip,
  };
}

// "203.0.113.5, 198.51.100.0/24, 2001:db8::/32" -> validated list
export function parseAllowedIps(value) {
  const items = (Array.isArray(value) ? value : String(value ?? '').split(/[\s,]+/)).map((s) => String(s).trim()).filter(Boolean);
  if (items.length > 20) throw new v.ValidationError('At most 20 IP entries per token.');
  return items.map((item) => {
    const [ip, bits, extra] = item.split('/');
    const family = net.isIP(ip);
    const max = family === 4 ? 32 : 128;
    if (!family || extra !== undefined || (bits !== undefined && !(/^\d{1,3}$/.test(bits) && Number(bits) <= max))) {
      throw new v.ValidationError(`"${item.slice(0, 60)}" is not an IP address or CIDR range.`);
    }
    return bits === undefined ? ip.toLowerCase() : `${ip.toLowerCase()}/${Number(bits)}`;
  });
}

function ipAllowed(ip, allowed) {
  if (!allowed.length) return true;
  const addr = ip.startsWith('::ffff:') && net.isIPv4(ip.slice(7)) ? ip.slice(7) : ip;
  const list = new net.BlockList();
  for (const entry of allowed) {
    const [base, bits] = entry.split('/');
    const type = net.isIPv4(base) ? 'ipv4' : 'ipv6';
    if (bits === undefined) list.addAddress(base, type);
    else list.addSubnet(base, Number(bits), type);
  }
  return list.check(addr, net.isIPv4(addr) ? 'ipv4' : 'ipv6');
}

export function list(actor) {
  return getDb().prepare('SELECT * FROM api_tokens WHERE user_id = ? ORDER BY id DESC').all(actor.user.id);
}

export function create(actor, input) {
  const db = getDb();
  const name = String(input.name ?? '').trim();
  if (!/^[\w .-]{1,60}$/.test(name)) throw new v.ValidationError('Token names are 1–60 letters, numbers, spaces, dots, dashes or underscores.');
  const allowed = parseAllowedIps(input.allowed_ips);
  const days = v.has(input, 'expires_in_days') && input.expires_in_days !== '' ? v.int(input.expires_in_days, { min: 1, max: 3650, label: 'expiry' }) : null;
  if (db.prepare('SELECT COUNT(*) AS n FROM api_tokens WHERE user_id = ?').get(actor.user.id).n >= MAX_TOKENS) {
    throw new v.ValidationError(`You can have at most ${MAX_TOKENS} API tokens.`);
  }
  const token = `wn_${randomToken(32)}`;
  const t = now();
  const id = Number(db.prepare(`INSERT INTO api_tokens (user_id, name, token_hash, prefix, allowed_ips, created_at, expires_at)
                                VALUES (?, ?, ?, ?, ?, ?, ?)`)
    .run(actor.user.id, name, sha256(token), token.slice(0, 10), JSON.stringify(allowed), t, days ? t + days * 86400_000 : null).lastInsertRowid);
  audit(actor, 'api_token.create', `${name} (${token.slice(0, 10)}…)${allowed.length ? ' ips=' + allowed.join(',') : ''}`);
  return { row: db.prepare('SELECT * FROM api_tokens WHERE id = ?').get(id), token };
}

export function revoke(actor, id) {
  const db = getDb();
  const row = db.prepare('SELECT * FROM api_tokens WHERE id = ? AND user_id = ?').get(id, actor.user.id);
  if (!row) throw new HttpError(404, 'Not found.');
  db.prepare('DELETE FROM api_tokens WHERE id = ?').run(row.id);
  audit(actor, 'api_token.revoke', `${row.name} (${row.prefix}…)`);
  return row;
}

// Returns { token, user } or throws 401. Same error for every failure mode.
export function authenticate(header, ip) {
  const fail = () => { throw new HttpError(401, 'Missing or invalid API token.'); };
  const m = /^Bearer (\S+)$/.exec(String(header ?? ''));
  if (!m || !TOKEN_RE.test(m[1])) fail();
  const db = getDb();
  const row = db.prepare(`SELECT t.*, u.username, u.email, u.role, u.disabled
                          FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?`).get(sha256(m[1]));
  const t = now();
  if (!row || row.disabled || (row.expires_at && row.expires_at <= t)) fail();
  if (!ipAllowed(ip, JSON.parse(row.allowed_ips))) {
    audit({ user: { id: row.user_id, username: row.username }, ip, source: 'api' }, 'api.ip_denied', `${row.name} (${row.prefix}…)`);
    fail();
  }
  if (!row.last_used_at || t - row.last_used_at > 60_000 || row.last_used_ip !== ip) {
    db.prepare('UPDATE api_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?').run(t, ip, row.id);
  }
  return {
    token: { id: row.id, name: row.name },
    user: { id: row.user_id, username: row.username, email: row.email, role: row.role, isAdmin: row.role === 'admin' },
  };
}
