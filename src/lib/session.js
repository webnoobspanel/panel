import { config } from '../config.js';
import { getDb, now } from '../db.js';
import { randomToken, sha256, safeEqual } from './crypto.js';
import { isSecureRequest, parseCookies, clientIp, HttpError } from './http.js';

// The browser holds a random 256-bit token; the database only stores its SHA-256,
// so a leaked database backup doesn't hand out live sessions.

const cookieName = (secure) => (secure ? '__Host-wn_session' : 'wn_session');

function setCookie(req, res, value, maxAgeSec) {
  const secure = isSecureRequest(req);
  const parts = [
    `${cookieName(secure)}=${value}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    `Max-Age=${maxAgeSec}`,
  ];
  if (secure) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function loadSession(req) {
  const token = parseCookies(req.headers.cookie).get(cookieName(isSecureRequest(req)));
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const db = getDb();
  const idHash = sha256(token);
  const row = db.prepare(`
    SELECT s.*, u.username, u.email, u.role, u.disabled, u.must_change_password, u.totp_enabled
    FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?`).get(idHash);
  if (!row) return null;

  const t = now();
  const ttl = row.stage === 'mfa' ? config.session.mfaPendingMs : config.session.idleMs;
  if (row.disabled || t - row.last_seen > ttl || t - row.created_at > config.session.absoluteMs) {
    db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(idHash);
    return null;
  }
  // Touch at most once a minute to keep writes down.
  if (t - row.last_seen > 60_000) db.prepare('UPDATE sessions SET last_seen = ? WHERE id_hash = ?').run(t, idHash);

  return {
    idHash,
    stage: row.stage,
    csrf: row.csrf_token,
    createdAt: row.created_at,
    user: {
      id: row.user_id,
      username: row.username,
      email: row.email,
      role: row.role,
      isAdmin: row.role === 'admin',
      mustChangePassword: !!row.must_change_password,
      totpEnabled: !!row.totp_enabled,
    },
  };
}

// Always issues a brand-new session id (prevents session fixation).
export function startSession(req, res, userId, stage) {
  const db = getDb();
  const old = parseCookies(req.headers.cookie).get(cookieName(isSecureRequest(req)));
  if (old) db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(sha256(old));

  const token = randomToken(32);
  const idHash = sha256(token);
  const t = now();
  db.prepare(`INSERT INTO sessions (id_hash, user_id, stage, csrf_token, created_at, last_seen, ip, user_agent)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(idHash, userId, stage, randomToken(32), t, t, clientIp(req), String(req.headers['user-agent'] || '').slice(0, 200));
  setCookie(req, res, token, Math.floor(config.session.absoluteMs / 1000));
  return { idHash };
}

export function endSession(req, res, session) {
  if (session) getDb().prepare('DELETE FROM sessions WHERE id_hash = ?').run(session.idHash);
  setCookie(req, res, '', 0);
}

export function revokeUserSessions(userId, { exceptIdHash = null } = {}) {
  getDb().prepare('DELETE FROM sessions WHERE user_id = ? AND id_hash IS NOT ?').run(userId, exceptIdHash);
}

export function checkCsrf(session, form) {
  if (!session || !safeEqual(form._csrf || '', session.csrf)) {
    throw new HttpError(403, 'Your form expired. Reload the page and try again.');
  }
}

// Flash messages live in the session row, not a cookie, so they can't be forged.
export function setFlash(session, type, message) {
  if (!session) return;
  getDb().prepare('UPDATE sessions SET flash = ? WHERE id_hash = ?').run(JSON.stringify({ type, message }), session.idHash);
}

export function takeFlash(session) {
  if (!session) return null;
  const db = getDb();
  const row = db.prepare('SELECT flash FROM sessions WHERE id_hash = ?').get(session.idHash);
  if (!row?.flash) return null;
  db.prepare('UPDATE sessions SET flash = NULL WHERE id_hash = ?').run(session.idHash);
  try { return JSON.parse(row.flash); } catch { return null; }
}
