import { config } from '../config.js';
import { isSafeHtml } from './html.js';

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
    this.expose = true;
  }
}

export const SECURITY_HEADERS = {
  'Content-Security-Policy': [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
  ].join('; '),
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  // same-origin so validation errors can bounce back to the form; nothing leaks to other sites.
  'Referrer-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Permitted-Cross-Domain-Policies': 'none',
};

export function isSecureRequest(req) {
  if (req.socket.encrypted) return true;
  return config.trustProxy && req.headers['x-forwarded-proto'] === 'https';
}

export function clientIp(req) {
  if (config.trustProxy) {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    // The right-most entry is the one our own proxy appended.
    if (fwd.length) return fwd.at(-1);
  }
  return req.socket.remoteAddress || 'unknown';
}

export function parseCookies(header = '') {
  const out = new Map();
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 1) continue;
    const name = part.slice(0, idx).trim();
    if (!out.has(name)) out.set(name, part.slice(idx + 1).trim());
  }
  return out;
}

// Only urlencoded forms are accepted. Values are kept in a null-prototype
// object so "__proto__" or "constructor" keys can't do anything interesting.
export async function readForm(req) {
  const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (type !== 'application/x-www-form-urlencoded') throw new HttpError(415, 'Unsupported content type.');
  const declared = Number(req.headers['content-length'] || 0);
  if (declared > config.maxBodyBytes) throw new HttpError(413, 'Request is too large.');

  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > config.maxBodyBytes) throw new HttpError(413, 'Request is too large.');
    chunks.push(chunk);
  }
  const form = Object.create(null);
  for (const [key, value] of new URLSearchParams(Buffer.concat(chunks).toString('utf8'))) {
    if (!(key in form)) form[key] = value;
  }
  return form;
}

export function send(res, status, body, headers = {}) {
  if (res.headersSent) return;
  const payload = isSafeHtml(body) ? String(body) : body;
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(payload);
}

export function redirect(res, location, status = 303) {
  // Only same-site relative paths. Never redirect to anything user-supplied that starts with // or a scheme.
  const safe = typeof location === 'string' && /^\/(?![/\\])/.test(location) ? location : '/';
  res.writeHead(status, { Location: safe, 'Cache-Control': 'no-store' });
  res.end();
}

// ---- router ---------------------------------------------------------------

export class Router {
  routes = [];

  add(method, pattern, handler, opts = {}) {
    const keys = [];
    const regex = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => {
      keys.push(k);
      return k.endsWith('Id') || k === 'id' ? '(\\d{1,12})' : '([^/]+)';
    }) + '/?$');
    this.routes.push({ method, regex, keys, handler, opts });
  }

  get(p, h, o) { this.add('GET', p, h, o); }
  post(p, h, o) { this.add('POST', p, h, o); }

  match(method, pathname) {
    let pathMatched = false;
    for (const route of this.routes) {
      const m = route.regex.exec(pathname);
      if (!m) continue;
      pathMatched = true;
      if (route.method !== method && !(method === 'HEAD' && route.method === 'GET')) continue;
      const params = Object.create(null);
      route.keys.forEach((k, i) => { params[k] = k.endsWith('Id') || k === 'id' ? Number(m[i + 1]) : decodeURIComponent(m[i + 1]); });
      return { route, params };
    }
    return pathMatched ? { methodNotAllowed: true } : null;
  }
}

// ---- rate limiting (fixed window, in memory) ------------------------------

export class RateLimiter {
  constructor({ limit, windowMs }) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.hits = new Map();
    setInterval(() => this.sweep(), windowMs).unref();
  }

  // Returns true if the action is allowed.
  take(key) {
    const t = Date.now();
    const entry = this.hits.get(key);
    if (!entry || entry.reset <= t) {
      this.hits.set(key, { count: 1, reset: t + this.windowMs });
      return true;
    }
    entry.count++;
    return entry.count <= this.limit;
  }

  sweep() {
    const t = Date.now();
    for (const [k, v] of this.hits) if (v.reset <= t) this.hits.delete(k);
  }
}
