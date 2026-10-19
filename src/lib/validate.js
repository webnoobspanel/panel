// Allow-list validators. Every value that ends up in a generated config file,
// a filesystem path or a page passes through one of these first.

export class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.expose = true;
  }
}

const fail = (msg) => { throw new ValidationError(msg); };

const COMMON_PASSWORDS = new Set([
  'password', 'password1', 'password123', '123456789012', 'qwertyuiop', 'letmein', 'welcome',
  'administrator', 'changeme', 'iloveyou', 'trustno1', 'passw0rd', 'qwerty123456', 'webnoobs',
  'correcthorsebatterystaple', 'adminadmin', 'rootroot', 'hosting', 'plesk', 'whmcs',
]);

export function password(value, { username } = {}) {
  const v = String(value ?? '');
  if (v.length < 12) fail('Passwords need at least 12 characters.');
  if (v.length > 256) fail('Passwords can be at most 256 characters.');
  const lower = v.toLowerCase();
  if (COMMON_PASSWORDS.has(lower) || /^(.)\1+$/.test(v)) fail('That password is too easy to guess.');
  if (username && lower.includes(String(username).toLowerCase())) fail("Passwords can't contain the username.");
  return v;
}

export function username(value) {
  const v = String(value ?? '').trim().toLowerCase();
  if (!/^[a-z][a-z0-9_-]{2,31}$/.test(v)) fail('Usernames are 3–32 characters: a–z, 0–9, _ and -, starting with a letter.');
  return v;
}

export function email(value) {
  const v = String(value ?? '').trim();
  if (v.length > 254 || !/^[^\s@<>"']+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(v)) fail('Enter a valid email address.');
  return v;
}

export function hostname(value, { allowTrailingDot = false } = {}) {
  let v = String(value ?? '').trim().toLowerCase();
  if (allowTrailingDot && v.endsWith('.')) v = v.slice(0, -1);
  if (v.length < 4 || v.length > 253) fail('Domain names are 4–253 characters.');
  const labels = v.split('.');
  if (labels.length < 2) fail('Use a full domain name such as example.com.');
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      fail('Domain labels use a–z, 0–9 and hyphens, and cannot start or end with a hyphen. Use punycode (xn--) for IDNs.');
    }
  }
  const tld = labels.at(-1);
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) fail('That top-level domain is not valid.');
  return v;
}

export function domainName(value) {
  const v = hostname(value);
  if (v.startsWith('www.')) fail('Add the domain without "www." — the www alias is created for you.');
  return v;
}

export function oneOf(value, allowed, label = 'value') {
  const v = String(value ?? '');
  if (!allowed.includes(v)) fail(`Choose a valid ${label}.`);
  return v;
}

export function int(value, { min, max, label = 'number' }) {
  const s = String(value ?? '').trim();
  if (!/^\d{1,10}$/.test(s)) fail(`Enter a whole number for ${label}.`);
  const n = Number(s);
  if (n < min || n > max) fail(`${label[0].toUpperCase()}${label.slice(1)} must be between ${min} and ${max}.`);
  return n;
}

// Accepts HTML checkbox values and JSON booleans alike.
export function bool(value, label = 'value') {
  if (value === true || value === 1 || value === '1' || value === 'on' || value === 'true') return 1;
  if (value === false || value === 0 || value === '0' || value === 'false' || value === undefined || value === null || value === '') return 0;
  fail(`${label} must be true or false.`);
}

export const has = (input, key) => Object.prototype.hasOwnProperty.call(input, key) && input[key] !== undefined;

export function mailLocalPart(value) {
  const v = String(value ?? '').trim().toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/.test(v) || v.includes('..')) {
    fail('Mailbox names use a–z, 0–9, dots, hyphens and underscores (max 64).');
  }
  return v;
}

// MySQL identifiers: kept to a strict subset so they never need quoting.
export function dbIdentifier(value, label = 'name') {
  const v = String(value ?? '').trim().toLowerCase();
  if (!/^[a-z][a-z0-9_]{1,15}$/.test(v)) fail(`The database ${label} uses 2–16 characters: a–z, 0–9 and _, starting with a letter.`);
  return v;
}

export function relPath(value) {
  const v = String(value ?? '');
  if (v.length > 1024 || v.includes('\0') || v.includes('\\')) fail('That path is not allowed.');
  return v;
}

export function fileName(value) {
  const v = String(value ?? '').trim();
  if (!/^[A-Za-z0-9._ -]{1,128}$/.test(v) || v === '.' || v === '..' || v.endsWith(' ') || v.endsWith('.')) {
    fail('File names use letters, numbers, spaces, dots, dashes and underscores.');
  }
  return v;
}
