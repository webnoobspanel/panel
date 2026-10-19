// Creates an admin with a random temporary password. There are no default credentials.
// Usage: npm run create-admin -- <username> <email>

import { openDb, now } from '../src/db.js';
import { generatePassword, hashPassword } from '../src/lib/crypto.js';
import * as v from '../src/lib/validate.js';

const [usernameArg, emailArg] = process.argv.slice(2);
if (!usernameArg || !emailArg) {
  console.error('Usage: npm run create-admin -- <username> <email>');
  process.exit(1);
}

try {
  const username = v.username(usernameArg);
  const email = v.email(emailArg);
  const db = openDb();
  if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) {
    console.error(`User "${username}" already exists.`);
    process.exit(1);
  }
  const password = generatePassword(20);
  db.prepare(`INSERT INTO users (username, email, password_hash, role, must_change_password, created_at)
              VALUES (?, ?, ?, 'admin', 1, ?)`).run(username, email, hashPassword(password), now());
  db.prepare('INSERT INTO audit_log (username, action, target, ip, source, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(null, 'user.create', `${username} (admin)`, 'local', 'cli', now());
  console.log(`\nAdmin "${username}" created.\nTemporary password: ${password}\n\nYou'll be asked to replace it at first sign-in. Turn on 2FA right after.\n`);
} catch (err) {
  console.error(err.message);
  process.exit(1);
}
