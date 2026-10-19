# >_ webnoobs panel

A self-hosted hosting control panel for domains, mail, databases and files, styled after [webnoobs.com](https://webnoobs.com).

**Panel Licensing Eliminated. Server Kept.**

- Zero runtime dependencies. Node.js ≥ 22.13 standard library only (`node:http`, `node:sqlite`, `node:crypto`), so there is no npm supply chain to audit.
- Admins manage the server. Customers only see their own domains, mailboxes and databases.
- The panel never runs shell commands and never needs root. It writes declarative config; a separate privileged agent applies it.
- Everything is also available through a JSON API (`/api/v1`) for billing systems. See [docs/API.md](docs/API.md).
- Supported target: **Debian 12+**.

```sh
npm run create-admin -- admin you@example.com   # prints a one-time password
npm start                                       # http://127.0.0.1:8443
npm test                                        # 34 unit, end-to-end and API security tests
```

## Features

| Area | What you can do |
|---|---|
| Domains | Add/remove, PHP version (8.1–8.4), HTTPS + force-redirect, suspend (admin), per-customer domain limits. DNS is not managed here (see below) |
| Mail | Mailboxes with quotas, password reset |
| Databases | MySQL DB + user per database, username-prefixed. The generated password is shown once |
| Files | Browse, create, edit text files and folders, delete. Confined to the domain's `httpdocs` |
| Users | Create admins/customers with one-time passwords, reset, unlock, suspend (signs out + takes sites offline), delete |
| Account | Change password, TOTP 2FA with recovery codes, see and revoke active sessions, API tokens |
| API | Every action above over JSON, with idempotent creates for billing retries |
| Activity | Audit log of every sign-in attempt and change, with IP |

## Security model

**Authentication**
- Passwords hashed with scrypt (N=2¹⁵, r=8, 64-byte key, per-user salt), compared in constant time. Unknown usernames still run a full hash, so response timing doesn't reveal which accounts exist.
- Password policy: 12–256 characters, common passwords rejected, username not allowed inside. No composition rules (NIST 800-63B).
- No default credentials. `create-admin` and admin-created users get a random one-time password and must replace it at first sign-in.
- Lockout: 5 failures lock the account for 15 minutes, and each IP gets 20 attempts per 15 minutes. The error message is the same for every failure.
- TOTP 2FA (RFC 6238). Each code works only once, the secret is encrypted at rest with AES-256-GCM, and there are 8 single-use recovery codes stored as SHA-256 hashes. A wrong-code limit ends the half-authenticated session.

**Sessions**
- 256-bit random token. The DB stores only its SHA-256, so a leaked backup holds no live sessions.
- Cookie: `__Host-` prefix over HTTPS, plus `HttpOnly; Secure; SameSite=Strict`.
- A new session id is issued at login, at the 2FA step and on password change (no session fixation). A password change, user disable or 2FA enable signs out the user's other sessions.
- 30-minute idle timeout, 12-hour absolute timeout, 5-minute timeout for a pending 2FA step.

**Request forgery and injection**
- CSRF has three layers: `Sec-Fetch-Site`/`Origin` must be same-origin, cookies are `SameSite=Strict`, and every form carries a per-session token compared in constant time.
- Host header allow-list blocks DNS rebinding. Without `PANEL_ORIGIN`, only loopback hostnames are accepted.
- XSS: every template value goes through the `html` tagged template, which escapes by default. The CSP is `default-src 'none'; script-src 'self'; style-src 'self'`, so no inline script or style can run, and fonts are self-hosted.
- SQL: prepared statements only.
- Config injection: domain names, PHP versions and DB identifiers pass allow-list validators before any file is generated, and the generator re-validates.
- Path traversal: request paths are never joined onto the disk for static files, which come from an in-memory allow-list. The file manager validates each path segment, checks the lexical path, refuses symlinked ancestors, checks the real path, and opens with `O_NOFOLLOW` where the OS supports it.
- Bodies: urlencoded only, 2 MB cap, keys parsed into null-prototype objects.

**Authorization**
- Every domain, mailbox, database and session lookup is scoped to its owner. Another user's ids return 404, so nothing can be enumerated. Nested resources such as mailboxes are scoped by both their own id and the parent domain id.
- A suspended domain is read-only for its owner.

**API**
- Bearer tokens (`wn_` + 256 bits), stored as SHA-256. Creating one requires the account password, and it is shown once. Optional IP/CIDR allow-list and expiry.
- Cookies are ignored on `/api` and no CORS headers are sent, so a browser session can't be used through it.
- Tokens can't manage tokens, 2FA, passwords or sessions.
- Idempotency-Key responses are stored encrypted, because they can hold one-time passwords.
- Rate-limited per token and per IP. Every call is audited with `source = api`.

**Transport and headers**
- Refuses to listen on a public interface over plain HTTP, or without `PANEL_ORIGIN`.
- HSTS (2 years), `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: same-origin`, COOP/CORP, restrictive `Permissions-Policy`, `Cache-Control: no-store` on every dynamic page.
- Header and request timeouts against slow-loris attacks.

**Secrets at rest**
- `data/secret.key` (32 random bytes, mode 0600) encrypts TOTP secrets and database-job passwords. Set `PANEL_SECRET` instead to keep the key off the data disk.
- The database runs with `secure_delete` so deleted rows are zeroed.

## How changes reach the server

```
 browser ──TLS──▶ panel (unprivileged, no shell)
                    │ writes
                    ▼
            data/generated/
              nginx/<domain>.conf
              databases/<ts>-<action>-<name>.json   (password sealed with secret.key)
              removed/<domain>.json
                    │ watched by
                    ▼
            agent (root, separate process)
              nginx -t && reload
              CREATE/DROP USER/DATABASE · archive removed docroots
```

The agent is intentionally not included yet: it is the one privileged component, and it should be small, written for your distro, and reviewed on its own. It must treat every generated file as untrusted input, re-validate it, and apply it only if `nginx -t` passes.

## DNS

The panel does not host or edit DNS. Customers keep DNS at their registrar or DNS provider and point it at the server. Each domain page shows the server IP. Starting point for the customer docs (replace `203.0.113.10` with `PANEL_SERVER_IP`):

| Type | Name | Value | Needed for |
|---|---|---|---|
| A | `@` | `203.0.113.10` | the website |
| A | `www` | `203.0.113.10` | `www.` alias (or CNAME `www` → `example.com.`) |
| AAAA | `@`, `www` | server IPv6 | only if the server has IPv6 |
| A | `mail` | `203.0.113.10` | IMAP/SMTP host shown on the Mail tab |
| MX | `@` | `10 mail.example.com.` | receiving mail |
| TXT | `@` | `v=spf1 mx a -all` | sending mail without landing in spam |
| TXT | `_dmarc` | `v=DMARC1; p=quarantine` | same |

HTTPS certificates can only be issued once the A/AAAA records resolve to the server.

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `PANEL_HOST` / `PANEL_PORT` | `127.0.0.1` / `8443` | |
| `PANEL_ORIGIN` | — | Required on a non-loopback address, e.g. `https://panel.example.com` |
| `PANEL_TLS_KEY` / `PANEL_TLS_CERT` | — | Serve HTTPS directly |
| `PANEL_TRUST_PROXY` | `0` | `1` = trust `X-Forwarded-Proto/For` from your own reverse proxy |
| `PANEL_DATA_DIR` | `./data` | SQLite DB, secret key, generated config |
| `PANEL_VHOSTS_ROOT` | `$DATA/vhosts` | e.g. `/var/www/vhosts` |
| `PANEL_GENERATED_DIR` | `$DATA/generated` | Where the agent looks |
| `PANEL_SERVER_IP` | `203.0.113.10` | Shown to customers as the address to point their DNS at |
| `PANEL_SECRET` | — | Optional: derive the encryption key from this instead of `secret.key` |
| `PANEL_LOGIN_IP_LIMIT` | `20` | Login attempts per IP per 15 minutes |

A hardened systemd unit is in `deploy/webnoobs-panel.service`.

## Upgrades

The schema is versioned (`PRAGMA user_version`). On start, the panel applies any pending migrations from `src/db.js` in order, each in its own transaction. It refuses to start against a database newer than the code. Released migrations are never edited; changes go in a new one.

## Known limits (read before production)

- **Run behind TLS.** Behind a reverse proxy, set `PANEL_TRUST_PROXY=1` and `PANEL_ORIGIN`, and make sure the proxy *overwrites* `X-Forwarded-For`.
- **File manager runs as the panel user.** On a shared box, file operations should drop to each site's own system user (via the agent) so a customer with SSH can't race a directory swap between the path check and the write.
- **Mailbox hashes are scrypt**, which Dovecot can't read. The agent must set the real password with `doveadm pw` (ARGON2ID / BLF-CRYPT) at creation time.
- **Rate limits live in memory**, so they reset on restart and aren't shared between processes. Run one instance, or move them to SQLite or Redis.
- **No QR code for 2FA.** The key is shown as text plus an `otpauth://` link. A QR encoder would be the first dependency.
- `node:sqlite` is still flagged experimental in Node 24. The `npm` scripts silence the warning.

## Layout

```
src/server.js            HTTP pipeline: headers → host → static → /api (token) | session → origin/CSRF → auth → route
src/services/            business logic + permission checks, shared by web UI, API and CLI
src/api/                 JSON API: auth, idempotency, error format, route table
docs/API.md              API guide for billing integration
src/lib/                 html escaping, crypto, sessions, validation, file sandbox, audit, access control
src/routes/              one file per section
src/provision/           nginx config generator, DB jobs
src/views/               layout and the receipt
public/                  app.css, app.js (progressive enhancement only), self-hosted fonts
test/                    unit + end-to-end attack tests
```

Not affiliated with WebPros. Obviously.
