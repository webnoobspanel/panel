# >_ webnoobs panel

[![CI](https://github.com/webnoobspanel/panel/actions/workflows/ci.yml/badge.svg)](https://github.com/webnoobspanel/panel/actions/workflows/ci.yml)

A self-hosted hosting control panel for domains, mail, databases and files, styled after [webnoobs.com](https://webnoobs.com).

**Panel Licensing Eliminated. Server Kept.**

- One static Rust binary: SQLite, the stylesheet, fonts and translations are compiled in. Nothing to install on the server besides the binary.
- Multilingual: English and German included, more languages are one JSON file each (see [Languages](#languages)).
- Admins manage the server. Customers only see their own domains, mailboxes and databases.
- The panel never runs shell commands and never needs root. It writes declarative config; a separate privileged agent (Go, in [`agent/`](agent/README.md), extensible with plugins) applies it.
- Everything is also available through a JSON API (`/api/v1`) for billing systems. See [docs/API.md](docs/API.md).
- Supported target: **Debian 12+**.

```sh
git clone https://github.com/webnoobspanel/panel.git && cd panel       # needs git 2.42+: the repository uses SHA-256
cargo build --release                                              # → target/release/webnoobs-panel
target/release/webnoobs-panel create-admin admin you@example.com   # prints a one-time password
target/release/webnoobs-panel                                      # http://127.0.0.1:8443
cargo test                                                         # unit, end-to-end, API and translation tests
```

## Features

| Area | What you can do |
|---|---|
| Domains | Add/remove, aliases (more names for one site), PHP version (8.1–8.4), upload size, PHP memory limit, longest PHP request and error display per site, own error pages, HTTPS + force-redirect, redirect the whole site to another address, a preferred name (with or without www), turn away visitors by IP address or network, take a site offline for a while (owner), suspend (admin), per-customer domain limits. DNS is not managed here (see below) |
| Mail | Mailboxes with quotas and the space each one uses, password reset, automatic reply (out of office), forwards, DKIM key per domain with the DNS records to add |
| WordPress | One click installs the current WordPress into an empty site, with its database and admin account |
| Certificates | Let's Encrypt by itself for every HTTPS site, or a certificate of your own per site (checked before it is installed; the panel shows its expiry and the names of the site it does not cover) |
| SFTP | Per-site SFTP login, password shown once, off by default; public SSH keys to sign in without the password |
| Protected folders | A login in front of a folder or the whole site (HTTP basic auth) |
| Backups | Nightly copy of each site's files and all databases, and a backup of a site or a database on request; restore a site's files or a single database from the panel; copy a backup or a database dump into the site folder to download it over SFTP |
| Logs and statistics | The latest lines of each site's access and error log; visitors, requests and data sent per day for 30 days |
| Scheduled tasks | Cron jobs per domain, run as the site's own system user |
| Languages | English and German; follows the browser language, switchable in the footer |
| Databases | MySQL DB + user per database, username-prefixed, with the size of each. The generated password is shown once |
| Files | Browse, upload and download (up to 32 MB), create, edit text files and folders, rename, copy, move, delete, unpack an uploaded archive. Confined to the domain's `httpdocs` |
| Users | Create admins/customers with one-time passwords, reset, unlock, suspend (signs out + takes sites offline), delete |
| Plans | Per customer: how many domains, mailboxes and databases, and how much web space for all sites together. The dashboard shows the customer what is used |
| Account | Change password and e-mail address, TOTP 2FA with recovery codes, see and revoke active sessions, API tokens |
| API | Every action above over JSON, with idempotent creates for billing retries |
| Server | For admins: state of the services with a restart button, waiting system updates and a pending server restart, and changes the server could not apply, with the reason |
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
- XSS: every template value goes through the `html!` macro, which escapes by default. The CSP is `default-src 'none'; script-src 'self'; style-src 'self'`, so no inline script or style can run, and fonts are self-hosted.
- SQL: prepared statements only.
- Config injection: domain names, PHP versions and DB identifiers pass allow-list validators before any file is generated, and the generator re-validates.
- Path traversal: request paths are never joined onto the disk for static files, which come from an in-memory allow-list. The file manager validates each path segment, checks the lexical path, refuses symlinked ancestors, checks the real path, and opens with `O_NOFOLLOW` where the OS supports it.
- Bodies: urlencoded only, 2 MB cap.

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
              mail/<ts>-<action>-<address>.json     (password sealed with secret.key)
              cron/<domain>.json                    (the site's scheduled tasks)
              restore/<ts>-<domain>.json            (put a backup back)
              removed/<domain>.json
                    │ watched by
                    ▼
            agent (root, separate process)
              nginx -t && reload
              one Unix account per site · PHP-FPM pools · Let's Encrypt certificates · cron
              CREATE/DROP USER/DATABASE · Dovecot/Postfix mailboxes
              archive removed docroots · your own plugins
```

The agent lives in [`agent/`](agent/README.md). It is the one privileged component, so it is small, has no dependencies beyond the Go standard library, treats every generated file as untrusted input, re-validates it, and applies it only if `nginx -t` passes. Anything it does not do itself can be added as a plugin.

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
| `PANEL_TRUST_PROXY` | `0` | `1` = trust `X-Forwarded-Proto/For` from your own reverse proxy |
| `PANEL_DATA_DIR` | `./data` | SQLite DB, secret key, generated config |
| `PANEL_VHOSTS_ROOT` | `$DATA/vhosts` | e.g. `/var/www/vhosts` |
| `PANEL_GENERATED_DIR` | `$DATA/generated` | Where the agent looks |
| `PANEL_STATUS_DIR` | `$DATA/status` | Where the agent reports whether a site's config is live (its `-status`); the panel only reads it |
| `PANEL_SERVER_IP` | `203.0.113.10` | Shown to customers as the address to point their DNS at |
| `PANEL_SECRET` | — | Optional: derive the encryption key from this instead of `secret.key` |
| `PANEL_LOGIN_IP_LIMIT` | `20` | Login attempts per IP per 15 minutes |

A hardened systemd unit is in `deploy/webnoobs-panel.service`.

## Languages

The panel picks the language from the browser (`Accept-Language`); the footer has a switch, and that choice is remembered in a cookie. The JSON API always answers in English.

English is the source language: the English text is the key. To add a language:

1. Copy `locales/de.json` to `locales/<code>.json` and translate the values.
2. Add one line to `LANGS` in `src/i18n.rs`.
3. Run `cargo test i18n`. It reads the panel's own source and lists every text the new file is missing, and checks that placeholders and markup survived.

Rules for translators: keep every `{}` (use `{0}`, `{1}` to change their order), keep HTML tags and doubled braces (`{{`) exactly as they are. A text that has no translation is shown in English.

Not translated: the audit log's action codes (`login.success`), dates (ISO format), and the nginx error pages of customer sites.

## Upgrades

The schema is versioned (`PRAGMA user_version`). On start, the panel applies any pending migrations from `migrations/` in order, each in its own transaction. It refuses to start against a database newer than the code. Released migrations are never edited; changes go in a new one.

**Servers set up before 2026-12-31: update sshd by hand.** The SSH server's configuration in [`agent/README.md`](agent/README.md#sftp-wiring-once) got a second block (`Match User wn-*`) and one more line in the first. Without the second block a customer can sign in over SSH with a key placed in the site's own folder and forward ports. The agent does not change sshd; until the block is there it logs a warning every hour and the dashboard shows one to admins.

**Updating the agent from before 2026-12-31.** Install the package `unzip` (the file manager's "Unpack an archive" needs it). At its next start the agent closes what any account on the server could read before: its status folder (now for the panel's group, `-panel-user`), the lists of mailboxes and forwards (for Postfix's group, `-postfix-group`), each site's scheduled tasks and nginx logs. If the panel or Postfix run under other names on your server, pass them to the agent, or the panel shows no server data; a group that does not exist leaves the files open and the agent's log says so.

## Known limits (read before production)

- **Run behind a TLS reverse proxy** (nginx, Caddy). The panel itself only speaks plain HTTP and has no slow-request timeouts of its own; the proxy provides both. Set `PANEL_TRUST_PROXY=1` and `PANEL_ORIGIN`, and make sure the proxy *overwrites* `X-Forwarded-For`. Allow request bodies of 33 MB there (nginx: `client_max_body_size 33m;`), or uploads in the file manager stop at the proxy's own limit.
- **One request at a time** touches the database (a single SQLite connection). Fine for a panel; not built for hundreds of concurrent users.
- **File manager runs as the panel user.** On a shared box, file operations should drop to each site's own system user (via the agent) so a customer with SSH can't race a directory swap between the path check and the write.
- **The web space limit is not a disk quota.** When a customer's sites reach it, the panel refuses uploads, new files, new sites and app installs. PHP scripts and SFTP can still write. The measurement is the agent's hourly one. Use file system quotas if you need a hard limit.
- **Names the server does not host get no answer over HTTPS.** The agent installs a catch-all for that on its first run (see [`agent/README.md`](agent/README.md)), so a site without HTTPS never shows another customer's pages. Reach the panel by its name, not by the bare IP address.
- **Rate limits live in memory**, so they reset on restart and aren't shared between processes. Run one instance, or move them to SQLite or Redis.
- **No QR code for 2FA.** The key is shown as text plus an `otpauth://` link. A QR encoder would be the first dependency.

## Layout

```
src/lib.rs               HTTP pipeline: headers → host → static → /api (token) | session → origin/CSRF → auth → route
src/services/            business logic + permission checks, shared by web UI, API and CLI
src/api.rs               JSON API: auth, idempotency, error format, route table
docs/API.md              API guide for billing integration
src/*.rs                 html escaping, i18n, crypto, sessions, validation, file sandbox, config
src/routes/              one file per section
src/provision.rs         nginx config generator, database and mail jobs
src/views.rs             layout and the receipt
locales/                 translations, one JSON file per language
migrations/              database schema, one SQL file per version
public/                  app.css, app.js (progressive enhancement only), self-hosted fonts
tests/                   unit + end-to-end attack tests
agent/                   the privileged agent (Go) and its plugin interface
.github/                 CI (agent tests, panel tests, both together on Debian 13) and the branch rules for main
```

Changes go through a pull request; CI runs everything in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

Not affiliated with WebPros. Obviously.
