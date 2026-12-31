# webnoobs panel API

JSON over HTTPS at `/api/v1`. The web UI and the API call the same service layer, so the same permission checks, validation and audit logging apply to both. The full endpoint list is generated live at **`/api-reference`** in the panel.

## Authentication

Create a token under **Account → API tokens**. This requires your password, and the token is shown once.

```
Authorization: Bearer wn_…
```

- A token acts as the user who created it, with exactly that user's permissions. Billing needs an **admin** token.
- Tokens cannot manage tokens, 2FA, passwords or sessions.
- Restrict a token to your billing server's IPs (single addresses or CIDR ranges). A denied IP is logged as `api.ip_denied`.
- Optional expiry in days. Revoking takes effect immediately.
- Suspending or deleting the token's user disables the token.
- The panel stores only a SHA-256 of the token.
- Cookies are ignored on `/api`, and no CORS headers are sent, so browsers can't use the API cross-site.

## Conventions

| | |
|---|---|
| Request body | `Content-Type: application/json`, a JSON object, max 2 MB |
| Success | `{"data": …}`. Create returns `201`, everything else `200` |
| Error | `{"error": {"status": 422, "code": "validation_failed", "message": "…"}}` |
| Timestamps | ISO 8601 UTC |
| IDs | integers |
| Rate limit | 300 requests/min per token, 600/min per IP → `429 rate_limited` |
| Partial updates | `PATCH` changes only the fields you send |

Error codes: `bad_request` 400, `unauthorized` 401, `forbidden` 403, `not_found` 404, `method_not_allowed` 405, `conflict` 409 (name already taken), `payload_too_large` 413, `unsupported_media_type` 415, `validation_failed` 422, `idempotency_key_reused` 422, `rate_limited` 429, `internal_error` 500.

Anything you're not allowed to see returns `404`, never `403`, so IDs can't be probed.

## Idempotency (use it from billing)

Send `Idempotency-Key: <anything unique, ≤255 chars>` on every `POST`. If the request is retried with the same key within 24 hours:

- **same body** → the first response is replayed (same status and body, header `Idempotent-Replayed: true`). Nothing is created twice, and one-time passwords come back again.
- **different body** → `422 idempotency_key_reused`.

Only successful responses are stored, encrypted at rest. A good key is `<invoice or order id>-<step>`, e.g. `order-1042-domain`.

## Billing lifecycle

**New order (provision)**

```http
POST /api/v1/users            Idempotency-Key: order-1042-user
{"username": "acme", "email": "ops@acme.example", "max_domains": 3}
→ 201 {"data": {"id": 7, …, "temporary_password": "…"}}

POST /api/v1/domains          Idempotency-Key: order-1042-domain
{"name": "acme.example", "owner_id": 7, "php_version": "8.4"}
→ 201 {"data": {"id": 12, "server_ip": "203.0.113.10", …}}
```

Email the customer the temporary password (they must change it at first sign-in) and the DNS records to set. If you'd rather set the password yourself, pass `"password"` on user creation; then nothing is returned and no change is forced.

**Plan change:** `PATCH /api/v1/users/7` with `{"max_domains": 10, "max_mailboxes": 50, "max_databases": 10, "disk_mb": 5000}` (any subset).

**Overdue (suspend):** `POST /api/v1/users/7/suspend`. This signs the customer out, blocks their login and tokens, and serves `503` on all their sites. Each domain keeps its own status, so unsuspending restores exactly what was there.

**Paid again:** `POST /api/v1/users/7/unsuspend`.

**Cancelled (terminate):** `DELETE /api/v1/users/7` removes the user, their domains, mailboxes and databases. Web files are archived by the agent, not wiped.

**Single-domain products:** suspend/unsuspend/delete one domain with `/api/v1/domains/:id/…`.

## Endpoints

| Method | Path | Notes |
|---|---|---|
| GET | `/me` | token's user |
| GET, POST | `/domains/:id/cron` | Scheduled tasks. POST: `schedule` (five cron fields), `command` (one line, no `%`) |
| DELETE | `/domains/:id/cron/:jobId` | |
| PUT | `/domains/:id/sftp/keys` | `keys`: public SSH keys, one per line (at most 10; empty removes them). They sign in while SFTP is on; the domain lists them as `sftp_keys` |
| POST, DELETE | `/domains/:id/sftp` | POST turns SFTP on or replaces the password (`sftp_password`, returned once); DELETE turns it off |
| GET | `/databases/:id/backups` | Days a nightly dump of the database exists for |
| POST | `/databases/:id/backups/restore` | `day` (`YYYY-MM-DD`). Replaces the tables in the dump |
| GET, POST, DELETE | `/domains/:id/certificate` | Your own certificate instead of Let's Encrypt. POST: `certificate` (PEM, intermediates below it), `private_key` (PEM, no password). The server checks it (belongs to the key and to the site, not expired) within seconds; GET then shows `installed`, `names`, `expires`, `issuer`, `error`. Nothing renews it. GET also gives `uncovered`: the names of the site (with `www.` and aliases) the certificate is not valid for |
| POST | `/databases/:id/backups` | Dump the database now; it becomes today's backup of it (one request at a time per database) |
| POST | `/domains/:id/backups` | Make a backup of the site's files now; it becomes today's (one request at a time per site) |
| PUT | `/domains/:id/mailboxes/:boxId/autoreply` | Automatic reply (out of office): `subject`, `text`; an empty `text` turns it off. Needs Dovecot's Sieve plugin on the server |
| POST | `/databases/:id/backups/copy` | `day`. The same for a dump, as `<database>-<day>.sql.gz` in the folder `backups` of the site the database belongs to (422 if it belongs to none) |
| POST | `/domains/:id/backups/copy` | `day`. Puts a copy of that backup into the site's folder `backups` (next to `httpdocs`, not on the web) as `<domain>-<day>.tar.gz`, to fetch with SFTP |
| GET | `/domains/:id/stats` | Per day for the last 30 days, newest first: `day`, `visitors` (one address per day), `hits`, `bytes` |
| GET | `/domains/:id/logs` | `access`, `error`: the end of the site's nginx logs |
| GET | `/domains/:id/backups` | Days a nightly backup of the site's files exists for |
| POST | `/domains/:id/backups/restore` | `day` (`YYYY-MM-DD`). Files only; databases and mail stay |
| GET | `/server` | admin. Uptime, load, memory, panel version, and `agent` (`seen_at`, `services`; `null` if it never reported). `ssh_keys_open` (`true` while the SSH server would accept a key from a site's own folder: its configuration lacks the block from the agent's README). `updates` (`waiting` packages, `reboot_required`) as the agent last looked, hourly. `failed_jobs`: changes the agent could not apply (`kind`, `job`, `at`, `reason`) |
| DELETE | `/server/failed-jobs` | admin. Clears that list; nothing is retried |
| POST | `/server/services/restart` | admin. `service`: a name from `GET /server` (`agent.services`). nginx is only restarted when its configuration is sound |
| GET, POST | `/users` | admin. POST: `username`, `email`, `role?`, `max_domains?`, `max_mailboxes?`, `max_databases?`, `disk_mb?`, `password?` |
| GET, PATCH, DELETE | `/users/:id` | admin. PATCH: `email` and the plan: `max_domains`, `max_mailboxes`, `max_databases`, `disk_mb` (web space of all sites together in MB, 0 = no limit; the panel then refuses uploads, new files and new sites) |
| POST | `/users/:id/suspend`, `/unsuspend`, `/reset-password`, `/unlock` | admin |
| GET, POST | `/domains` | `?owner_id=` filter (admin). POST: `name`, `php_version?`, `owner_id?` (admin) |
| GET, PATCH, DELETE | `/domains/:id` | PATCH: `php_version`, `ssl_enabled`, `force_https`, `upload_mb` (8, 32, 64, 128, 256), `php_memory_mb` (128, 256, 512, 1024), `php_seconds` (longest PHP request: 30, 60, 120, 300), `php_display_errors` (show PHP errors to visitors), `error_pages` (serve the site's own `404.html` and `50x.html` from the web root), `redirect_to` (`https://host[/path]`: every visitor gets a 301 there with the path they asked for, the site's files are not served; `""` turns it off). `disk_bytes` (measured hourly by the agent, `null` until then), `agent_state` in the answer: `applied`, `failed` or `pending`. `preferred_name` (`both`, `bare` or `www`: visitors on the other of the site's two names are redirected), `blocked_ips`: list of IP addresses or networks (CIDR, up to 50) whose visitors get 403 from the site; `[]` lifts the block. `offline`: `true` takes the site offline (503 for visitors) until set to `false`; the owner can do this, unlike suspending |
| POST | `/domains/:id/suspend`, `/unsuspend` | admin |
| GET, POST | `/domains/:id/mailboxes` | GET: each with `used_bytes` (the server's hourly figure, `null` until measured). POST: `local_part`, `password`, `quota_mb?` |
| GET, POST | `/domains/:id/forwards` | POST: `local_part` (`*` = catch-all), `destination` |
| DELETE | `/domains/:id/forwards/:forwardId` | |
| POST | `/domains/:id/wordpress` | Installs WordPress into an empty site. Body: `title`, `admin_user`, `admin_email`. Creates the database; `admin_password` is returned once. Poll `app.state` on the domain: `installed` or `failed` |
| GET, POST | `/domains/:id/aliases` | More names for the same site. POST: `name` (without `www.`; the www name is added too). With HTTPS on, the DNS of the alias must point here before it is added |
| DELETE | `/domains/:id/aliases/:aliasId` | |
| GET, POST | `/domains/:id/protected` | Password-protected folders. POST: `path` (folder below the web root, empty = whole site), `username`, `password`; replaces the login of a folder that has one. `active` in the answer turns true once the server asks for the login |
| DELETE | `/domains/:id/protected/:dirId` | Opens the folder again |
| GET, PATCH, DELETE | `/domains/:id/mailboxes/:boxId` | PATCH: `password`, `quota_mb` |
| GET, DELETE | `/domains/:id/files?path=` | list folder / delete (recursive) |
| GET, PUT | `/domains/:id/files/content` | GET `?path=`. PUT: `path`, `contents`, `create?` |
| POST | `/domains/:id/files/directories` | `path` |
| POST | `/domains/:id/files/move` | `path`, `dir` (an existing folder of the site, empty for the web root). The name stays. `409` if the name is taken there |
| POST | `/domains/:id/files/copy` | `path` (a file), `name` (the copy's name, in the same folder). `409` if the name is taken |
| POST | `/domains/:id/files/extract` | `path` (a `.zip`, `.tar.gz` or `.tgz` in the site). The server unpacks it into its folder within seconds; files that exist are kept |
| POST | `/domains/:id/files/rename` | `path`, `name` (the new name, in the same folder). `409` if the name is taken |
| GET, POST | `/databases` | GET: each with `size_bytes` (the server's hourly figure, `null` until measured). POST: `name`, `domain_id?`, `owner_id?` (admin). Password returned once |
| GET, DELETE | `/databases/:id` | |
| POST | `/databases/:id/reset-password` | new password returned once |
| GET | `/activity?limit=&before=` | audit log; `source` is `web`, `api` or `cli` |

## Example

```sh
curl https://panel.example.com/api/v1/domains \
  -H "Authorization: Bearer $WEBNOOBS_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: order-1042-domain" \
  -d '{"name": "acme.example", "owner_id": 7}'
```
