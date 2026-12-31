# webnoobs-agent

The privileged half of the panel. The panel is unprivileged and only writes
files into `generated/`; this agent (root, one static Go binary, standard
library only) re-validates every file and applies it.

```sh
cd agent && go test ./... && CGO_ENABLED=0 go build -o webnoobs-agent .
install -m 0755 webnoobs-agent /usr/local/sbin/
install -m 0644 ../deploy/webnoobs-agent.service /etc/systemd/system/
systemctl enable --now webnoobs-agent
```

Needs on the host (Debian 13, or Debian 12 with nginx 1.25.1 or newer for the `http2 on;` line in HTTPS vhosts): `nginx`, `php8.x-fpm`, `certbot`, `mariadb-server`, and `unzip` for unpacking uploaded archives
(root over the unix socket, with `mysqldump`), `openssl`, `tar`, `gzip`, `acl`, `cron`, and for mail `postfix` + `dovecot`.
`webnoobs-agent -h` lists every path flag. `-once` runs a single pass.

To test panel and agent together (Linux; nginx, certbot and mysql are replaced
by stand-ins): `WN_AGENT=$PWD/agent/webnoobs-agent cargo test --test agent`
from the repository root.

## What it does

| Input from the panel | Action |
|---|---|
| `nginx/<domain>.conf` | Checked line by line against the exact set of lines the panel may emit for that domain. Creates a Unix account for the site (`wn-<hash>`), hands it the site's folder (the panel and nginx get in through ACLs) and runs the site's own PHP-FPM pool as that account, so one customer's code cannot read another's files. Optional per site: `fastcgi_read_timeout` of 60, 120 or 300 s (the pool then gets the same `max_execution_time`) and `fastcgi_param PHP_VALUE "display_errors=1"`. Optional too: `error_page` lines for the site's own `404.html` and `50x.html`. A site may consist of a redirect only (`return 301 http(s)://host[:port][/path]$request_uri`); it then has no PHP pool. The `server_name` line may carry up to 20 aliases, each with its www. Then gets a Let's Encrypt certificate when HTTPS is on and there is none for exactly the vhost's names (so adding or removing an alias replaces it; a certificate you put there yourself, without certbot's `renewal/<domain>.conf`, is left alone), installs the file as `sites-enabled/webnoobs-<domain>.conf`, runs `nginx -t`, rolls back on failure, reloads `deny <address or network>;` lines (the site's block list) are accepted only when the address parses as one. A redirect between the site's own name and its `www.` (the preferred name) is accepted only in its two exact forms. A suspended or offline site with HTTPS answers 503 on both ports and keeps the challenge folder reachable, so its certificate still renews. |
| file disappears | vhost and PHP pool removed |
| `databases/*.json` | `create` / `password` / `drop` through the `mysql` client. Password is decrypted with the panel key, never written to disk |
| `mail/*.json` | `set` / `delete`. Maintains `/etc/webnoobs/mail/passwd` (Dovecot passwd-file, SHA512-CRYPT, readable by root and the group `dovecot`) and `mailboxes` + `domains` (Postfix maps, `postmap`ped). `autoreply` writes the mailbox's `.dovecot.sieve` (one `vacation` rule, at most one reply a day per sender) under `-vmail-dir`; an empty text removes it. Needs `dovecot-sieve` and `sieve = yes` for LMTP, see below |
| `cron/<domain>.json` | The site's scheduled tasks, installed as `/etc/cron.d/wn-<hash>`. Every task runs as the site's own account in its web root. Schedules are five plain cron fields; a list with anything else is not installed at all |
| (nothing, once a day after 03:00) | Backup: one `tar.gz` per site and one `mysqldump` of all databases plus one per database in `/var/lib/webnoobs-agent/backups/`, the newest 7 kept (`-backup-keep`). Mailboxes are not included |
| `forwards/<domain>.json` | The domain's mail forwards. Becomes the Postfix alias table `/etc/webnoobs/mail/forwards` (+ `forward-domains`); an address that is also a mailbox keeps a copy, and `"from":"*"` is the catch-all |
| (every mail domain) | A DKIM key in `/etc/webnoobs/mail/dkim/`, the tables `dkim.keytable` and `dkim.signingtable` for OpenDKIM, and the DNS record for the panel's Mail tab |
| `protect/*.json` | `set` puts a login (user name, password sealed by the panel) on a folder of a site, `delete` takes it off. Logins are kept hashed in `/etc/webnoobs/protect/<domain>/`, readable by root and nginx only; `/etc/nginx/conf.d/webnoobs-protect.conf` switches the protection on, and `status/protect.json` tells the panel which folders nginx really protects (needs `conf.d/*.conf` included at http level, as Debian does, and no other `auth_basic` at http level) |
| `backup/*.json` | With a `day`: copies that backup of the site to `<site>/backups/<domain>-<day>.tar.gz`, written by the site's own account, for the customer to fetch over SFTP (the folder is left out of later backups); with a `database` too, that database's dump goes there as `<database>-<day>.sql.gz`. Otherwise: With `database`: dumps that database now, as today's. With `domain`: archives one site's files now, as today's backup; today's nightly archive is replaced only once the new one is complete |
| `extract/*.json` | Unpacks an archive the customer uploaded (`.zip` with `unzip`, `.tar.gz`/`.tgz` with `tar`) into the folder it lies in, as the site's own account; files that exist are kept. Needs the package `unzip` |
| `services/*.json` | `restart` of one of the services the agent reports (`systemctl restart`); nginx only after `nginx -t` passes |
| `certs/*.json` | `set`: checks that the certificate (PEM chain) and the sealed private key belong together, name the site and are in date, then writes them where the vhost expects the Let's Encrypt ones (`live/<domain>/`, key 0600), marks them with `webnoobs-own`, removes certbot's renewal file and reloads nginx; a failing `nginx -t` puts everything back. `delete`: removes them and, for an HTTPS site, asks certbot for a certificate in the same step; if that fails the customer's stays. Result in `status/certs/<domain>.json`. Nothing renews such a certificate |
| `apps/*.json` | `wordpress`: downloads WordPress (`-wordpress-url`, checked against its `.sha1`), writes `wp-config.php` for the database named in the job and creates the admin account, all as the site's own account in a staging folder; the files move into the web root only when that worked. Refused unless the web root is empty apart from `index.html`. Needs `curl`, `runuser` and `php<version>` (the CLI) on the host. The outcome goes to `status/apps/<domain>.json` |
| `sftp/*.json` | `set` gives the site's account a password (sealed by the panel) and adds it to the group `webnoobs-sftp`; `disable` locks it again; `keys` writes the whole list of public SSH keys for the account (plain key lines only, no options), which sign in while SFTP is on. The account never gets a shell |
| `restore/*.json` | Puts a site's files back from the nightly backup of the requested day. The current files are set aside and come back if unpacking fails. With `"database"` instead of `"domain"`: loads that database's dump of the day back into it (its tables are replaced, tables created since stay). Mail is not touched |
| (nothing, once a minute) | Reports that it is alive and the systemd state of nginx, MariaDB, Postfix, Dovecot, OpenDKIM, cron, ssh and each PHP-FPM, for the admin's dashboard |
| (nothing, once an hour) | Measures each site's folder with `du` and reports the sizes to the panel |
| (nothing, once an hour) | Measures the disk each site takes (`du`), what each mailbox holds (`-vmail-dir`/`<domain>`/`<user>`), what each database holds (MariaDB's own figures), and counts waiting package updates (`apt-get -s upgrade`, which changes nothing) plus `/var/run/reboot-required`, all into `status/usage.json` |
| (nothing, once a minute) | Copies the last 64 KB of each site's nginx access and error log (`/var/log/nginx/wn-<domain>.*.log`, named in the vhost) to `status/logs/`, a folder only root and the panel's group can read. Also counts what is new in the access log (nginx's default `combined` format) into `status/logs/<domain>.stats.json`: requests, bytes and visitors per day for 30 days. Visitors are one address per day, kept as a hash, up to 20000 a day |
| (a site or database is deleted) | Its backups move to the archive and leave the panel's list, so a later owner of the same name cannot restore them |
| `removed/<domain>.json` | Site directory is archived to `/var/lib/webnoobs-agent/archive/` and only then deleted. Skipped if the domain was added again |
| `<kind>/*.json`, anything else | Handed to the plugin named `<kind>` |

The lists of mailboxes and forwards in `/etc/webnoobs/mail` are readable by root and Postfix's group only (`-postfix-group`, default `postfix`). A site's scheduled tasks in `/etc/cron.d` are readable by root only, and its nginx logs are closed to other accounts (mode 0640) within a minute of their first line. The status folder is readable by root and the panel's group only (it names every customer's sites, mailboxes and databases); the agent sets that at start.

For every site the agent writes `/var/lib/webnoobs-agent/status/<domain>.json`
(`applied`, or `failed` with the reason). The panel shows it on the domain page
as "live", "not applied" or "waiting for the agent". Everything root writes
(status, archive, backups) lives in `/var/lib/webnoobs-agent/`, which the
panel user must not be able to write to.

On its first run the agent installs `000-webnoobs-default.conf` next to the vhosts: a catch-all that refuses the TLS handshake (and, where Debian's own default site is gone, closes plain HTTP) for names this server does not host. Without it nginx answers `https://` for a site that has no HTTPS with the first HTTPS site in the folder, which is somebody else's. If the configuration already has a `default_server` for port 443, nginx refuses the file and the agent leaves things as they are (it says so in the log). To opt out, empty the file; the agent never rewrites one that exists.

A job that fails is renamed to `*.json.failed` and logged, with the reason in `*.json.failed.reason` next to it (the panel shows both to admins on the dashboard); a vhost that fails
is logged once and retried hourly (for example when DNS did not resolve yet
for the certificate). Logs go to the journal: `journalctl -u webnoobs-agent`.

The folders under `generated/` must be real folders. While one of them is a link, the agent applies
nothing and says so in its log: it works there as root, and a link would send it somewhere else.

## Mail server wiring (once)

Dovecot 2.4 (Debian 13). Comment out `!include auth-system.conf.ext` in
`conf.d/10-auth.conf` and create a system user `vmail` with the home `/var/vmail`:

```
# /etc/dovecot/conf.d/99-webnoobs.conf
passdb passwd-file {
  auth_username_format = %{user}
  passwd_file_path = /etc/webnoobs/mail/passwd
}
userdb passwd-file {
  auth_username_format = %{user}
  passwd_file_path = /etc/webnoobs/mail/passwd
  fields {
    uid:default = vmail
    gid:default = vmail
    home:default = /var/vmail/%{user | domain}/%{user | username}
  }
}
mail_driver = maildir
mail_home = /var/vmail/%{user | domain}/%{user | username}
mail_path = ~/Maildir
mail_inbox_path = ~/Maildir
mail_plugins {
  quota = yes
}
quota "User quota" {
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
# Debian's 20-lmtp.conf cuts the domain off; mailboxes here are full addresses.
# Sieve (package dovecot-sieve) sends the automatic replies set in the panel.
protocol lmtp {
  auth_username_format = %{user | lower}
  mail_plugins {
    sieve = yes
  }
}
```

On Dovecot 2.3 the same in the old syntax: `passdb` and `userdb` with
`driver = passwd-file` and `args = username_format=%u /etc/webnoobs/mail/passwd`,
`default_fields = uid=vmail gid=vmail home=/var/vmail/%d/%n` on the userdb, and the
quota plugin (`mail_plugins = $mail_plugins quota`, `plugin { quota = maildir:User quota }`).

```
# /etc/postfix/main.cf
virtual_mailbox_domains = hash:/etc/webnoobs/mail/domains hash:/etc/webnoobs/mail/forward-domains
virtual_alias_maps      = hash:/etc/webnoobs/mail/forwards
virtual_mailbox_maps    = hash:/etc/webnoobs/mail/mailboxes
virtual_transport       = lmtp:unix:private/dovecot-lmtp
```

Outgoing mail is signed once OpenDKIM reads the agent's tables:

```
# /etc/opendkim.conf
KeyTable      /etc/webnoobs/mail/dkim.keytable
SigningTable  refile:/etc/webnoobs/mail/dkim.signingtable
Socket        inet:8891@localhost

# /etc/postfix/main.cf
smtpd_milters = inet:localhost:8891
non_smtpd_milters = inet:localhost:8891
```

OpenDKIM reads its tables at start: `systemctl reload opendkim` after the first
mailbox of a new domain, or install the hook plugin `plugins/on-mail-set`, which does that.

## SFTP wiring (once)

The agent only sets passwords, group membership and the public keys (in files of
root's under `-sftp-keys-dir`, so a customer cannot add options to a key). Tell sshd what members of
that group may do, in `/etc/ssh/sshd_config.d/webnoobs.conf`, then `systemctl reload ssh`:

```
Match Group webnoobs-sftp
    PasswordAuthentication yes
    AuthorizedKeysFile /etc/webnoobs/sftp-keys/%u
    ForceCommand internal-sftp -d %d
    AllowTcpForwarding no
    X11Forwarding no
    PermitTTY no

# Every site account, in the group or not. A site's folder is its account's home, and PHP can write
# there: without this a customer plants .ssh/authorized_keys and signs in with it, SFTP on or off,
# with port forwarding. For members of the group the block above already answered these settings.
Match User wn-*
    AuthorizedKeysFile none
    PasswordAuthentication no
    AllowTcpForwarding no
    X11Forwarding no
    PermitTTY no
    ForceCommand /usr/sbin/nologin
```

The second block is not optional. Once an hour the agent asks sshd how it would treat a site account
(`sshd -T`); while keys from the account's own folder would be accepted it logs a warning and tells
the panel, which shows it to admins on the dashboard.

There is no chroot: a site's folder belongs to its own account, and sshd only
chroots into folders owned by root. A customer can therefore read what any
Unix user can (for example `/etc/passwd`), but not other sites.

## Plugins

A plugin is any executable in `/etc/webnoobs/plugins/` (shell, Python, Go,
anything). It runs as root, so the agent refuses one that is group- or
world-writable. No shell is involved; the job arrives as JSON on stdin.
Exit 0 means done, anything else marks the job failed.

**Job plugins** add a new kind of work. The plugin `dns` receives every
`generated/dns/*.json` the panel (or your billing system) writes. A top-level
`"password"` sealed by the panel is decrypted before the plugin sees it.

**Hook plugins** react to what the agent already does:

| File name | stdin |
|---|---|
| `on-domain-applied` | `{"domain","docroot"}` |
| `on-domain-removed` | `{"domain"}` |
| `on-database-create`, `-password`, `-drop` | `{"name","user"}` |
| `on-mail-set`, `on-mail-delete` | `{"address"}` |
| `on-domain-restored` | `{"domain","day"}` |
| `on-database-restored` | `{"name","day"}` |
| `on-sftp-set`, `on-sftp-disable` | `{"domain","user"}` |
| `on-protect-set`, `on-protect-delete` | `{"domain","path"}` |
| `on-app-installed` | `{"domain","app"}` |
| `on-cert-installed` | `{"domain"}` |

A ready-made one is in [`plugins/`](plugins): `on-mail-set` reloads OpenDKIM so a new mail domain is signed right away.

```sh
#!/bin/sh
# /etc/webnoobs/plugins/on-domain-applied: tell the monitoring about new sites
domain=$(jq -r .domain) && curl -fsS -d "host=$domain" https://monitoring.internal/watch
```

## Checking it against the real services

`go test` runs the agent against stand-ins. `e2e.sh` runs it against the real
nginx, PHP-FPM, MariaDB, Postfix and cron in a throwaway Debian 13 container
and checks the result from the outside (a page served by PHP as the site's own
account, a database login, ACLs, backup and restore, an SFTP login, a delivered and signed mail, …):

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/webnoobs-agent .
docker run --rm -v "$PWD:/src:ro" -v /tmp/webnoobs-agent:/agent:ro debian:13 sh /src/e2e.sh
```

Mount the panel's Linux binary as well and a second part runs the real panel
as its unprivileged user: sign in, create a site, a database, a mailbox and an
SFTP login over its pages and API, then check each of them against the real
service with the password the panel showed:

```sh
cargo build --release   # in the repository root, on Linux
docker run --rm -v "$PWD:/src:ro" -v /tmp/webnoobs-agent:/agent:ro \
  -v "$PWD/../target/release/webnoobs-panel:/panel:ro" debian:13 sh /src/e2e.sh
```

sshd, Dovecot, Postfix and OpenDKIM are configured there from the blocks in
this README, so those are checked too: a mail is delivered into a mailbox with
the domain's DKIM signature, and forwards and the catch-all send mail on. Not
covered: real certificates (they need a public name; a self-signed stand-in is
used) and anything that needs systemd (a small script stands in for `systemctl`).

## Not covered (compared with Plesk)

The agent applies everything the panel can express today. These Plesk
features have no built-in support; each is a job plugin away, and the panel
has no pages for them yet:

| Feature | Status |
|---|---|
| DNS zones | Not managed. Customers keep DNS at their registrar (see the main README) |
| FTP, SSH shell | SFTP only (see above); no plain FTP and no shell |
| Backups off the machine | Backups stay on the same server; copy `/var/lib/webnoobs-agent/backups/` elsewhere yourself |
| Firewall, fail2ban, webmail, spam filter | Install and configure on the host yourself |
| Statistics | Visitors, requests and bytes per day only; no referrers, pages or browsers |
| App installers | WordPress only, and only the installation: updates happen inside WordPress |
| Git deploy, Docker | None |
