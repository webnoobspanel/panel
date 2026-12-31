-- Addresses and networks whose visitors the site turns away, space separated.
ALTER TABLE domains ADD COLUMN blocked_ips TEXT NOT NULL DEFAULT '';
