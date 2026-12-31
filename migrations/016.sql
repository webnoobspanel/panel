-- Public SSH keys for a site's SFTP login, one per line.
ALTER TABLE domains ADD COLUMN sftp_keys TEXT NOT NULL DEFAULT '';
