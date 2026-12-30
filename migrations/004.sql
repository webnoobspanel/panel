-- SFTP access to a site's files is off until its owner turns it on.
ALTER TABLE domains ADD COLUMN sftp_enabled INTEGER NOT NULL DEFAULT 0;
