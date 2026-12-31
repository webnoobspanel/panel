-- Plan limits per customer, next to max_domains. Admins are not limited.
-- The defaults are what every account could have before, so nobody loses anything.
ALTER TABLE users ADD COLUMN max_mailboxes INTEGER NOT NULL DEFAULT 100;
ALTER TABLE users ADD COLUMN max_databases INTEGER NOT NULL DEFAULT 20;
-- Web space in megabytes, all sites together; 0 = no limit.
ALTER TABLE users ADD COLUMN disk_mb INTEGER NOT NULL DEFAULT 0;
