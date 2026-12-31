-- The owner took the site offline for a while: visitors get 503, as with a suspended site.
ALTER TABLE domains ADD COLUMN offline INTEGER NOT NULL DEFAULT 0;
