-- More PHP settings per site: how long a request may run (seconds, one of the choices in src/config.rs)
-- and whether PHP errors are shown to visitors (for debugging).
ALTER TABLE domains ADD COLUMN php_seconds INTEGER NOT NULL DEFAULT 30;
ALTER TABLE domains ADD COLUMN php_display_errors INTEGER NOT NULL DEFAULT 0;
