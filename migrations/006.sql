-- Per-site PHP limits, in megabytes. Each value is one of the choices in src/config.rs.
ALTER TABLE domains ADD COLUMN upload_mb INTEGER NOT NULL DEFAULT 32;
ALTER TABLE domains ADD COLUMN php_memory_mb INTEGER NOT NULL DEFAULT 256;
