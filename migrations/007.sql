-- Password-protected folders: visitors need a login for a folder of the site ('' = the whole site).
CREATE TABLE protected_dirs (
  id         INTEGER PRIMARY KEY,
  domain_id  INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  path       TEXT    NOT NULL,
  username   TEXT    NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (domain_id, path)
);
