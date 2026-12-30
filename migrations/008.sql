-- Aliases: more names (each with its www) that show the same site.
CREATE TABLE domain_aliases (
  id         INTEGER PRIMARY KEY,
  domain_id  INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  name       TEXT    NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);
