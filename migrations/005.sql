-- Mail forwards: mail to local_part@domain is passed on to destination.
CREATE TABLE mail_forwards (
  id          INTEGER PRIMARY KEY,
  domain_id   INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  local_part  TEXT    NOT NULL,
  destination TEXT    NOT NULL,
  created_at  INTEGER NOT NULL,
  UNIQUE (domain_id, local_part, destination)
);
