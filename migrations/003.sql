-- Scheduled tasks (cron jobs) of a domain. The agent runs them as the site's own Unix account.
CREATE TABLE cron_jobs (
  id         INTEGER PRIMARY KEY,
  domain_id  INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  schedule   TEXT    NOT NULL,
  command    TEXT    NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX cron_jobs_domain ON cron_jobs(domain_id);
