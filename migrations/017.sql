-- Which of the site's two names visitors end up on: 'both' (no redirect), 'bare' or 'www'.
ALTER TABLE domains ADD COLUMN preferred_name TEXT NOT NULL DEFAULT 'both';
