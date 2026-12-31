-- Serve the customer's own 404.html and 50x.html from the web root instead of nginx's error pages.
ALTER TABLE domains ADD COLUMN error_pages INTEGER NOT NULL DEFAULT 0;
