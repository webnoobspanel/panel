-- Send every visitor of the site on to another address (301), instead of serving its files. Empty = off.
ALTER TABLE domains ADD COLUMN redirect_to TEXT NOT NULL DEFAULT '';
