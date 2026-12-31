-- Automatic reply of a mailbox (out of office). An empty text means it is off.
ALTER TABLE mailboxes ADD COLUMN autoreply_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE mailboxes ADD COLUMN autoreply_text TEXT NOT NULL DEFAULT '';
