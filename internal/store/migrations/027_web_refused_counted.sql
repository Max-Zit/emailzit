-- Refused attempts of a hosting account count towards the automatic block
-- only after this time (set when its mail is blocked or unblocked, so
-- lifting the block starts afresh), as spam_counted_from for mailboxes.
ALTER TABLE customer_web_uids ADD COLUMN refused_counted_from timestamptz NOT NULL DEFAULT '-infinity';
