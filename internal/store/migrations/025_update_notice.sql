-- The notice "a new version is available": the version a user hid it for
-- and until when (five days). A version newer than the hidden one shows
-- the notice again at once.
ALTER TABLE users ADD COLUMN update_hidden_version text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN update_hidden_until timestamptz;
