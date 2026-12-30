-- 0.21: what came of an approved API request, and the right it needed.
--
-- Until now a console that asked for something and got "approved" could
-- not learn whether the change had actually happened: the work ran inside
-- the administrator's own page request, and a failure quietly put the
-- request back to 'pending'. A console polling in between read 'approved'
-- for something that later failed. Agreed with the FullZit routine on
-- 2026-12-30: the state only ever moves forward, and a failed request is
-- retried by asking again, not by approving the same one twice.
--
-- need_scope is the right the call needed when it was made, so that it
-- can be checked against the token AGAIN at the moment an administrator
-- approves it. Without it a request outlives the right it was made with:
-- a token that has since been deleted, has expired, or has had the right
-- taken away (unticking the restore box on a re-connect does exactly
-- that) would still have its stored request carried out.

ALTER TABLE approvals ADD COLUMN need_scope text NOT NULL DEFAULT '';

-- '' is "nothing to say yet"; the API answers null for it.
ALTER TABLE approvals ADD COLUMN result text NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN result_message text NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN result_folder text NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN result_messages integer NOT NULL DEFAULT 0;
ALTER TABLE approvals ADD COLUMN result_at timestamptz;

-- An API request that is already approved is done: until this version a
-- failure put it back to 'pending', so 'approved' never meant anything
-- else. Said this way the field is true for the rows that are already
-- there instead of being empty for them for ever.
UPDATE approvals SET result = 'done', result_at = decided_at
 WHERE api_token_id IS NOT NULL AND status = 'approved';

-- 0.21 (F1): the right to bring mail back is handed out by a tick on the
-- Allow page, like "enable mailboxes" next to it. Without this a FullZit
-- could only get mailboxes:restore from a token made by hand, which is
-- the one thing CONNECT exists to avoid.
--
-- What the page shows is what the token has: a re-connect without the
-- tick takes the right away again, so the column is read at every
-- hand-out and never assumed.

ALTER TABLE connect_clients ADD COLUMN restore_enable boolean NOT NULL DEFAULT false;
ALTER TABLE connect_codes ADD COLUMN restore_enable boolean NOT NULL DEFAULT false;
