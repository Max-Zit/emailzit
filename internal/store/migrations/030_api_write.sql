-- What a central console (FullZit) needs to MANAGE mailboxes over the API,
-- next to the reading of 0.15. Everything here is added; no call that
-- exists changes shape, and nothing a write can do is on after an update:
-- a write needs a token with one of the new permissions, and an
-- administrator has to make such a token by hand.

-- A token may be told that its writes wait for a second administrator in
-- EmailZit (four eyes), with an exception for containment - switching a
-- compromised mailbox off and signing it out - which has to work at once.
-- Switching a mailbox back on is never exempt.
ALTER TABLE api_tokens ADD COLUMN approvals boolean NOT NULL DEFAULT false;
ALTER TABLE api_tokens ADD COLUMN approvals_except_containment boolean NOT NULL DEFAULT false;

-- An approval may now come from an API token instead of a panel user.
ALTER TABLE approvals ALTER COLUMN requested_by DROP NOT NULL;
ALTER TABLE approvals ADD COLUMN api_token_id uuid REFERENCES api_tokens(id) ON DELETE SET NULL;
-- What the call asked for, in words, so the approving administrator sees
-- it without the sealed form; and the action's object.
ALTER TABLE approvals ADD COLUMN target text NOT NULL DEFAULT '';
-- No constraint that one of the two requesters must be there: revoking a
-- token sets api_token_id to NULL (that is what an administrator does when
-- something is wrong), and a check would then refuse the revocation. The
-- code always sets one of the two; a request whose token is gone simply
-- shows no requester.
CREATE INDEX approvals_api_token ON approvals (api_token_id) WHERE api_token_id IS NOT NULL;

-- The audit log gains the customer an entry belongs to, so a console can
-- ask for one customer's entries instead of searching the text. The hash
-- chain covers eight named fields (auditHash) and a new column changes no
-- hash, so entries that exist stay verifiable.
ALTER TABLE audit_log ADD COLUMN customer_id uuid;
CREATE INDEX audit_log_customer ON audit_log (customer_id, id DESC) WHERE customer_id IS NOT NULL;

-- One-time links with which the owner of a new mailbox sets its first
-- password. Only the hash of the link is stored, like an API token and the
-- one-time SSO link: whoever reads the database cannot use a link.
CREATE TABLE mailbox_password_links (
    hash       text PRIMARY KEY,
    mailbox_id uuid NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    sent_to    text NOT NULL,
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);
CREATE INDEX mailbox_password_links_mailbox ON mailbox_password_links (mailbox_id, created_at DESC);
