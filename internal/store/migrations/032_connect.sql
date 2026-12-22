-- CONNECT v1 (the FINAL text of 2026-12-22, the same in all six products):
-- a central console (FullZit) is connected with one click instead of API
-- tokens copied back and forth. OAuth 2.0 authorization code with PKCE,
-- reduced to what we need; the tokens it hands out are ordinary API tokens
-- of this console, visible and revocable in the token list. Hand-made
-- tokens keep working.

-- A token may now belong to the administrator who approved it: the tokens
-- of a connection end when that account is disabled, deleted or is no
-- longer an administrator.
ALTER TABLE api_tokens ADD COLUMN approver_id bigint REFERENCES users(id) ON DELETE CASCADE;

-- One row per console this server has connected with. The origin of the
-- redirect address identifies it: connecting again replaces the tokens of
-- the SAME console instead of making a second connection.
CREATE TABLE connect_clients (
    id            uuid PRIMARY KEY,
    client        text NOT NULL,
    name          text NOT NULL DEFAULT '',
    origin        text NOT NULL UNIQUE,
    redirect_uri  text NOT NULL,
    -- The address the exchange came from; the tokens are limited to it.
    -- It enters this list only after a completed exchange, so a link from
    -- a stranger never teaches this server an address.
    address       text NOT NULL DEFAULT '',
    access        text NOT NULL DEFAULT 'read',
    extra_enable  boolean NOT NULL DEFAULT false,
    approver_id   bigint REFERENCES users(id) ON DELETE SET NULL,
    read_token_id uuid REFERENCES api_tokens(id) ON DELETE SET NULL,
    act_token_id  uuid REFERENCES api_tokens(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_connect  timestamptz
);

-- A request that was checked and is waiting on the Allow page, and then
-- the code of an approved connection. The checked request is kept HERE and
-- never read back from hidden fields of the form.
CREATE TABLE connect_requests (
    id            text PRIMARY KEY,
    -- The administrator the page was shown to: only that person can
    -- approve this request, even though the id is already a secret.
    approver_id   bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client        text NOT NULL,
    name          text NOT NULL DEFAULT '',
    origin        text NOT NULL,
    redirect_uri  text NOT NULL,
    state         text NOT NULL,
    challenge     text NOT NULL,
    access        text NOT NULL CHECK (access IN ('read', 'read_act')),
    public_key    text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL
);
CREATE INDEX connect_requests_expires ON connect_requests (expires_at);
CREATE INDEX connect_requests_approver ON connect_requests (approver_id, created_at);

CREATE TABLE connect_codes (
    hash         text PRIMARY KEY,
    client       text NOT NULL,
    name         text NOT NULL DEFAULT '',
    origin       text NOT NULL,
    redirect_uri text NOT NULL,
    challenge    text NOT NULL,
    access       text NOT NULL CHECK (access IN ('read', 'read_act')),
    address      text NOT NULL DEFAULT '',
    -- The extra right of section 7 (switching a mailbox on again, which
    -- needs a second administrator): off unless it was ticked, also at a
    -- renewal.
    extra_enable boolean NOT NULL DEFAULT false,
    approver_id  bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz
);
CREATE INDEX connect_codes_expires ON connect_codes (expires_at);
