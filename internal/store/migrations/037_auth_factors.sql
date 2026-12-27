-- Several second factors per account (0.19, finding N8): authenticator apps
-- with a secret of their own, and security keys or passkeys (WebAuthn).
-- Until now an account had exactly one secret, so once it was set up on a
-- phone it could not be added anywhere else.
--
-- The owner is a panel user (users.id as text) or a mailbox (its uuid as
-- text); both sign-ins use the same table.
CREATE TABLE auth_factors (
    id           bigserial PRIMARY KEY,
    owner_kind   text        NOT NULL CHECK (owner_kind IN ('user', 'mailbox')),
    owner_id     text        NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('totp', 'key')),
    name         text        NOT NULL,
    secret       text        NOT NULL DEFAULT '',   -- totp: sealed secret
    last_step    bigint      NOT NULL DEFAULT 0,    -- totp: replay guard of THIS app
    cred_id      bytea,                             -- key: credential id
    public_key   bytea,                             -- key: PKIX public key
    alg          int         NOT NULL DEFAULT 0,    -- key: COSE algorithm
    sign_count   bigint      NOT NULL DEFAULT 0,    -- key: counter of THIS key
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    UNIQUE (owner_kind, owner_id, name)
);
CREATE INDEX auth_factors_owner ON auth_factors (owner_kind, owner_id);
CREATE UNIQUE INDEX auth_factors_cred ON auth_factors (cred_id) WHERE cred_id IS NOT NULL;

-- The factor every account already has becomes its first row, so nobody has
-- to set an app up again.
INSERT INTO auth_factors (owner_kind, owner_id, kind, name, secret, last_step, created_at)
SELECT 'user', id::text, 'totp', 'Authenticator', totp_secret, totp_last_step, created_at
FROM users WHERE totp_enabled AND totp_secret <> '';
INSERT INTO auth_factors (owner_kind, owner_id, kind, name, secret, last_step, created_at)
SELECT 'mailbox', id::text, 'totp', 'Authenticator', totp_secret, totp_last_step, created_at
FROM mailboxes WHERE totp_enabled AND totp_secret <> '';

-- users.totp_secret / mailboxes.totp_secret stay filled with the OLDEST
-- remaining authenticator app of the account, and totp_enabled stays "this
-- account has at least one app". They are not read by 0.19 any more (the
-- table is the truth); they are kept in step so that going back to 0.18
-- still finds a secret the account's first app really produces. An account
-- whose only factor is a security key has totp_enabled false, so 0.18 would
-- ask it to set an app up again rather than lock it out.
