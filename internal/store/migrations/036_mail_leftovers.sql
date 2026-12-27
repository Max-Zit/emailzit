-- Mail that still lies at the live path although its mailbox or domain is
-- deleted, because the mail helper refused or was not reachable when the
-- row went (0.19, finding N2). Every apply tries them again; a row goes as
-- soon as the helper has moved the mail to the trash.
CREATE TABLE mail_leftovers (
    id          bigserial PRIMARY KEY,
    customer_id uuid        NOT NULL,
    domain      text        NOT NULL,
    local_part  text        NOT NULL DEFAULT '',  -- empty: the whole domain
    what        text        NOT NULL,             -- what was deleted, for the notice
    last_error  text        NOT NULL DEFAULT '',
    tries       int         NOT NULL DEFAULT 0,
    created_at  timestamptz NOT NULL DEFAULT now(),
    tried_at    timestamptz,
    UNIQUE (customer_id, domain, local_part)
);
