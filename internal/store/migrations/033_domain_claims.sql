-- A domain somebody else parked can be taken over by proving control.
--
-- Any customer can add a name without proving anything, and from that
-- moment nobody else can add it: the unique index on domains(name) is
-- what keeps a name unambiguous for every view and map that looks one up
-- (mda_users, mda_logins, the transport and virtual maps), so two
-- customers holding one name is not an option - mail reaching the wrong
-- customer is far worse than the squatting.
--
-- What makes a way out safe is that an UNVERIFIED domain carries no mail
-- and no sign-in at all: every one of those views requires d.verified.
-- So a name that was only parked can move to whoever proves control by a
-- TXT record, and nothing was flowing to break. A VERIFIED domain is
-- never taken over this way.
--
-- One claim per name and customer; the token is the one the claimant has
-- to publish.
CREATE TABLE domain_claims (
    domain_id   uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    customer_id uuid NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    token       text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (domain_id, customer_id)
);
