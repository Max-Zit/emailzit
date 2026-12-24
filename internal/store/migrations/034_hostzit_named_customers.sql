-- Which HostZit has named which customer UUID as the customer of one of
-- its websites (the relay asks HostZit about every website domain).
--
-- A link that serves only its own customers may bring the UUID of a new
-- customer only while no OTHER HostZit has named that UUID (review of
-- 2026-12-24, E-R9). That fact used to be read from relay_domains, whose
-- rows are pruned after 30 days without a question and rewritten when a
-- domain changes hands - so the protection lapsed. It is kept here
-- instead, from the first time a link names a UUID, for as long as the
-- link exists (a link that is removed, or that points to another server,
-- forgets what it named).

CREATE TABLE hostzit_named_customers (
    customer_id text   NOT NULL,
    link_id     bigint NOT NULL REFERENCES hostzit_links(id) ON DELETE CASCADE,
    first_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (customer_id, link_id)
);

INSERT INTO hostzit_named_customers(customer_id, link_id, first_at)
    SELECT lower(hz_customer), link_id, min(created_at) FROM relay_domains
    WHERE hz_customer <> '' GROUP BY lower(hz_customer), link_id
    ON CONFLICT DO NOTHING;
