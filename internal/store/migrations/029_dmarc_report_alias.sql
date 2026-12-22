-- On a domain with a catch-all the DMARC reports landed in the catch-all
-- mailbox: mta_aliases had no row for dmarc-reports@<domain>, so the
-- catch-all row '@domain' caught it, and virtual aliases are resolved
-- BEFORE the transport map (migration 014) — the report never reached
-- "emailzit-server --dmarc-report" and the domain's DMARC page stayed
-- empty. The report address now maps to itself, exactly like a mailbox.
CREATE OR REPLACE VIEW mta_aliases AS
    SELECT a.address, array_to_string(a.destinations, ',') AS destinations
    FROM aliases a JOIN domains d ON d.id = a.domain_id JOIN customers c ON c.id = a.customer_id
    WHERE d.verified AND NOT d.disabled AND c.status <> 'terminated'
    UNION ALL
    -- every mailbox maps to itself, so a catch-all never swallows it
    SELECT m.address, m.address
    FROM mailboxes m JOIN domains d ON d.id = m.domain_id JOIN customers c ON c.id = m.customer_id
    WHERE d.verified AND NOT d.disabled AND c.status <> 'terminated'
      AND NOT EXISTS (SELECT 1 FROM aliases a WHERE a.address = m.address)
    UNION ALL
    -- and so does the report address of every domain mail is received for
    SELECT 'dmarc-reports@' || t.name, 'dmarc-reports@' || t.name
    FROM mta_domains t
    WHERE NOT EXISTS (SELECT 1 FROM aliases a WHERE a.address = 'dmarc-reports@' || t.name)
      AND NOT EXISTS (SELECT 1 FROM mailboxes m WHERE m.address = 'dmarc-reports@' || t.name)
    UNION ALL
    SELECT '@' || d.name, d.catch_all
    FROM domains d JOIN customers c ON c.id = d.customer_id
    WHERE d.catch_all <> '' AND d.verified AND NOT d.disabled AND c.status <> 'terminated';
