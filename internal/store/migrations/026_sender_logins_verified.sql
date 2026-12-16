-- Who may use a sender address, now only on domains that are verified and
-- not disabled, like every other view Postfix reads. Before, a send-as
-- alias counted on any domain of the customer: a customer who added
-- paypal.com (anyone can add any name, the proof comes later) and an
-- alias service@paypal.com with "may send as" could send as that address
-- through this server, DKIM-signed nowhere but accepted by the
-- sender-login check. The mailbox part gets the same rule (its sign-in
-- needs a verified domain anyway). CREATE OR REPLACE keeps the grants.
CREATE OR REPLACE VIEW mta_sender_logins AS
    SELECT m.address AS sender, m.address AS login
    FROM mailboxes m JOIN domains d ON d.id = m.domain_id JOIN customers c ON c.id = m.customer_id
    WHERE c.status = 'active' AND NOT m.disabled AND NOT m.send_blocked
      AND d.verified AND NOT d.disabled
    UNION ALL
    SELECT a.address, m.address
    FROM aliases a JOIN domains d ON d.id = a.domain_id
    JOIN mailboxes m ON m.address = ANY (a.destinations) AND m.customer_id = a.customer_id
    JOIN customers c ON c.id = a.customer_id
    WHERE a.send_as AND c.status = 'active' AND NOT m.disabled AND NOT m.send_blocked
      AND d.verified AND NOT d.disabled;
