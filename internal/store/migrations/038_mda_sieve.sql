-- The personal Sieve script (filters and auto-reply) of a mailbox, for
-- the mail helper.
--
-- Until 0.19 that script was installed over ManageSieve with a webmail
-- token of the mailbox itself. That works only while the mailbox can sign
-- in, so on a SWITCHED-OFF mailbox the auto-reply could not be set at all
-- (mda_logins has "AND NOT m.disabled") -- which is exactly when an
-- out-of-office reply is wanted: the person has left and their address
-- should say so. It also meant nothing on the server side could ever
-- write the script again, the way the spam scripts are written again at
-- every apply, so a script the mail server refused stayed wrong until
-- somebody saved it by hand.
--
-- The helper writes it from here instead, as root, with no sign-in
-- anywhere. The same columns as mda_spam, plus the settings.
CREATE VIEW mda_sieve AS
    SELECT m.address, m.customer_id,
           2000000 + c.number AS uid,
           '/var/vmail/' || c.id || '/' || d.name || '/' || m.local_part AS home,
           m.sieve AS settings
    FROM mailboxes m JOIN domains d ON d.id = m.domain_id JOIN customers c ON c.id = m.customer_id
    WHERE c.status <> 'terminated';
