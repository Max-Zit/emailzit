-- When the hourly DNS round cannot ask at all (the resolver is down, the
-- name servers time out or refuse), the saved states stay as they were and
-- a console could not tell "not checked" from "the check failed". A short
-- code says which it was.
ALTER TABLE domain_dns_state ADD COLUMN error text NOT NULL DEFAULT '';
