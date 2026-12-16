-- What the hourly DNS round last saw for each mail domain. The panel's
-- "Check DNS" button asks the name servers live, which is right for a page
-- an administrator is looking at, but an API call must never start a pile
-- of DNS lookups: a central console reads the state saved here instead.
-- Each column holds ok, missing or different, or '' while nothing has been
-- checked yet.
CREATE TABLE domain_dns_state (
	domain_id  uuid PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
	mx         text NOT NULL DEFAULT '',
	spf        text NOT NULL DEFAULT '',
	dkim       text NOT NULL DEFAULT '',
	dmarc      text NOT NULL DEFAULT '',
	mta_sts    text NOT NULL DEFAULT '',
	tlsrpt     text NOT NULL DEFAULT '',
	checked_at timestamptz NOT NULL
);
