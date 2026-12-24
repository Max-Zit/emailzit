-- "Sign in with HostZit" (customers): what each paired HostZit said about
-- its sign-in when it was last asked (GET /api/v1/link/emailzit/signin with
-- the link's hzt_ token). The customer sign-in page shows a button for a
-- link only while ok is true; the start of a sign-in asks again anyway.
-- The row goes with its link.
CREATE TABLE hostzit_signin (
    link_id       bigint PRIMARY KEY REFERENCES hostzit_links(id) ON DELETE CASCADE,
    ok            boolean NOT NULL DEFAULT false,
    client_id     text NOT NULL DEFAULT '',
    issuer        text NOT NULL DEFAULT '',
    authorize_url text NOT NULL DEFAULT '',
    redirect_uri  text NOT NULL DEFAULT '',
    jwks          text NOT NULL DEFAULT '',     -- public keys only (JSON Web Key Set)
    note          text NOT NULL DEFAULT '',     -- why not, for the HostZit page
    checked_at    timestamptz NOT NULL DEFAULT now()
);
