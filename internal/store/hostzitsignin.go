package store

import (
	"context"
	"time"
)

// HostZitSignin is what a paired HostZit said about "Sign in with HostZit"
// for customers when it was last asked: the client id (the link's id on
// HostZit's side), the issuer, where to send the customer's browser, the
// one redirect address HostZit accepts for this link and the public keys
// of the assertions. OK false: that HostZit does not offer it (too old, or
// the link was typed in by hand); Note says why.
type HostZitSignin struct {
	LinkID       int64
	OK           bool
	ClientID     string
	Issuer       string
	AuthorizeURL string
	RedirectURI  string
	JWKS         string
	Note         string
	CheckedAt    time.Time
}

const signinCols = `link_id, ok, client_id, issuer, authorize_url, redirect_uri, jwks, note, checked_at`

func scanSignin(row interface{ Scan(...any) error }) (*HostZitSignin, error) {
	d := &HostZitSignin{}
	return d, row.Scan(&d.LinkID, &d.OK, &d.ClientID, &d.Issuer, &d.AuthorizeURL, &d.RedirectURI, &d.JWKS, &d.Note, &d.CheckedAt)
}

// HostZitSignin loads what is known about the sign-in of one link.
func (s *Store) HostZitSignin(ctx context.Context, linkID int64) (*HostZitSignin, error) {
	d, err := scanSignin(s.db.QueryRow(ctx, `SELECT `+signinCols+` FROM hostzit_signin WHERE link_id=$1`, linkID))
	return d, notFound(err)
}

// HostZitSignins lists what is known about the sign-in of every link.
func (s *Store) HostZitSignins(ctx context.Context) (map[int64]*HostZitSignin, error) {
	rows, err := s.db.Query(ctx, `SELECT `+signinCols+` FROM hostzit_signin`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*HostZitSignin{}
	for rows.Next() {
		d, err := scanSignin(rows)
		if err != nil {
			return nil, err
		}
		out[d.LinkID] = d
	}
	return out, rows.Err()
}

// SaveHostZitSignin stores the answer of a link's HostZit (a link that is
// gone takes nothing: the foreign key refuses it).
func (s *Store) SaveHostZitSignin(ctx context.Context, d *HostZitSignin) error {
	_, err := s.db.Exec(ctx, `INSERT INTO hostzit_signin(`+signinCols+`) VALUES($1,$2,$3,$4,$5,$6,$7,$8,now())
		ON CONFLICT (link_id) DO UPDATE SET ok=EXCLUDED.ok, client_id=EXCLUDED.client_id, issuer=EXCLUDED.issuer,
			authorize_url=EXCLUDED.authorize_url, redirect_uri=EXCLUDED.redirect_uri, jwks=EXCLUDED.jwks, note=EXCLUDED.note, checked_at=now()`,
		d.LinkID, d.OK, d.ClientID, d.Issuer, d.AuthorizeURL, d.RedirectURI, d.JWKS, d.Note)
	return err
}
