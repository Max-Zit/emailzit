package store

import (
	"context"
	"errors"

	"github.com/max-zit/emailzit/internal/auth"
)

// ErrParked says the name is on this server but only PARKED: the row
// exists, belongs to somebody else and was never verified, so it carries
// no mail at all. The customer who really owns the name can take it over
// by publishing the token of a claim.
var ErrParked = errors.New("the domain is on this server but not verified by its holder")

// ErrClaimNotProven: the TXT record of the claim is not in the DNS.
var ErrClaimNotProven = errors.New("the record of the claim is not in the DNS yet")

// Claim is a customer's claim to a name somebody else parked.
type Claim struct {
	DomainID   string
	CustomerID string
	Name       string
	Token      string
}

// ClaimDomain starts (or returns) a customer's claim to a parked name.
// It refuses when the name is verified, when it is free, when it already
// belongs to this customer, and when the parked row carries mailboxes or
// aliases - then a person has to look at it, because moving those would
// move somebody's mail.
func (s *Store) ClaimDomain(ctx context.Context, customerID, name string) (*Claim, error) {
	a, err := NormalizeDomain(name)
	if err != nil {
		return nil, err
	}
	if !ValidID(customerID) {
		return nil, ErrNotFound
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var id, holder string
	var verified bool
	err = tx.QueryRow(ctx, `SELECT id::text, customer_id::text, verified FROM domains WHERE name=$1 FOR UPDATE`, a).
		Scan(&id, &holder, &verified)
	if err != nil {
		return nil, notFound(err)
	}
	switch {
	case holder == customerID:
		return nil, ErrConflict // already this customer's
	case verified:
		// Its holder proved it. Only staff move a verified domain.
		return nil, ErrConflict
	}
	var used int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM mailboxes WHERE domain_id=$1)
		+ (SELECT count(*) FROM aliases WHERE domain_id=$1)`, id).Scan(&used); err != nil {
		return nil, err
	}
	if used > 0 {
		// Not a bare reservation any more: staff decide.
		return nil, ErrConflict
	}
	token := auth.RandomToken(16)
	err = tx.QueryRow(ctx, `INSERT INTO domain_claims(domain_id, customer_id, token) VALUES($1,$2,$3)
		ON CONFLICT (domain_id, customer_id) DO UPDATE SET token = domain_claims.token
		RETURNING token`, id, customerID, token).Scan(&token)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &Claim{DomainID: id, CustomerID: customerID, Name: a, Token: token}, nil
}

// ClaimOf reads a customer's claim to a name, if there is one.
func (s *Store) ClaimOf(ctx context.Context, customerID, name string) (*Claim, error) {
	a, err := NormalizeDomain(name)
	if err != nil {
		return nil, err
	}
	c := &Claim{CustomerID: customerID, Name: a}
	err = s.db.QueryRow(ctx, `SELECT c.domain_id::text, c.token FROM domain_claims c
		JOIN domains d ON d.id = c.domain_id WHERE d.name=$1 AND c.customer_id=$2`, a, customerID).
		Scan(&c.DomainID, &c.Token)
	if err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

// TakeOverDomain moves a parked name to the customer who proved control.
// proven is what the caller found in the DNS; this function does not look
// it up itself, the same way verifying a domain does not.
//
// It checks everything again inside the transaction: the row may have
// been verified, filled or moved since the claim was made.
func (s *Store) TakeOverDomain(ctx context.Context, customerID, name string, proven func(token string) bool) (*Domain, string, error) {
	a, err := NormalizeDomain(name)
	if err != nil {
		return nil, "", err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback(ctx)
	var id, holder, token string
	var verified bool
	err = tx.QueryRow(ctx, `SELECT d.id::text, d.customer_id::text, d.verified, c.token
		FROM domains d JOIN domain_claims c ON c.domain_id = d.id
		WHERE d.name=$1 AND c.customer_id=$2 FOR UPDATE OF d`, a, customerID).Scan(&id, &holder, &verified, &token)
	if err != nil {
		return nil, "", notFound(err)
	}
	if verified || holder == customerID {
		return nil, "", ErrConflict
	}
	var used int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM mailboxes WHERE domain_id=$1)
		+ (SELECT count(*) FROM aliases WHERE domain_id=$1)`, id).Scan(&used); err != nil {
		return nil, "", err
	}
	if used > 0 {
		return nil, "", ErrConflict
	}
	if !proven(token) {
		return nil, "", ErrClaimNotProven
	}
	// The claimant's own package has to have room for one more domain.
	p, err := lockCustomer(ctx, tx, customerID)
	if err != nil {
		return nil, "", err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM domains WHERE customer_id=$1`, customerID).Scan(&n); err != nil {
		return nil, "", err
	}
	if n >= p.MaxDomains {
		return nil, "", ErrLimit
	}
	if _, err := tx.Exec(ctx, `UPDATE domains SET customer_id=$2, verified=true WHERE id=$1`, id, customerID); err != nil {
		return nil, "", err
	}
	// Every claim to this name is spent, this one included.
	if _, err := tx.Exec(ctx, `DELETE FROM domain_claims WHERE domain_id=$1`, id); err != nil {
		return nil, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, "", err
	}
	d, err := s.DomainByID(ctx, Staff, id)
	return d, holder, err
}

// parked says the name is on this server, belongs to somebody else, was
// never verified and carries nothing: a bare reservation that the real
// owner may take over by publishing a record.
func (s *Store) parked(ctx context.Context, name, notCustomer string) bool {
	var yes bool
	err := s.db.QueryRow(ctx, `SELECT NOT d.verified AND d.customer_id::text <> $2
		AND NOT EXISTS(SELECT 1 FROM mailboxes WHERE domain_id = d.id)
		AND NOT EXISTS(SELECT 1 FROM aliases WHERE domain_id = d.id)
		FROM domains d WHERE d.name=$1`, name, notCustomer).Scan(&yes)
	return err == nil && yes
}
