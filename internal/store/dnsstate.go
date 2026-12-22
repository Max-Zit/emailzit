package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// DomainDNSState is what the hourly DNS round last saw in the public DNS
// for one mail domain. The panel checks the records live while an
// administrator watches; this is the saved answer, so a console reading
// the API never starts a pile of DNS lookups. Each field is "ok",
// "missing" or "different", or empty while nothing has been checked yet.
type DomainDNSState struct {
	MX        string
	SPF       string
	DKIM      string
	DMARC     string
	MTASTS    string
	TLSRPT    string
	CheckedAt time.Time
	// Error is empty when the round could ask the DNS. Otherwise it is a
	// short code - "resolver", "timeout" or "refused" - and the six states
	// are the ones of the last round that worked, so a console can tell
	// "not checked" from "the check failed".
	Error string
}

// SaveDomainDNSState stores the states of one domain.
func (s *Store) SaveDomainDNSState(ctx context.Context, domainID string, st DomainDNSState) error {
	if !ValidID(domainID) {
		return ErrNotFound
	}
	_, err := s.db.Exec(ctx, `INSERT INTO domain_dns_state(domain_id, mx, spf, dkim, dmarc, mta_sts, tlsrpt, checked_at, error)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (domain_id) DO UPDATE SET mx=EXCLUDED.mx, spf=EXCLUDED.spf, dkim=EXCLUDED.dkim, dmarc=EXCLUDED.dmarc,
			mta_sts=EXCLUDED.mta_sts, tlsrpt=EXCLUDED.tlsrpt, checked_at=EXCLUDED.checked_at, error=EXCLUDED.error`,
		domainID, st.MX, st.SPF, st.DKIM, st.DMARC, st.MTASTS, st.TLSRPT, st.CheckedAt, st.Error)
	return err
}

// SaveDomainDNSError records that the round could not ask the DNS at all.
// The six states keep what the last round that worked saw: a state that
// was "ok" yesterday is not turned into "missing" because our own resolver
// was down for an hour.
func (s *Store) SaveDomainDNSError(ctx context.Context, domainID, code string, at time.Time) error {
	if !ValidID(domainID) {
		return ErrNotFound
	}
	_, err := s.db.Exec(ctx, `INSERT INTO domain_dns_state(domain_id, checked_at, error) VALUES($1,$2,$3)
		ON CONFLICT (domain_id) DO UPDATE SET checked_at=EXCLUDED.checked_at, error=EXCLUDED.error`,
		domainID, at, code)
	return err
}

// DomainDNSStateOf reads the saved states of one domain. A domain that has
// not been checked yet answers an empty state and no error.
func (s *Store) DomainDNSStateOf(ctx context.Context, domainID string) (DomainDNSState, error) {
	var st DomainDNSState
	if !ValidID(domainID) {
		return st, ErrNotFound
	}
	err := s.db.QueryRow(ctx, `SELECT mx, spf, dkim, dmarc, mta_sts, tlsrpt, checked_at, error FROM domain_dns_state WHERE domain_id=$1`, domainID).
		Scan(&st.MX, &st.SPF, &st.DKIM, &st.DMARC, &st.MTASTS, &st.TLSRPT, &st.CheckedAt, &st.Error)
	if errors.Is(err, pgx.ErrNoRows) {
		return DomainDNSState{}, nil
	}
	return st, err
}
