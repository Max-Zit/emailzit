package store

import (
	"context"
	"time"
)

// Mail of a deleted mailbox or domain that is still at the live path,
// because the mail helper did not move it away when the row went. The panel
// tries again at every apply; until then the mail is neither deleted nor
// reachable, and a new mailbox on the same address would inherit it, so it
// is written down rather than lost in a log line (0.19, finding N2).

// MailLeftover is one such piece of mail.
type MailLeftover struct {
	ID         int64
	CustomerID string
	Domain     string
	LocalPart  string // empty: the whole domain
	What       string
	LastError  string
	Tries      int
	CreatedAt  time.Time
	TriedAt    *time.Time
}

// Address is the mailbox the leftover belongs to, or the domain.
func (l *MailLeftover) Address() string {
	if l.LocalPart == "" {
		return l.Domain
	}
	return l.LocalPart + "@" + l.Domain
}

// clipErr shortens an error for the table (at a character boundary).
func clipErr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n] + "…"
}

// AddMailLeftover writes one down (the same path twice stays one row and
// keeps the first time it was seen).
func (s *Store) AddMailLeftover(ctx context.Context, customerID, domain, localPart, what, lastErr string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO mail_leftovers (customer_id, domain, local_part, what, last_error, tries, tried_at)
                VALUES ($1,$2,$3,$4,$5,1,now())
                ON CONFLICT (customer_id, domain, local_part)
                DO UPDATE SET last_error = EXCLUDED.last_error, tries = mail_leftovers.tries + 1, tried_at = now()`,
		customerID, domain, localPart, what, clipErr(lastErr, 500))
	return err
}

// MailLeftovers lists them, oldest first.
func (s *Store) MailLeftovers(ctx context.Context) ([]*MailLeftover, error) {
	rows, err := s.db.Query(ctx, `SELECT id, customer_id, domain, local_part, what, last_error, tries, created_at, tried_at
                FROM mail_leftovers ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*MailLeftover
	for rows.Next() {
		l := &MailLeftover{}
		if err := rows.Scan(&l.ID, &l.CustomerID, &l.Domain, &l.LocalPart, &l.What, &l.LastError, &l.Tries, &l.CreatedAt, &l.TriedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// MailLeftoverDone removes one after the helper moved the mail away.
func (s *Store) MailLeftoverDone(ctx context.Context, id int64) error {
	_, err := s.db.Exec(ctx, `DELETE FROM mail_leftovers WHERE id = $1`, id)
	return err
}

// MailLeftoverFailed records why a try failed.
func (s *Store) MailLeftoverFailed(ctx context.Context, id int64, lastErr string) error {
	_, err := s.db.Exec(ctx, `UPDATE mail_leftovers SET last_error = $2, tries = tries + 1, tried_at = now() WHERE id = $1`,
		id, clipErr(lastErr, 500))
	return err
}
