package store

import (
	"context"
	"strings"
)

// Mail from websites (emailzit-sendmail): a hosting account of HostZit is
// known by its Linux user ID, which HostZit registers for the customer.

// WebSendLimits loads the limits and counts of a hosting account. The
// package's per-mailbox limits apply to each hosting account, the customer
// limit to all of them together with the mailboxes.
func (s *Store) WebSendLimits(ctx context.Context, uid int) (*SendLimits, error) {
	l := &SendLimits{WebUID: uid}
	err := s.db.QueryRow(ctx, `SELECT w.customer_id, w.send_blocked OR c.status <> 'active',
			p.send_per_hour, p.send_per_day, p.customer_per_hour, p.rcpt_per_msg,
			(SELECT COALESCE(sum(rcpts), 0) FROM send_log l WHERE l.web_uid = w.uid AND l.at > now() - interval '1 hour'),
			(SELECT COALESCE(sum(rcpts), 0) FROM send_log l WHERE l.web_uid = w.uid AND l.at > now() - interval '1 day'),
			(SELECT COALESCE(sum(rcpts), 0) FROM send_log l WHERE l.customer_id = w.customer_id AND l.at > now() - interval '1 hour')
		FROM customer_web_uids w JOIN customers c ON c.id = w.customer_id JOIN packages p ON p.id = c.package_id
		WHERE w.uid = $1`, uid).
		Scan(&l.CustomerID, &l.Blocked, &l.PerHour, &l.PerDay, &l.CustomerPerHour, &l.RcptPerMsg, &l.SentHour, &l.SentDay, &l.CustomerHour)
	if err != nil {
		return nil, notFound(err)
	}
	return l, nil
}

// LogWebRefused records an attempt of a hosting account refused by a limit
// and returns how many were refused for it in the last hour since its mail
// was last blocked or unblocked (refused_counted_from).
func (s *Store) LogWebRefused(ctx context.Context, uid int, reason string) (int, error) {
	if _, err := s.db.Exec(ctx, `INSERT INTO send_refused(web_uid, reason) VALUES($1,$2)`, uid, reason); err != nil {
		return 0, err
	}
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM send_refused r JOIN customer_web_uids w ON w.uid = r.web_uid
		WHERE r.web_uid=$1 AND r.at > now() - interval '1 hour' AND r.at > w.refused_counted_from`, uid).Scan(&n)
	return n, err
}

// BlockWebSending blocks the mail of a hosting account (abuse). It returns
// true only when it was not blocked yet, so the notice goes out once.
func (s *Store) BlockWebSending(ctx context.Context, uid int) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE customer_web_uids SET send_blocked=true, refused_counted_from=now() WHERE uid=$1 AND NOT send_blocked`, uid)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// SetWebSendBlocked blocks or allows mail from a hosting account.
func (s *Store) SetWebSendBlocked(ctx context.Context, sc Scope, uid int, blocked bool) error {
	// a change starts the abuse counts afresh: an unblocked account is not
	// blocked again by the attempts that led to the block
	tag, err := s.db.Exec(ctx, `UPDATE customer_web_uids SET send_blocked=$2,
			refused_counted_from = CASE WHEN send_blocked <> $2 THEN now() ELSE refused_counted_from END
		WHERE uid=$1 AND ($3 = '' OR customer_id::text = $3)`, uid, blocked, sc.CustomerID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// WebSender is a hosting account with its sending counts.
type WebSender struct {
	UID         int
	Blocked     bool
	Hour, Day   int
	RefusedHour int
}

// WebSenders lists the hosting accounts of a customer.
func (s *Store) WebSenders(ctx context.Context, customerID string) ([]WebSender, error) {
	rows, err := s.db.Query(ctx, `SELECT w.uid, w.send_blocked,
			(SELECT COALESCE(sum(rcpts),0) FROM send_log WHERE web_uid=w.uid AND at > now() - interval '1 hour'),
			(SELECT COALESCE(sum(rcpts),0) FROM send_log WHERE web_uid=w.uid AND at > now() - interval '1 day'),
			(SELECT count(*) FROM send_refused WHERE web_uid=w.uid AND at > now() - interval '1 hour')
		FROM customer_web_uids w WHERE w.customer_id=$1 ORDER BY w.uid`, customerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebSender
	for rows.Next() {
		var w WebSender
		if err := rows.Scan(&w.UID, &w.Blocked, &w.Hour, &w.Day, &w.RefusedHour); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// CustomerSendDomain tells whether a website of the customer may send as
// an address of the domain: the domain is the customer's, verified and on.
func (s *Store) CustomerSendDomain(ctx context.Context, customerID, domain string) (bool, error) {
	var ok bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM domains WHERE customer_id=$1 AND name=$2 AND verified AND NOT disabled)`,
		customerID, strings.ToLower(domain)).Scan(&ok)
	return ok, err
}

// CustomerCounts counts customers by status: those a HostZit link serves
// when l is a link that serves only the customers chosen for it, all of
// them otherwise. A client's HostZit learns nothing of how many other
// customers the server has.
func (s *Store) CustomerCounts(ctx context.Context, l *HostZitLink) (map[string]int, error) {
	var link int64
	if l != nil && !l.ScopeAll {
		link = l.ID
	}
	rows, err := s.db.Query(ctx, `SELECT status, count(*) FROM customers c
		-- $1::bigint for the same reason as in AuditEntries: compared with
		-- a bare 0 the parameter would be read as int4, and link ids are
		-- bigint. It comes from our own rows here, so it never overflowed,
		-- but the shape is the one that bit us.
		WHERE $1::bigint = 0 OR EXISTS (SELECT 1 FROM hostzit_link_customers lc WHERE lc.link_id = $1::bigint AND lc.customer_id = c.id)
		GROUP BY status`, link)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// CustomerByMailUID finds the customer whose mail is delivered as that
// user ID. Dovecot runs a Sieve auto-reply as it, so the submit socket
// can tell whose mail is being sent from the user ID of the connecting
// process - the same way it tells which hosting account a website is.
//
// The ID names a CUSTOMER, not a mailbox: every mailbox of a customer is
// delivered as the same user (mda_users: 2000000 + c.number), because the
// mail files belong to the customer. So it says whose mail this is, and
// the address in the message still has to be checked against that
// customer's own domains.
func (s *Store) CustomerByMailUID(ctx context.Context, uid int) (customerID string, err error) {
	err = s.db.QueryRow(ctx, `SELECT id::text FROM customers WHERE 2000000 + number = $1 AND status <> 'terminated'`, uid).Scan(&customerID)
	if err != nil {
		return "", notFound(err)
	}
	return customerID, nil
}
