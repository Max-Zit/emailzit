package store

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SendLimits are the limits that apply to one mailbox right now.
type SendLimits struct {
	MailboxID  string
	WebUID     int // mail from a website (emailzit-sendmail) instead of a mailbox
	CustomerID string
	Blocked    bool
	// OnlyDisabled: the one reason Blocked is set is that the MAILBOX is
	// switched off - the customer is active and no staff block is on it.
	// An automatic reply may still go out then (submit/server.go): a
	// mailbox is switched off exactly when its address is supposed to say
	// "this person has left", and a reply that never leaves makes the
	// whole auto-reply a promise the server does not keep.
	OnlyDisabled    bool
	PerHour         int // recipients per hour (mailbox)
	PerDay          int
	CustomerPerHour int
	RcptPerMsg      int
	SentHour        int // recipients in the last hour (mailbox)
	SentDay         int
	CustomerHour    int
}

// SendLimitsFor loads the limits and the current counts of a signed-in
// mailbox (the SASL user name is its address). What a mailbox may send
// comes from its own plan (or its own override); what the whole customer
// may send comes from the customer's base package.
func (s *Store) SendLimitsFor(ctx context.Context, address string) (*SendLimits, error) {
	l := &SendLimits{}
	err := s.db.QueryRow(ctx, `SELECT m.id, m.customer_id, m.send_blocked OR c.status <> 'active' OR m.disabled,
			(m.disabled AND NOT m.send_blocked AND c.status = 'active'),
			COALESCE(m.send_per_hour, mp.send_per_hour), COALESCE(m.send_per_day, mp.send_per_day), p.customer_per_hour, p.rcpt_per_msg,
			(SELECT COALESCE(sum(rcpts), 0) FROM send_log l WHERE l.mailbox_id = m.id AND l.at > now() - interval '1 hour'),
			(SELECT COALESCE(sum(rcpts), 0) FROM send_log l WHERE l.mailbox_id = m.id AND l.at > now() - interval '1 day'),
			(SELECT COALESCE(sum(rcpts), 0) FROM send_log l WHERE l.customer_id = m.customer_id AND l.at > now() - interval '1 hour')
		FROM mailboxes m JOIN customers c ON c.id = m.customer_id JOIN packages p ON p.id = c.package_id
			JOIN packages mp ON mp.id = m.package_id
		WHERE m.address = $1`, strings.ToLower(address)).
		Scan(&l.MailboxID, &l.CustomerID, &l.Blocked, &l.OnlyDisabled, &l.PerHour, &l.PerDay, &l.CustomerPerHour, &l.RcptPerMsg, &l.SentHour, &l.SentDay, &l.CustomerHour)
	if err != nil {
		return nil, notFound(err)
	}
	return l, nil
}

// LogSent records an accepted message.
func (s *Store) LogSent(ctx context.Context, l *SendLimits, rcpts int, ip string) error {
	if l.WebUID > 0 {
		_, err := s.db.Exec(ctx, `INSERT INTO send_log(web_uid, customer_id, rcpts, client_ip) VALUES($1,$2,$3,$4)`, l.WebUID, l.CustomerID, rcpts, ip)
		return err
	}
	_, err := s.db.Exec(ctx, `INSERT INTO send_log(mailbox_id, customer_id, rcpts, client_ip) VALUES($1,$2,$3,$4)`, l.MailboxID, l.CustomerID, rcpts, ip)
	return err
}

// LogRefused records an attempt refused by a limit and returns how many
// were refused for the mailbox in the last hour since its sending was
// last blocked or unblocked (spam_counted_from): a mailbox staff just
// unblocked starts again from zero.
func (s *Store) LogRefused(ctx context.Context, mailboxID, reason string) (int, error) {
	if _, err := s.db.Exec(ctx, `INSERT INTO send_refused(mailbox_id, reason) VALUES($1,$2)`, mailboxID, reason); err != nil {
		return 0, err
	}
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM send_refused r JOIN mailboxes m ON m.id = r.mailbox_id
		WHERE r.mailbox_id=$1 AND r.at > now() - interval '1 hour' AND r.at > m.spam_counted_from`, mailboxID).Scan(&n)
	return n, err
}

// BlockSending stops a mailbox from sending (abuse); staff lift it. It
// returns true only when the mailbox was not blocked yet, so parallel
// sessions that all cross the threshold notify once.
func (s *Store) BlockSending(ctx context.Context, mailboxID string) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE mailboxes SET send_blocked=true, spam_counted_from=now() WHERE id=$1 AND NOT send_blocked`, mailboxID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// PurgeSendLog drops counts older than two days.
func (s *Store) PurgeSendLog(ctx context.Context) error {
	if _, err := s.db.Exec(ctx, `DELETE FROM send_log WHERE at < now() - interval '2 days'`); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, `DELETE FROM send_refused WHERE at < now() - interval '2 days'`)
	return err
}

// SentStats are the sending counts of a mailbox for the panels.
type SentStats struct{ Hour, Day, RefusedHour int }

// MailboxSentStats counts what a mailbox sent.
func (s *Store) MailboxSentStats(ctx context.Context, mailboxID string) (SentStats, error) {
	var st SentStats
	err := s.db.QueryRow(ctx, `SELECT
		(SELECT COALESCE(sum(rcpts),0) FROM send_log WHERE mailbox_id=$1 AND at > now() - interval '1 hour'),
		(SELECT COALESCE(sum(rcpts),0) FROM send_log WHERE mailbox_id=$1 AND at > now() - interval '1 day'),
		(SELECT count(*) FROM send_refused WHERE mailbox_id=$1 AND at > now() - interval '1 hour')`, mailboxID).Scan(&st.Hour, &st.Day, &st.RefusedHour)
	return st, err
}

// ---- DKIM

// DKIMKey is the signing key of a domain.
type DKIMKey struct {
	Domain   string
	Selector string
	Private  string // PEM (PKCS#8), only for the root helper
	Public   string // base64 DER, the p= of the DNS record
	Created  time.Time
}

// Record is the TXT value of the key's DNS record.
func (k *DKIMKey) Record() string { return "v=DKIM1; k=rsa; p=" + k.Public }

// RecordName is where the TXT record goes.
func (k *DKIMKey) RecordName() string { return k.Selector + "._domainkey." + k.Domain }

// EnsureDKIM creates the DKIM key of a domain if it has none yet and returns
// it (with the private key, for the root helper).
func (s *Store) EnsureDKIM(ctx context.Context, domainID string) (*DKIMKey, error) {
	k, err := s.DKIM(ctx, domainID)
	if err == nil && k.Selector != "" {
		return k, nil
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	return s.NewDKIM(ctx, domainID)
}

// NewDKIM makes a new key for a domain (replacing the old one: the DNS
// record must be updated; with HostZit this happens by itself).
func (s *Store) NewDKIM(ctx context.Context, domainID string) (*DKIMKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	priv := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	sel := "ez" + s.now().UTC().Format("200601")
	// a second key in the same month gets a suffix
	var cur string
	_ = s.db.QueryRow(ctx, `SELECT dkim_selector FROM domains WHERE id=$1`, domainID).Scan(&cur)
	if strings.HasPrefix(cur, sel) {
		i := (len(cur) - len(sel)) % 26
		sel += "abcdefghijklmnopqrstuvwxyz"[i : i+1]
	}
	tag, err := s.db.Exec(ctx, `UPDATE domains SET dkim_selector=$2, dkim_private=$3, dkim_public=$4, dkim_created=$5 WHERE id=$1`,
		domainID, sel, s.box.seal("domains.dkim_private", priv), base64.StdEncoding.EncodeToString(pub), s.now())
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.DKIM(ctx, domainID)
}

// DKIM loads the key of a domain (Selector "" = none yet).
func (s *Store) DKIM(ctx context.Context, domainID string) (*DKIMKey, error) {
	if !ValidID(domainID) {
		return nil, ErrNotFound
	}
	k := &DKIMKey{}
	var sealed string
	var created *time.Time
	err := s.db.QueryRow(ctx, `SELECT name, dkim_selector, dkim_private, dkim_public, dkim_created FROM domains WHERE id=$1`, domainID).
		Scan(&k.Domain, &k.Selector, &sealed, &k.Public, &created)
	if err != nil {
		return nil, notFound(err)
	}
	if created != nil {
		k.Created = *created
	}
	if sealed != "" {
		if k.Private, err = s.box.open("domains.dkim_private", sealed); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// AllDKIM lists the keys of all domains that have one (the helper writes
// them all at start).
func (s *Store) AllDKIM(ctx context.Context) ([]*DKIMKey, error) {
	rows, err := s.db.Query(ctx, `SELECT id FROM domains WHERE dkim_selector <> '' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	var out []*DKIMKey
	for _, id := range ids {
		k, err := s.DKIM(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// LogEntry is a line of the delivery log.
type LogEntry struct {
	At        time.Time
	QueueID   string
	Sender    string
	Recipient string
	Status    string
	Relay     string
	DSN       string
	Info      string
}

// LogFilter narrows the delivery log.
type LogFilter struct {
	Query  string // address or part of it
	Status string
	Limit  int
}

// DeliveryLog lists the newest entries in the scope: a customer sees what
// was sent from or to its own VERIFIED domains. A domain is added before
// it is proven, and anyone can add any name, so counting unverified ones
// would let a customer who adds gmail.com read every message the other
// customers send to gmail. The log has no customer of its own (the
// outbound mark says how a message left, not whose it was, and would hide
// the mail between two customers of this server), so the sender's domain
// stands for what a customer sent and the recipient's for what it got.
func (s *Store) DeliveryLog(ctx context.Context, sc Scope, f LogFilter) ([]LogEntry, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	rows, err := s.db.Query(ctx, `SELECT at, queue_id, sender, recipient, status, relay, dsn, info FROM mail_log l
		WHERE ($1 = '' OR split_part(l.recipient, '@', 2) IN (SELECT name FROM domains WHERE customer_id::text = $1 AND verified)
		           OR split_part(l.sender, '@', 2) IN (SELECT name FROM domains WHERE customer_id::text = $1 AND verified))
		  AND ($2 = '' OR l.recipient LIKE $2 OR l.sender LIKE $2)
		  AND ($3 = '' OR l.status = $3)
		ORDER BY l.at DESC, l.id DESC LIMIT $4`, sc.CustomerID, likeQuery(f.Query), f.Status, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogEntry
	for rows.Next() {
		var e LogEntry
		if err := rows.Scan(&e.At, &e.QueueID, &e.Sender, &e.Recipient, &e.Status, &e.Relay, &e.DSN, &e.Info); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetDKIMPublished records whether the DKIM record of a domain is in the
// DNS. EmailZit signs a domain only while it is (an unpublished key makes
// every signature fail at the receiver).
func (s *Store) SetDKIMPublished(ctx context.Context, domainID string, v bool) error {
	_, err := s.db.Exec(ctx, `UPDATE domains SET dkim_published=$2 WHERE id=$1`, domainID, v)
	return err
}

// FanoutLimit caps what one recipient may count for: Postfix itself stops
// expanding an alias at 1000 addresses (virtual_alias_expansion_limit).
const FanoutLimit = 1000

// fanoutDepth is how deep aliases of aliases are followed (Postfix's
// virtual_alias_recursion_limit is 1000, but a chain this long is already
// nothing a person set up).
const fanoutDepth = 10

// Fanout counts how many addresses the recipients really reach. The
// sending limits are checked at RCPT and in the submit service, BEFORE
// Postfix expands the aliases and forwarders of this server, so an alias
// with fifty destinations - or aliases of aliases - would count as one
// recipient and walk around the limit. Here every recipient counts as the
// distinct addresses it ends up at (at least one, at most FanoutLimit).
// Only what Postfix itself expands counts: aliases of verified, enabled
// domains of customers that are not terminated (the mta_aliases view).
// The address extension (user+tag@) is tried the way Postfix does.
func (s *Store) Fanout(ctx context.Context, rcpts []string) (int, error) {
	total := 0
	for _, r := range rcpts {
		n, err := s.fanoutOne(ctx, strings.ToLower(strings.TrimSpace(r)))
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

func (s *Store) fanoutOne(ctx context.Context, addr string) (int, error) {
	dest, err := s.aliasDestinations(ctx, []string{addr})
	if err != nil {
		return 0, err
	}
	if _, ok := dest[addr]; !ok {
		if local, domain, found := strings.Cut(addr, "@"); found {
			if base, _, ext := strings.Cut(local, "+"); ext && base != "" {
				addr = base + "@" + domain
				if dest, err = s.aliasDestinations(ctx, []string{addr}); err != nil {
					return 0, err
				}
			}
		}
	}
	if _, ok := dest[addr]; !ok {
		return 1, nil // a mailbox or an address elsewhere: one recipient
	}
	seen := map[string]bool{addr: true}
	finals := map[string]bool{}
	frontier := []string{addr}
	for depth := 0; len(frontier) > 0; depth++ {
		if depth > 0 {
			if dest, err = s.aliasDestinations(ctx, frontier); err != nil {
				return 0, err
			}
		}
		var next []string
		for _, a := range frontier {
			ds, isAlias := dest[a]
			if !isAlias || depth >= fanoutDepth {
				finals[a] = true
				continue
			}
			for _, d := range ds {
				d = strings.ToLower(strings.TrimSpace(d))
				if d == a {
					finals[a] = true // the mailbox keeps a copy of its own
					continue
				}
				if d == "" || seen[d] {
					continue
				}
				seen[d] = true
				next = append(next, d)
			}
		}
		if len(finals)+len(next) >= FanoutLimit {
			return FanoutLimit, nil
		}
		frontier = next
	}
	return max(len(finals), 1), nil
}

// aliasDestinations reads the destinations of those addresses that are
// aliases Postfix expands. A mailbox maps to itself in mta_aliases and is
// left out, so it counts as one final address.
func (s *Store) aliasDestinations(ctx context.Context, addrs []string) (map[string][]string, error) {
	rows, err := s.db.Query(ctx, `SELECT a.address, a.destinations
		FROM aliases a JOIN domains d ON d.id = a.domain_id JOIN customers c ON c.id = a.customer_id
		WHERE a.address = ANY($1) AND d.verified AND NOT d.disabled AND c.status <> 'terminated'`, addrs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var a string
		var ds []string
		if err := rows.Scan(&a, &ds); err != nil {
			return nil, err
		}
		out[strings.ToLower(a)] = ds
	}
	return out, rows.Err()
}

// AloneOver tells which limit one message of n recipients (aliases
// counted as every address they lead to) is above on its own, with
// nothing sent before it. Such a message can never go out: refusing it
// for now would only make the sender try again, and every try would
// count as abuse until the mailbox is blocked. "" = none.
func (l *SendLimits) AloneOver(n int) (reason string, limit int) {
	switch {
	case l.PerHour >= 0 && n > l.PerHour:
		return "per hour", l.PerHour
	case l.PerDay >= 0 && n > l.PerDay:
		return "per day", l.PerDay
	case l.CustomerPerHour >= 0 && n > l.CustomerPerHour:
		return "customer per hour", l.CustomerPerHour
	}
	return "", 0
}

// AloneOverText is the refusal for AloneOver of a whole message (the
// websites' sendmail, which hands over all recipients at once).
func AloneOverText(n int, reason string, limit int) string {
	if limit == 0 {
		return switchedOffText(reason)
	}
	return fmt.Sprintf("this one message reaches %d recipients (an alias counts as every address it leads to), more than the limit of %d %s; it is refused for good, send it to fewer recipients", n, limit, limitWhat(reason))
}

// RcptAloneOverText is the refusal of ONE recipient (SMTP, at RCPT TO)
// that is above a limit on its own: an alias of this server that leads to
// more addresses than the limit allows, or any recipient while the limit
// is 0. Fewer OTHER recipients would not help, so the text does not say so.
func RcptAloneOverText(addr string, n int, reason string, limit int) string {
	if limit == 0 {
		return switchedOffText(reason)
	}
	return fmt.Sprintf("the address %s alone leads to %d addresses, more than the limit of %d %s; it is refused for good", addr, n, limit, limitWhat(reason))
}

// MessageFullText is the temporary answer (452 4.5.3) for a recipient
// that would take the message as a whole above a limit while it is not
// above it alone. The sending server sends that recipient in another
// message (RFC 5321 4.5.3.1.10), which the limits then judge on its own;
// nothing about it counts as abuse.
func MessageFullText(n int, reason string, limit int) string {
	return fmt.Sprintf("this message already reaches %d recipients and the limit is %d %s; send the other recipients in another message", n, limit, limitWhat(reason))
}

// limitWhat names a limit of AloneOver in a sentence.
func limitWhat(reason string) string {
	if reason == "customer per hour" {
		return "recipients per hour for the whole account"
	}
	return "recipients " + reason
}

// switchedOffText is the refusal while a limit is 0: nothing may be sent,
// however few the recipients, so "fewer recipients" would mislead.
func switchedOffText(reason string) string {
	if reason == "customer per hour" {
		return "this account may not send mail (its limit is 0 recipients per hour); contact your provider"
	}
	return fmt.Sprintf("this sender may not send mail (its limit is 0 recipients %s); contact your provider", reason)
}
