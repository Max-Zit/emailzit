package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// The audit log is append-only and hash-chained: every entry stores the
// hash of the previous one, and its own hash covers all its fields. An
// entry changed or deleted later breaks the chain at that point, which
// VerifyAudit finds. (A database administrator can still rewrite the whole
// chain; anchoring the head hash outside the database comes later.)

// AuditEntry is one logged action.
type AuditEntry struct {
	ID       int64
	At       time.Time
	Username string
	IP       string
	Action   string
	Target   string
	Detail   string
	PrevHash string
	Hash     string
	// CustomerID is the customer the entry belongs to, when it is known.
	// It is not part of the hash chain.
	CustomerID string
}

const auditGenesis = "emailzit-audit-v1"

func auditHash(e *AuditEntry) string {
	// JSON of an array: unambiguous field boundaries.
	b, _ := json.Marshal([]any{e.PrevHash, e.ID, e.At.UTC().Format(time.RFC3339Nano), e.Username, e.IP, e.Action, e.Target, e.Detail})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// maxDetail limits one entry (script output is stored elsewhere later).
const maxDetail = 16 << 10

// Audit appends an entry.
func (s *Store) Audit(ctx context.Context, username, ip, action, target, detail string) error {
	return s.AuditFor(ctx, "", username, ip, action, target, detail)
}

// AuditFor appends an entry that belongs to one customer, so a central
// console can ask for that customer's entries instead of searching the
// text. The customer is NOT part of the hash chain (auditHash covers the
// eight named fields), so entries written before this column existed stay
// verifiable and an entry whose customer is unknown is as good as before.
func (s *Store) AuditFor(ctx context.Context, customerID, username, ip, action, target, detail string) error {
	if len(detail) > maxDetail {
		detail = detail[:maxDetail] + " …"
	}
	detail = strings.ToValidUTF8(detail, "?")
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize writers so the chain stays linear.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7263002)`); err != nil {
		return err
	}
	e := &AuditEntry{At: s.now().UTC().Truncate(time.Microsecond), Username: username, IP: ip, Action: action, Target: target, Detail: detail}
	err = tx.QueryRow(ctx, `SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&e.PrevHash)
	if err != nil {
		if notFound(err) != ErrNotFound {
			return err
		}
		e.PrevHash = auditGenesis
	}
	if err := tx.QueryRow(ctx, `SELECT nextval('audit_log_id_seq')`).Scan(&e.ID); err != nil {
		return err
	}
	e.Hash = auditHash(e)
	var cust any
	if customerID != "" {
		cust = customerID
		e.CustomerID = customerID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_log(id, at, username, ip, action, target, detail, prev_hash, hash, customer_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		e.ID, e.At, e.Username, e.IP, e.Action, e.Target, e.Detail, e.PrevHash, e.Hash, cust); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AuditFilter narrows the audit list.
type AuditFilter struct {
	Query  string
	Before int64 // entries with smaller id (paging)
	Limit  int
	// CustomerID narrows to one customer: the rows that carry it, and -
	// for rows written before the column existed - the ones whose target
	// or detail names the customer.
	CustomerID string
}

// AuditEntries lists entries newest first.
func (s *Store) AuditEntries(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	q := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(f.Query) + "%"
	// The customer filter takes the rows that carry the id and, for rows
	// from before the column existed, the ones that name it in the target
	// or the detail. The guide says so, so nobody reads the older part of
	// the log as complete.
	if f.CustomerID != "" && !ValidID(f.CustomerID) {
		// Not an id of ours: it must not reach a LIKE pattern, where a "%"
		// would match everything.
		return nil, nil
	}
	cust := "%" + f.CustomerID + "%"
	rows, err := s.db.Query(ctx, `SELECT id, at, username, ip, action, target, detail, prev_hash, hash, COALESCE(customer_id::text, '') FROM audit_log
		-- $1::bigint, not a bare $1: the literal 0 would make PostgreSQL
		-- read the parameter as int4 even though id is bigint, and a cursor
		-- above 2^31 then failed to encode and answered 500 (found by ZAP
		-- on 2026-12-23, fuzzing ?before= on the audit page).
		WHERE ($1::bigint = 0 OR id < $1::bigint) AND ($2 = '%%' OR username ILIKE $2 OR action ILIKE $2 OR target ILIKE $2 OR detail ILIKE $2 OR ip ILIKE $2)
		  AND ($4 = '' OR customer_id::text = $4 OR (customer_id IS NULL AND (target LIKE $5 OR detail LIKE $5)))
		ORDER BY id DESC LIMIT $3`, f.Before, q, f.Limit, f.CustomerID, cust)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Username, &e.IP, &e.Action, &e.Target, &e.Detail, &e.PrevHash, &e.Hash, &e.CustomerID); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditCheck is the result of verifying the chain.
type AuditCheck struct {
	Entries int64
	OK      bool
	// BrokenAt is the first entry whose hash or link does not match.
	BrokenAt int64
	Head     string
}

// VerifyAudit walks the whole chain.
func (s *Store) VerifyAudit(ctx context.Context) (AuditCheck, error) {
	rows, err := s.db.Query(ctx, `SELECT id, at, username, ip, action, target, detail, prev_hash, hash FROM audit_log ORDER BY id`)
	if err != nil {
		return AuditCheck{}, err
	}
	defer rows.Close()
	c := AuditCheck{OK: true}
	prev := auditGenesis
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Username, &e.IP, &e.Action, &e.Target, &e.Detail, &e.PrevHash, &e.Hash); err != nil {
			return c, err
		}
		c.Entries++
		if c.OK && (e.PrevHash != prev || auditHash(&e) != e.Hash) {
			c.OK, c.BrokenAt = false, e.ID
		}
		prev = e.Hash
	}
	c.Head = prev
	return c, rows.Err()
}

// DBInfo describes the database for diagnostics (version and size; never
// the connection details).
func (s *Store) DBInfo(ctx context.Context) string {
	var ver, size string
	if err := s.db.QueryRow(ctx, `SELECT current_setting('server_version'), pg_size_pretty(pg_database_size(current_database()))`).Scan(&ver, &size); err != nil {
		return "unknown"
	}
	return "PostgreSQL " + ver + ", " + size
}

// CountAudit counts the entries of one action by one actor since a point
// in time. It answers "how many mailboxes did this token switch off in the
// last hour", which is what the notice to the administrators needs.
func (s *Store) CountAudit(ctx context.Context, action, username string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND username=$2 AND at >= $3`,
		action, username, since).Scan(&n)
	return n, err
}

// CountAuditAction counts entries of one action, whoever made them. The
// restore notice uses it: every restore is approved by a person, so the
// interesting number is how many happened at all, not how many one
// account made.
func (s *Store) CountAuditAction(ctx context.Context, action string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND at >= $2`, action, since).Scan(&n)
	return n, err
}
