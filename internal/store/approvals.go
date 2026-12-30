package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// ApprovalTimeout is how long a request waits for the second person.
const ApprovalTimeout = 24 * time.Hour

// Approval is a risky change waiting for a second administrator.
type Approval struct {
	ID          int64
	Action      string
	Path        string
	PathValues  map[string]string
	Form        string // sealed JSON of the form values
	Summary     string
	RequestedBy int64
	Requester   string
	RequestedAt time.Time
	Status      string
	DecidedBy   string
	DecidedAt   *time.Time
	// APITokenID is set when the request came through the REST API instead
	// of the panel (four eyes for a central console). RequestedBy is then 0
	// and Requester holds the token's name.
	APITokenID string
	// Target is what the request acts on, in words, for the list and the
	// audit (the form itself is sealed).
	Target string
	// NeedScope is the right the call needed when it was made. It is
	// checked against the token AGAIN at the moment an administrator
	// approves it, because a stored request must not outlive the right it
	// was made with (R6/R7 of 0.21).
	NeedScope string
	// Result says what came of an APPROVED API request: "" (nothing to
	// say yet - it is still waiting, or was rejected), "running", "done"
	// or "failed". It only ever moves forward: a failure is not put back
	// to pending, so a console that reads it once never has to wonder
	// whether the answer it got still holds. Agreed with FullZit on
	// 2026-12-30.
	Result string
	// ResultMessage is one sentence for a person when it failed, and
	// never a host name, a path or a key fingerprint.
	ResultMessage string
	// ResultFolder is the folder a restore REALLY wrote into, which is not
	// always the one the request promised: a second restore of the same
	// night goes into "Restored <date> 2".
	ResultFolder   string
	ResultMessages int
	ResultAt       *time.Time
}

// The values of Approval.Result.
const (
	ResultRunning = "running"
	ResultDone    = "done"
	ResultFailed  = "failed"
)

// CreateApproval stores a request. It comes either from a panel user
// (RequestedBy) or from an API token (APITokenID).
func (s *Store) CreateApproval(ctx context.Context, a *Approval) error {
	pv, _ := json.Marshal(a.PathValues)
	var by, tok any
	if a.RequestedBy != 0 {
		by = a.RequestedBy
	}
	if a.APITokenID != "" {
		tok = a.APITokenID
	}
	return s.db.QueryRow(ctx, `INSERT INTO approvals(action, path, path_values, form, summary, requested_by, api_token_id, target, need_scope)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id, requested_at`,
		a.Action, a.Path, pv, a.Form, a.Summary, by, tok, a.Target, a.NeedScope).Scan(&a.ID, &a.RequestedAt)
}

// ApprovalByID reads one request (the API asks for the state of its own).
func (s *Store) ApprovalByID(ctx context.Context, id int64) (*Approval, error) {
	a, err := scanApproval(s.db.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals a
		LEFT JOIN users r ON r.id = a.requested_by LEFT JOIN users d ON d.id = a.decided_by
		LEFT JOIN api_tokens t ON t.id = a.api_token_id WHERE a.id=$1`, id))
	if err != nil {
		return nil, notFound(err)
	}
	return a, nil
}

const approvalCols = `a.id, a.action, a.path, a.path_values, a.form, a.summary, COALESCE(a.requested_by, 0), COALESCE(r.username, t.name, ''), a.requested_at,
	CASE WHEN a.status = 'pending' AND a.requested_at < now() - interval '24 hours' THEN 'expired' ELSE a.status END,
	COALESCE(d.username, ''), a.decided_at, COALESCE(a.api_token_id::text, ''), a.target,
	a.need_scope, a.result, a.result_message, a.result_folder, a.result_messages, a.result_at`

func scanApproval(row interface{ Scan(...any) error }) (*Approval, error) {
	a := &Approval{}
	var pv []byte
	if err := row.Scan(&a.ID, &a.Action, &a.Path, &pv, &a.Form, &a.Summary, &a.RequestedBy, &a.Requester, &a.RequestedAt, &a.Status, &a.DecidedBy, &a.DecidedAt, &a.APITokenID, &a.Target,
		&a.NeedScope, &a.Result, &a.ResultMessage, &a.ResultFolder, &a.ResultMessages, &a.ResultAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(pv, &a.PathValues)
	return a, nil
}

// Approvals lists the pending requests and the ones decided in the last
// week, newest first.
func (s *Store) Approvals(ctx context.Context) ([]*Approval, error) {
	rows, err := s.db.Query(ctx, `SELECT `+approvalCols+` FROM approvals a
		LEFT JOIN users r ON r.id = a.requested_by LEFT JOIN users d ON d.id = a.decided_by
		LEFT JOIN api_tokens t ON t.id = a.api_token_id
		WHERE a.status = 'pending' OR a.requested_at > now() - interval '7 days'
		ORDER BY a.id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// PendingApprovals counts the requests waiting.
func (s *Store) PendingApprovals(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM approvals WHERE status = 'pending' AND requested_at > now() - interval '24 hours'`).Scan(&n)
	return n, err
}

// ErrSelfApproval: the requester cannot decide their own request (only
// withdraw it).
var ErrSelfApproval = errors.New("a request needs another administrator")

// DecideApproval approves or rejects a pending request once. Approving
// needs a different user than the requester; the requester may reject
// (withdraw) their own request.
func (s *Store) DecideApproval(ctx context.Context, id, by int64, approve bool) (*Approval, error) {
	status := "rejected"
	if approve {
		status = "approved"
	}
	// An approved API request becomes 'running' in the SAME statement.
	// FullZit asked for that in so many words and they are right: with
	// two statements a console can read 'approved' with no result at all
	// and has no way to tell "about to start" from "finished long ago".
	tag, err := s.db.Exec(ctx, `UPDATE approvals SET status=$3, decided_by=$2, decided_at=now(),
			result = CASE WHEN $4 AND api_token_id IS NOT NULL THEN 'running' ELSE result END
		WHERE id=$1 AND status='pending' AND requested_at > now() - interval '24 hours'
		  AND (NOT $4 OR requested_by IS NULL OR requested_by <> $2)`, id, by, status, approve)
	if err != nil {
		return nil, err
	}
	a, err := scanApproval(s.db.QueryRow(ctx, `SELECT `+approvalCols+` FROM approvals a
		LEFT JOIN users r ON r.id = a.requested_by LEFT JOIN users d ON d.id = a.decided_by
		LEFT JOIN api_tokens t ON t.id = a.api_token_id WHERE a.id=$1`, id))
	if err != nil {
		return nil, notFound(err)
	}
	if tag.RowsAffected() == 0 {
		if approve && a.Status == "pending" && a.RequestedBy == by {
			return nil, ErrSelfApproval
		}
		return nil, ErrConflict
	}
	return a, nil
}

// ActiveAdmins counts administrators who can sign in (four-eyes needs two).
func (s *Store) ActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND NOT disabled`).Scan(&n)
	return n, err
}

// FinishApproval records what came of an approved API request. The state
// only ever moves forward - 'running' becomes 'done' or 'failed' and
// stays there - so a console that read an answer once never has to ask
// whether it still holds. A request that failed is retried by asking
// again, with a new Idempotency-Key, not by approving the same one twice
// (agreed with the FullZit routine, 2026-12-30).
//
// It replaces ReopenApproval, which used to put a failed request back to
// 'pending': that was the only way to say "it did not happen" when there
// was no field for it, and it meant a console could read 'approved' for
// something that was about to become 'pending' again.
func (s *Store) FinishApproval(ctx context.Context, id int64, result, message, folder string, messages int) error {
	_, err := s.db.Exec(ctx, `UPDATE approvals SET result=$2, result_message=$3, result_folder=$4,
			result_messages=$5, result_at=now()
		WHERE id=$1 AND result = 'running'`, id, result, message, folder, messages)
	return err
}

// FailStaleApprovals turns a request that was still 'running' when the
// server stopped into a failure. Nothing can be running at start-up: the
// job that was carrying it out died with the process. Without this a
// console would poll 'running' for ever (FullZit's condition 1).
func (s *Store) FailStaleApprovals(ctx context.Context, message string) (int64, error) {
	tag, err := s.db.Exec(ctx, `UPDATE approvals SET result='failed', result_message=$1, result_at=now()
		WHERE result = 'running'`, message)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
