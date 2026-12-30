package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
)

// CONNECT v1 (the FINAL text of 2026-12-22, the same in all six products):
// a central console (FullZit) is connected with one click. FullZit sends
// an administrator's browser to this console, the administrator approves
// there, and the two servers exchange the tokens (OAuth 2.0 authorization
// code with PKCE, S256).
//
// Everything secret here is stored as a hash only. The REQUEST a console
// sends is kept on the server as well and never read back from hidden
// fields of the form, so nothing of it can be changed between the page and
// Allow.

// ConnectVersion is what GET /api/v1/connect answers.
const ConnectVersion = 1

// How long a checked request waits on the page, and how long the code of
// an approved connection can be exchanged.
// ConnectRequestsPerAdmin is how many checked requests may wait for one
// administrator at a time (a link to the page can be sent by anybody).
const ConnectRequestsPerAdmin = 10

const (
	ConnectRequestLife = 30 * time.Minute
	ConnectCodeLife    = 2 * time.Minute
)

// The lifetime of the tokens a connection hands out: the same in every
// product, with no choice on the page. An approver who signs in through a
// directory or SSO gets the shorter one, because that account can be taken
// away elsewhere without this server noticing.
const (
	ConnectTokenDays    = 365
	ConnectTokenDaysSSO = 90
)

// Access levels a console may ask for.
const (
	ConnectRead    = "read"
	ConnectReadAct = "read_act"
)

// ErrConnectCode: the code is unknown, used, run out, or the verifier or
// the redirect address does not match. The caller answers the same thing
// for all of them, so nothing can be learned from the answer.
var ErrConnectCode = errors.New("the code is not valid")

// ConnectRequest is what a console asked for, checked and kept here.
type ConnectRequest struct {
	ID          string
	ApproverID  int64
	Client      string
	Name        string
	Origin      string
	RedirectURI string
	State       string
	Challenge   string
	Access      string
	PublicKey   string
	ExpiresAt   time.Time
}

// ConnectClient is a console this server has connected with.
type ConnectClient struct {
	ID          string
	Client      string
	Name        string
	Origin      string
	RedirectURI string
	Address     string
	Access      string
	ExtraEnable bool
	// RestoreEnable: the tick that hands the console mailboxes:restore
	// (0.21). What the page shows is what the token has, so a re-connect
	// without it takes the right away again.
	RestoreEnable bool
	ApproverID    int64
	Approver      string
	ReadTokenID   string
	ActTokenID    string
	CreatedAt     time.Time
	LastConnect   *time.Time
	ExpiresAt     *time.Time
	LastUsedAt    *time.Time
}

// ConnectCode is an approved connection waiting to be exchanged.
type ConnectCode struct {
	Client        string
	Name          string
	Origin        string
	RedirectURI   string
	Challenge     string
	Access        string
	Address       string
	ExtraEnable   bool
	RestoreEnable bool
	ApproverID    int64
	ExpiresAt     time.Time
}

// SaveConnectRequest stores a checked request and returns its id, which is
// all the page carries in its form.
func (s *Store) SaveConnectRequest(ctx context.Context, r *ConnectRequest) error {
	if r.Access != ConnectRead && r.Access != ConnectReadAct {
		return errors.New("unknown access level")
	}
	if r.ApproverID == 0 {
		return errors.New("a request belongs to the administrator it was shown to")
	}
	r.ID = "ezr_" + auth.RandomToken(16)
	r.ExpiresAt = s.now().Add(ConnectRequestLife)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Opening a link stores a row, and anybody can send an administrator
	// such a link: at most ConnectRequestsPerAdmin wait at a time, the
	// oldest going first.
	if _, err := tx.Exec(ctx, `DELETE FROM connect_requests WHERE approver_id=$1 AND id NOT IN (
			SELECT id FROM connect_requests WHERE approver_id=$1 ORDER BY created_at DESC LIMIT $2)`,
		r.ApproverID, ConnectRequestsPerAdmin-1); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO connect_requests(id, approver_id, client, name, origin, redirect_uri, state, challenge, access, public_key, created_at, expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		r.ID, r.ApproverID, r.Client, r.Name, r.Origin, r.RedirectURI, r.State, r.Challenge, r.Access, r.PublicKey, s.now(), r.ExpiresAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ConnectRequestByID reads a request that is still waiting and belongs to
// this administrator. The id is already a secret of the page it was shown
// on; binding it to the person as well costs nothing.
func (s *Store) ConnectRequestByID(ctx context.Context, id string, approverID int64) (*ConnectRequest, error) {
	if len(id) > 100 || approverID == 0 {
		return nil, ErrNotFound
	}
	r := &ConnectRequest{ApproverID: approverID}
	err := s.db.QueryRow(ctx, `SELECT id, client, name, origin, redirect_uri, state, challenge, access, public_key, expires_at
		FROM connect_requests WHERE id=$1 AND approver_id=$3 AND expires_at > $2`, id, s.now(), approverID).
		Scan(&r.ID, &r.Client, &r.Name, &r.Origin, &r.RedirectURI, &r.State, &r.Challenge, &r.Access, &r.PublicKey, &r.ExpiresAt)
	if err != nil {
		return nil, notFound(err)
	}
	return r, nil
}

// DeleteConnectRequest removes a request once it was decided.
func (s *Store) DeleteConnectRequest(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM connect_requests WHERE id=$1`, id)
	return err
}

// CreateConnectCode stores an approved connection and returns the code,
// which is shown exactly once (it goes into the redirect).
func (s *Store) CreateConnectCode(ctx context.Context, c ConnectCode) (string, error) {
	if c.Access != ConnectRead && c.Access != ConnectReadAct {
		return "", errors.New("unknown access level")
	}
	if c.ApproverID == 0 {
		return "", errors.New("a connection needs an approver")
	}
	code := "ezc_" + auth.RandomToken(32)
	_, err := s.db.Exec(ctx, `INSERT INTO connect_codes(hash, client, name, origin, redirect_uri, challenge, access, address,
		extra_enable, restore_enable, approver_id, created_at, expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		auth.HashToken("connect", code), c.Client, c.Name, c.Origin, c.RedirectURI, c.Challenge, c.Access, c.Address,
		c.ExtraEnable, c.RestoreEnable, c.ApproverID, s.now(), s.now().Add(ConnectCodeLife))
	if err != nil {
		return "", err
	}
	return code, nil
}

// ErrConnectReplay: the code had already been used, and its two minutes
// have not run out. Somebody is replaying a code that leaked, so the
// connection it made is torn down - the console will ask again, and the
// theft does not quietly keep a working token.
var ErrConnectReplay = errors.New("the code was used before")

// UseConnectCode takes a code once. The verifier and the redirect address
// must match what was approved; everything that does not match answers the
// same ErrConnectCode. A code used again within its two minutes also ends
// what it made (ErrConnectReplay); later it is the ordinary refusal.
func (s *Store) UseConnectCode(ctx context.Context, code, verifier, redirectURI string) (*ConnectCode, error) {
	if len(code) > 100 || len(verifier) < 43 || len(verifier) > 128 {
		return nil, ErrConnectCode
	}
	// A second use within the two minutes: end the connection this code
	// made. Checked before the update below, which would not match a row
	// that is already used.
	var origin string
	if err := s.db.QueryRow(ctx, `SELECT origin FROM connect_codes
		WHERE hash=$1 AND used_at IS NOT NULL AND expires_at > $2`,
		auth.HashToken("connect", code), s.now()).Scan(&origin); err == nil {
		if c, err := s.ConnectClientByOrigin(ctx, origin); err == nil {
			if err := s.DeleteConnectClient(ctx, c.ID); err != nil {
				return nil, err
			}
		}
		return nil, ErrConnectReplay
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	c := &ConnectCode{}
	err = tx.QueryRow(ctx, `UPDATE connect_codes SET used_at=$2 WHERE hash=$1 AND used_at IS NULL AND expires_at > $2
		RETURNING client, name, origin, redirect_uri, challenge, access, address, extra_enable, restore_enable, approver_id, expires_at`,
		auth.HashToken("connect", code), s.now()).
		Scan(&c.Client, &c.Name, &c.Origin, &c.RedirectURI, &c.Challenge, &c.Access, &c.Address, &c.ExtraEnable,
			&c.RestoreEnable, &c.ApproverID, &c.ExpiresAt)
	if err != nil {
		return nil, ErrConnectCode
	}
	bad := c.RedirectURI != redirectURI || !auth.PKCEMatches(c.Challenge, verifier)
	// The code is spent either way: a second try with the right verifier
	// must not work after a wrong one.
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	if bad {
		return nil, ErrConnectCode
	}
	return c, nil
}

const connectClientCols = `c.id::text, c.client, c.name, c.origin, c.redirect_uri, c.address, c.access, c.extra_enable, c.restore_enable,
	COALESCE(c.approver_id, 0), COALESCE(u.username, ''), COALESCE(c.read_token_id::text, ''), COALESCE(c.act_token_id::text, ''),
	c.created_at, c.last_connect, t.expires_at, t.last_used_at`

func scanConnectClient(row interface{ Scan(...any) error }) (*ConnectClient, error) {
	c := &ConnectClient{}
	err := row.Scan(&c.ID, &c.Client, &c.Name, &c.Origin, &c.RedirectURI, &c.Address, &c.Access, &c.ExtraEnable, &c.RestoreEnable,
		&c.ApproverID, &c.Approver, &c.ReadTokenID, &c.ActTokenID, &c.CreatedAt, &c.LastConnect, &c.ExpiresAt, &c.LastUsedAt)
	return c, err
}

const connectClientFrom = ` FROM connect_clients c
	LEFT JOIN users u ON u.id = c.approver_id
	LEFT JOIN api_tokens t ON t.id = c.read_token_id`

// ConnectClientByOrigin finds the console of an origin. The origin
// identifies one FullZit: connecting again replaces its tokens.
func (s *Store) ConnectClientByOrigin(ctx context.Context, origin string) (*ConnectClient, error) {
	c, err := scanConnectClient(s.db.QueryRow(ctx, `SELECT `+connectClientCols+connectClientFrom+` WHERE c.origin=$1`, origin))
	if err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

// ConnectClients lists the connected consoles for the panel's page.
func (s *Store) ConnectClients(ctx context.Context) ([]*ConnectClient, error) {
	rows, err := s.db.Query(ctx, `SELECT `+connectClientCols+connectClientFrom+` ORDER BY c.created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ConnectClient
	for rows.Next() {
		c, err := scanConnectClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ConnectClientByToken finds the connection a token belongs to, so a
// console can end its own connection with its read token.
func (s *Store) ConnectClientByToken(ctx context.Context, tokenID string) (*ConnectClient, error) {
	if !ValidID(tokenID) {
		return nil, ErrNotFound
	}
	c, err := scanConnectClient(s.db.QueryRow(ctx, `SELECT `+connectClientCols+connectClientFrom+
		` WHERE c.read_token_id=$1 OR c.act_token_id=$1`, tokenID))
	if err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

// ConnectClientByID reads one connection (the panel's End button).
func (s *Store) ConnectClientByID(ctx context.Context, id string) (*ConnectClient, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	c, err := scanConnectClient(s.db.QueryRow(ctx, `SELECT `+connectClientCols+connectClientFrom+` WHERE c.id=$1`, id))
	if err != nil {
		return nil, notFound(err)
	}
	return c, nil
}

// SaveConnectClient remembers the console after a completed exchange.
func (s *Store) SaveConnectClient(ctx context.Context, c *ConnectClient) error {
	if c.ID == "" {
		c.ID = NewID()
	}
	var read, act, approver any
	if c.ReadTokenID != "" {
		read = c.ReadTokenID
	}
	if c.ActTokenID != "" {
		act = c.ActTokenID
	}
	if c.ApproverID != 0 {
		approver = c.ApproverID
	}
	now := s.now()
	_, err := s.db.Exec(ctx, `INSERT INTO connect_clients(id, client, name, origin, redirect_uri, address, access, extra_enable, restore_enable,
		approver_id, read_token_id, act_token_id, created_at, last_connect)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13)
		ON CONFLICT (origin) DO UPDATE SET name=EXCLUDED.name, redirect_uri=EXCLUDED.redirect_uri, address=EXCLUDED.address,
			access=EXCLUDED.access, extra_enable=EXCLUDED.extra_enable, restore_enable=EXCLUDED.restore_enable,
			approver_id=EXCLUDED.approver_id,
			read_token_id=EXCLUDED.read_token_id, act_token_id=EXCLUDED.act_token_id, last_connect=EXCLUDED.last_connect`,
		c.ID, c.Client, c.Name, c.Origin, c.RedirectURI, c.Address, c.Access, c.ExtraEnable, c.RestoreEnable, approver,
		read, act, now)
	return err
}

// DeleteConnectClient ends a connection and revokes the tokens it made.
// Revoking a token also refuses what it left waiting for an administrator
// (DeleteAPIToken), which is what ending a connection should do.
func (s *Store) DeleteConnectClient(ctx context.Context, id string) error {
	c, err := s.ConnectClientByID(ctx, id)
	if err != nil {
		return err
	}
	for _, t := range []string{c.ReadTokenID, c.ActTokenID} {
		if t == "" {
			continue
		}
		if err := s.DeleteAPIToken(ctx, t); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	_, err = s.db.Exec(ctx, `DELETE FROM connect_clients WHERE id=$1`, id)
	return err
}

// RenewAPIToken gives an existing token a new secret, rights, end date and
// approver, keeping its id. Connecting a console again must not make a
// second token: the idempotency store, the rate limit, the work queued
// under the token and its open approvals all hang on the id, and revoking
// instead would refuse exactly that waiting work.
func (s *Store) RenewAPIToken(ctx context.Context, id string, n NewAPIToken) (string, *APIToken, error) {
	if !ValidID(id) {
		return "", nil, ErrNotFound
	}
	sc, err := cleanScopes(n.Scopes)
	if err != nil {
		return "", nil, err
	}
	ips, err := cleanIPs(n.IPs)
	if err != nil {
		return "", nil, err
	}
	name := strings.TrimSpace(n.Name)
	if name == "" || len(name) > 100 {
		return "", nil, errors.New("give the token a name (up to 100 characters)")
	}
	tok := "ezt_" + auth.RandomToken(32)
	var exp any
	var expT *time.Time
	if n.Days > 0 {
		e := s.now().Add(time.Duration(n.Days) * 24 * time.Hour)
		exp, expT = e, &e
	}
	var approver any
	if n.ApproverID != 0 {
		approver = n.ApproverID
	}
	approvals := n.Approvals
	except := approvals && n.ApprovalsExceptContainment
	tag, err := s.db.Exec(ctx, `UPDATE api_tokens SET name=$2, hash=$3, scopes=$4, allowed_ips=$5, created_by=$6,
		expires_at=$7, approvals=$8, approvals_except_containment=$9, approver_id=$10 WHERE id=$1`,
		id, name, auth.HashToken("api", tok), sc, ips, n.By, exp, approvals, except, approver)
	if err != nil {
		return "", nil, err
	}
	if tag.RowsAffected() == 0 {
		return "", nil, ErrNotFound
	}
	return tok, &APIToken{ID: id, Name: name, Scopes: sc, AllowedIPs: ips, CreatedBy: n.By, ExpiresAt: expT,
		Approvals: approvals, ApprovalsExceptContainment: except, ApproverID: n.ApproverID}, nil
}

// CleanConnect removes codes and requests that ran out (nightly).
func (s *Store) CleanConnect(ctx context.Context) error {
	if _, err := s.db.Exec(ctx, `DELETE FROM connect_codes WHERE expires_at < $1`, s.now().Add(-time.Hour)); err != nil {
		return err
	}
	_, err := s.db.Exec(ctx, `DELETE FROM connect_requests WHERE expires_at < $1`, s.now())
	return err
}
