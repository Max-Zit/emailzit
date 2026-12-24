package store

import (
	"context"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
)

// Session stages.
const (
	StageMFA  = "mfa"  // password verified, second factor pending
	StageFull = "full" // signed in

	// ViaSSO marks a session opened by a one-time link (HostZit, billing).
	ViaSSO = "sso"
	// ViaCompany marks a staff session opened by the company sign-in
	// (OIDC), also through the second factor that followed it. CONNECT v1
	// needs it: the provider may be the FullZit that asks to be connected,
	// and a FullZit must not approve itself.
	ViaCompany = "company"
	// ViaActing marks a session opened by Sign in with HostZit for a HostZit
	// administrator working in the customer's panel ("log in as" there,
	// acting_admin in the assertion). It is not stopped by a first password
	// like ViaSSO, but may neither choose the first password nor change
	// the two-factor sign-in: that is the customer's own.
	ViaActing = "acting"
)

// MFATimeout is how long a password-verified sign-in waits for the code.
const MFATimeout = 5 * time.Minute

// Session is a sign-in.
type Session struct {
	Hash      string
	UserID    int64
	Stage     string
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
	IP        string
	UserAgent string
	Via       string // how it was opened: "" (password), ViaSSO, ViaCompany, ViaActing
}

// CreateSession starts a session and returns the cookie value.
func (s *Store) CreateSession(ctx context.Context, userID int64, stage string, life time.Duration, ip, ua string) (string, *Session, error) {
	tok := auth.RandomToken(32)
	now := s.now()
	if len(ua) > 300 {
		ua = ua[:300]
	}
	x := &Session{Hash: auth.HashToken("session", tok), UserID: userID, Stage: stage, CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(life), IP: ip, UserAgent: ua}
	_, err := s.db.Exec(ctx, `INSERT INTO sessions(token_hash, user_id, stage, created_at, last_seen, expires_at, ip, user_agent) VALUES($1,$2,$3,$4,$4,$5,$6,$7)`,
		x.Hash, userID, stage, now, x.ExpiresAt, ip, ua)
	return tok, x, err
}

// SessionByToken loads a session by cookie value; expired or idle sessions
// are deleted and reported as ErrNotFound. idle 0 disables the idle check.
func (s *Store) SessionByToken(ctx context.Context, tok string, idle time.Duration) (*Session, error) {
	if tok == "" {
		return nil, ErrNotFound
	}
	x := &Session{Hash: auth.HashToken("session", tok)}
	err := s.db.QueryRow(ctx, `SELECT user_id, stage, created_at, last_seen, expires_at, ip, user_agent, via FROM sessions WHERE token_hash=$1`, x.Hash).
		Scan(&x.UserID, &x.Stage, &x.CreatedAt, &x.LastSeen, &x.ExpiresAt, &x.IP, &x.UserAgent, &x.Via)
	if err != nil {
		return nil, notFound(err)
	}
	now := s.now()
	if now.After(x.ExpiresAt) || (idle > 0 && x.Stage == StageFull && now.Sub(x.LastSeen) > idle) {
		_ = s.DeleteSession(ctx, x.Hash)
		return nil, ErrNotFound
	}
	return x, nil
}

// TouchSession updates the last activity (at most once a minute).
func (s *Store) TouchSession(ctx context.Context, x *Session) error {
	now := s.now()
	if now.Sub(x.LastSeen) < time.Minute {
		return nil
	}
	x.LastSeen = now
	_, err := s.db.Exec(ctx, `UPDATE sessions SET last_seen=$2 WHERE token_hash=$1`, x.Hash, now)
	return err
}

// PromoteSession turns a second-factor-pending sign-in into a full session
// under a NEW token (the pre-auth token must not become a session token).
func (s *Store) PromoteSession(ctx context.Context, x *Session, life time.Duration) (string, error) {
	if err := s.DeleteSession(ctx, x.Hash); err != nil {
		return "", err
	}
	tok, nx, err := s.CreateSession(ctx, x.UserID, StageFull, life, x.IP, x.UserAgent)
	if err == nil && x.Via != "" {
		_, err = s.db.Exec(ctx, `UPDATE sessions SET via=$2 WHERE token_hash=$1`, nx.Hash, x.Via)
	}
	return tok, err
}

// SetSessionVia notes how a session was opened (ViaSSO, ViaCompany); the
// mark goes with it through PromoteSession.
func (s *Store) SetSessionVia(ctx context.Context, x *Session, via string) error {
	_, err := s.db.Exec(ctx, `UPDATE sessions SET via=$2 WHERE token_hash=$1`, x.Hash, via)
	if err == nil {
		x.Via = via
	}
	return err
}

// DeleteSession signs a session out.
func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1`, hash)
	return err
}

// UserSessions lists the sessions of a user.
func (s *Store) UserSessions(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := s.db.Query(ctx, `SELECT token_hash, stage, created_at, last_seen, expires_at, ip, user_agent FROM sessions WHERE user_id=$1 AND stage='full' ORDER BY last_seen DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		x := Session{UserID: userID}
		if err := rows.Scan(&x.Hash, &x.Stage, &x.CreatedAt, &x.LastSeen, &x.ExpiresAt, &x.IP, &x.UserAgent); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// PurgeSessions deletes expired sessions.
func (s *Store) PurgeSessions(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE expires_at < $1`, s.now())
	return err
}
