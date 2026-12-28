package store

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// Second factors of an account: authenticator apps, each with a secret of
// its own, and security keys or passkeys. One table serves both sign-ins —
// panel users (owner_kind "user", the id as text) and mailboxes
// ("mailbox", the uuid). Before 0.19 an account had exactly one secret, so
// an app set up on one phone could not be added to a second one.
//
// users.totp_secret and mailboxes.totp_secret are kept in step with the
// OLDEST remaining app of the account, and totp_enabled with "has at least
// one app". Nothing in 0.19 reads them to let somebody in; they exist so
// that a roll-back to 0.18 finds a secret that really works
// (037_auth_factors.sql says the same).

// Factor kinds and owner kinds.
const (
	FactorTOTP = "totp"
	FactorKey  = "key"

	OwnerUser    = "user"
	OwnerMailbox = "mailbox"
)

// MaxTOTPFactors is how many authenticator apps one account may have. Each
// app is one more chance to guess a code, so the number is small.
const MaxTOTPFactors = 5

// MaxKeyFactors is how many security keys or passkeys one account may have.
// A key cannot be guessed, so this is only there to keep the list readable.
const MaxKeyFactors = 10

// FactorMessage is an error whose text is written for the person and may
// be shown as it stands. Everything else that comes out of this file is
// for the log only, so no database detail reaches a page (the HostZit
// routine's fifth point, 2026-12-28).
type FactorMessage string

func (m FactorMessage) Error() string { return string(m) }

// ErrLastFactor is returned when the only remaining factor would go.
const ErrLastFactor = FactorMessage("this is the last second factor of the account; add another one first")

// ErrTooManyFactors is returned when the limit of that kind is reached.
const ErrTooManyFactors = FactorMessage("the limit of second factors of this kind is reached; remove one first")

// Factor is one second factor. Secret is empty unless it was loaded with
// the secrets (only the sign-in does that).
type Factor struct {
	ID         int64
	OwnerKind  string
	OwnerID    string
	Kind       string
	Name       string
	Secret     string // totp, decrypted
	LastStep   int64
	CredID     []byte
	PublicKey  []byte
	Alg        int
	SignCount  int64
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// App reports whether the factor is an authenticator app.
func (f *Factor) App() bool { return f.Kind == FactorTOTP }

// secretPurpose is the column the secret was sealed for. The rows of the
// first migration carry the secrets of users.totp_secret and
// mailboxes.totp_secret, and the purpose is part of what seals them, so it
// stays the owner's column and does not become a name of its own.
func secretPurpose(ownerKind string) string {
	if ownerKind == OwnerMailbox {
		return "mailboxes.totp_secret"
	}
	return "users.totp_secret"
}

const factorCols = `id, owner_kind, owner_id, kind, name, last_step, cred_id, public_key, alg, sign_count, created_at, last_used_at`

func scanFactor(row interface{ Scan(...any) error }) (*Factor, error) {
	f := &Factor{}
	err := row.Scan(&f.ID, &f.OwnerKind, &f.OwnerID, &f.Kind, &f.Name, &f.LastStep, &f.CredID, &f.PublicKey,
		&f.Alg, &f.SignCount, &f.CreatedAt, &f.LastUsedAt)
	return f, err
}

// Factors lists the second factors of an account, oldest first, WITHOUT
// the secrets: this is what the page shows.
func (s *Store) Factors(ctx context.Context, ownerKind, ownerID string) ([]*Factor, error) {
	rows, err := s.db.Query(ctx, `SELECT `+factorCols+` FROM auth_factors
		WHERE owner_kind=$1 AND owner_id=$2 ORDER BY created_at, id`, ownerKind, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Factor
	for rows.Next() {
		f, err := scanFactor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// FactorSecrets is Factors with the decrypted secrets of the apps, for the
// sign-in. A row whose secret cannot be decrypted is left out rather than
// failing the whole sign-in: the other factors of the account still work.
func (s *Store) FactorSecrets(ctx context.Context, ownerKind, ownerID string) ([]*Factor, error) {
	rows, err := s.db.Query(ctx, `SELECT `+factorCols+`, secret FROM auth_factors
		WHERE owner_kind=$1 AND owner_id=$2 ORDER BY created_at, id`, ownerKind, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Factor
	for rows.Next() {
		f := &Factor{}
		var sealed string
		if err := rows.Scan(&f.ID, &f.OwnerKind, &f.OwnerID, &f.Kind, &f.Name, &f.LastStep, &f.CredID,
			&f.PublicKey, &f.Alg, &f.SignCount, &f.CreatedAt, &f.LastUsedAt, &sealed); err != nil {
			return nil, err
		}
		if sealed != "" {
			plain, err := s.box.open(secretPurpose(ownerKind), sealed)
			if err != nil {
				continue
			}
			f.Secret = plain
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// CountFactors is how many factors of a kind the account has ("" = any).
func (s *Store) CountFactors(ctx context.Context, ownerKind, ownerID, kind string) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM auth_factors
		WHERE owner_kind=$1 AND owner_id=$2 AND ($3 = '' OR kind=$3)`, ownerKind, ownerID, kind).Scan(&n)
	return n, err
}

// cleanFactorName checks the name a person gave a factor.
func cleanFactorName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 60 {
		return "", FactorMessage("give the app or the key a name (up to 60 characters)")
	}
	// The name travels into mails and audit lines, so a character that
	// changes how the text around it reads has no business in it: control
	// characters and the format characters (bidi overrides and the like,
	// unicode.Cf) are refused (the HostZit routine's sixth point).
	for _, r := range name {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", FactorMessage("the name may not hold control characters")
		}
	}
	return name, nil
}

// AddTOTPFactor adds an authenticator app whose code was already checked.
func (s *Store) AddTOTPFactor(ctx context.Context, ownerKind, ownerID, name, secret string, step int64) (*Factor, error) {
	name, err := cleanFactorName(name)
	if err != nil {
		return nil, err
	}
	n, err := s.CountFactors(ctx, ownerKind, ownerID, FactorTOTP)
	if err != nil {
		return nil, err
	}
	if n >= MaxTOTPFactors {
		return nil, ErrTooManyFactors
	}
	f := &Factor{}
	err = s.db.QueryRow(ctx, `INSERT INTO auth_factors (owner_kind, owner_id, kind, name, secret, last_step)
		VALUES ($1,$2,'totp',$3,$4,$5) RETURNING `+factorCols,
		ownerKind, ownerID, name, s.box.seal(secretPurpose(ownerKind), secret), step).
		Scan(&f.ID, &f.OwnerKind, &f.OwnerID, &f.Kind, &f.Name, &f.LastStep, &f.CredID, &f.PublicKey,
			&f.Alg, &f.SignCount, &f.CreatedAt, &f.LastUsedAt)
	if err != nil {
		return nil, nameTaken(err)
	}
	return f, s.mirrorFirstApp(ctx, ownerKind, ownerID)
}

// AddKeyFactor adds a security key or passkey that was already verified.
func (s *Store) AddKeyFactor(ctx context.Context, ownerKind, ownerID, name string, credID, publicKey []byte, alg int, signCount int64) (*Factor, error) {
	name, err := cleanFactorName(name)
	if err != nil {
		return nil, err
	}
	if len(credID) == 0 || len(publicKey) == 0 {
		return nil, FactorMessage("the key did not send a credential")
	}
	n, err := s.CountFactors(ctx, ownerKind, ownerID, FactorKey)
	if err != nil {
		return nil, err
	}
	if n >= MaxKeyFactors {
		return nil, ErrTooManyFactors
	}
	f := &Factor{}
	err = s.db.QueryRow(ctx, `INSERT INTO auth_factors (owner_kind, owner_id, kind, name, cred_id, public_key, alg, sign_count)
		VALUES ($1,$2,'key',$3,$4,$5,$6,$7) RETURNING `+factorCols,
		ownerKind, ownerID, name, credID, publicKey, alg, signCount).
		Scan(&f.ID, &f.OwnerKind, &f.OwnerID, &f.Kind, &f.Name, &f.LastStep, &f.CredID, &f.PublicKey,
			&f.Alg, &f.SignCount, &f.CreatedAt, &f.LastUsedAt)
	if err != nil {
		return nil, nameTaken(err)
	}
	return f, s.mirrorFirstApp(ctx, ownerKind, ownerID)
}

// nameTaken turns the unique violation of the name into a readable error.
func nameTaken(err error) error {
	if err != nil && isUnique(err) && strings.Contains(err.Error(), "name") {
		return FactorMessage("a second factor of this name already exists")
	}
	if err != nil && isUnique(err) {
		return FactorMessage("this security key is already registered")
	}
	return err
}

// RenameFactor gives a factor another name.
func (s *Store) RenameFactor(ctx context.Context, ownerKind, ownerID string, id int64, name string) error {
	name, err := cleanFactorName(name)
	if err != nil {
		return err
	}
	tag, err := s.db.Exec(ctx, `UPDATE auth_factors SET name=$4 WHERE id=$3 AND owner_kind=$1 AND owner_id=$2`,
		ownerKind, ownerID, id, name)
	if err != nil {
		return nameTaken(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteFactor removes one factor. It refuses the last one: two-factor
// sign-in is required for every account here, so an account without a
// factor could not sign in at all (an administrator's reset is the way out
// of a lost phone, ResetFactors).
//
// Counting and deleting happen in ONE transaction that locks the account's
// rows first. Two removals sent at the same moment would otherwise both see
// two factors and both delete, and the account would be left with none -
// locked out until an administrator resets it.
func (s *Store) DeleteFactor(ctx context.Context, ownerKind, ownerID string, id int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT id FROM auth_factors WHERE owner_kind=$1 AND owner_id=$2 FOR UPDATE`,
		ownerKind, ownerID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	if len(ids) <= 1 {
		return ErrLastFactor
	}
	tag, err := tx.Exec(ctx, `DELETE FROM auth_factors WHERE id=$3 AND owner_kind=$1 AND owner_id=$2`,
		ownerKind, ownerID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return s.mirrorFirstApp(ctx, ownerKind, ownerID)
}

// ResetFactors removes every factor of an account. Callers outside this
// package use ResetTwoFactor or ResetMailboxTwoFactor instead: those do
// this AND the old columns, so nobody can do half a reset.
func (s *Store) ResetFactors(ctx context.Context, ownerKind, ownerID string) (int, error) {
	tag, err := s.db.Exec(ctx, `DELETE FROM auth_factors WHERE owner_kind=$1 AND owner_id=$2`, ownerKind, ownerID)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), s.mirrorFirstApp(ctx, ownerKind, ownerID)
}

// UseFactorStep records the time step an app's code came from. It fails
// when the same or a later step was already used — by this request's own
// twin as well, because the update is the only thing that decides.
func (s *Store) UseFactorStep(ctx context.Context, id, step int64) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE auth_factors SET last_step=$2, last_used_at=now()
		WHERE id=$1 AND last_step<$2`, id, step)
	return err == nil && tag.RowsAffected() == 1, err
}

// UseFactorKey records the signature counter of a key.
func (s *Store) UseFactorKey(ctx context.Context, id, signCount int64) error {
	_, err := s.db.Exec(ctx, `UPDATE auth_factors SET sign_count=$2, last_used_at=now() WHERE id=$1`, id, signCount)
	return err
}

// FactorByCredID finds a registered key by its credential id.
func (s *Store) FactorByCredID(ctx context.Context, credID []byte) (*Factor, error) {
	f, err := scanFactor(s.db.QueryRow(ctx, `SELECT `+factorCols+` FROM auth_factors WHERE cred_id=$1`, credID))
	if err != nil {
		return nil, notFound(err)
	}
	return f, nil
}

// mirrorFirstApp writes the oldest remaining app of the account back into
// the old columns, so that going back to 0.18 finds a secret that account
// really has. An account with no app at all gets totp_enabled false there,
// and 0.18 then asks it to set one up instead of locking it out.
func (s *Store) mirrorFirstApp(ctx context.Context, ownerKind, ownerID string) error {
	var sealed string
	var step int64
	err := s.db.QueryRow(ctx, `SELECT secret, last_step FROM auth_factors
		WHERE owner_kind=$1 AND owner_id=$2 AND kind='totp' AND secret<>'' ORDER BY created_at, id LIMIT 1`,
		ownerKind, ownerID).Scan(&sealed, &step)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		sealed, step = "", 0
	case err != nil:
		return err
	}
	if ownerKind == OwnerMailbox {
		_, err = s.db.Exec(ctx, `UPDATE mailboxes SET totp_secret=$2, totp_last_step=$3, totp_enabled=($2<>'') WHERE id=$1`,
			ownerID, sealed, step)
		return err
	}
	_, err = s.db.Exec(ctx, `UPDATE users SET totp_secret=$2, totp_last_step=$3, totp_enabled=($2<>'') WHERE id::text=$1`,
		ownerID, sealed, step)
	return err
}

// SessionAlive reports whether a session is still there (not signed out, not
// removed by a password change). A change of the second factors asks this
// again right before it writes, because the request may have been on its way
// while the session ended - the PassZit routine's third point of 2026-12-26.
func (s *Store) SessionAlive(ctx context.Context, hash string) bool {
	var n int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE token_hash=$1`, hash).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// MailSessionAlive is SessionAlive for a mail user.
func (s *Store) MailSessionAlive(ctx context.Context, hash string) bool {
	var n int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM mail_sessions WHERE token_hash=$1`, hash).Scan(&n); err != nil {
		return false
	}
	return n > 0
}
