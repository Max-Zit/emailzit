package store

import (
	"context"
	"errors"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
)

// One-time links with which the owner of a new mailbox sets its first
// password. A mailbox made over the API gets a random password nobody is
// told; the link is sent by mail to the address the technician gave, and
// the public page behind it takes the new password once.
//
// Only the hash of the link is stored, like an API token and the one-time
// SSO link: whoever reads the database cannot use a link. A link dies when
// it is used, when it runs out, and when the password is set any other way
// (the panel, another link).

// PasswordLinkLife is how long a set-password link works.
const PasswordLinkLife = 72 * time.Hour

// PasswordLinkPerHour is how many links one mailbox may be sent in an
// hour. Every send goes out as mail to an address a person typed, so this
// is what stands between a stolen write token and a mail flood at somebody
// else's address.
const PasswordLinkPerHour = 1

// ErrTooSoon: a link for this mailbox was sent less than an hour ago.
var ErrTooSoon = errors.New("a link for this mailbox was sent recently")

// PasswordLink is one sent link (never the link itself).
type PasswordLink struct {
	MailboxID string
	SentTo    string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
}

// CreatePasswordLink makes a link for a mailbox and returns the secret,
// which is shown exactly once (it goes into the mail). Links that exist
// for the mailbox stop working: there is one way in at a time.
func (s *Store) CreatePasswordLink(ctx context.Context, mailboxID, sentTo, by string) (string, *PasswordLink, error) {
	if !ValidID(mailboxID) {
		return "", nil, ErrNotFound
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback(ctx)
	// Only links that were SENT and not used count: a link nobody has used
	// yet is a mail somebody received, and that is what may not be sent
	// again and again. Once a link has been used, a new one may be sent at
	// once - a password that went to the wrong address has to be replaced
	// now, not in an hour.
	var recent int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM mailbox_password_links
		WHERE mailbox_id=$1 AND created_at > $2 AND used_at IS NULL`, mailboxID, s.now().Add(-time.Hour)).Scan(&recent); err != nil {
		return "", nil, err
	}
	if recent >= PasswordLinkPerHour {
		return "", nil, ErrTooSoon
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mailbox_password_links WHERE mailbox_id=$1 AND used_at IS NULL`, mailboxID); err != nil {
		return "", nil, err
	}
	secret := "ezp_" + auth.RandomToken(32)
	l := &PasswordLink{MailboxID: mailboxID, SentTo: sentTo, CreatedBy: by,
		CreatedAt: s.now(), ExpiresAt: s.now().Add(PasswordLinkLife)}
	if _, err := tx.Exec(ctx, `INSERT INTO mailbox_password_links(hash, mailbox_id, sent_to, created_by, created_at, expires_at)
		VALUES($1,$2,$3,$4,$5,$6)`, auth.HashToken("pwlink", secret), mailboxID, sentTo, by, l.CreatedAt, l.ExpiresAt); err != nil {
		return "", nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", nil, err
	}
	return secret, l, nil
}

// PasswordLinkMailbox returns the mailbox a link belongs to. An unknown,
// used or run-out link answers ErrNotFound — the caller says the same
// thing for all three, so a link cannot be probed.
func (s *Store) PasswordLinkMailbox(ctx context.Context, secret string) (*Mailbox, error) {
	if len(secret) > 100 {
		return nil, ErrNotFound
	}
	var id string
	err := s.db.QueryRow(ctx, `SELECT mailbox_id::text FROM mailbox_password_links
		WHERE hash=$1 AND used_at IS NULL AND expires_at > $2`, auth.HashToken("pwlink", secret), s.now()).Scan(&id)
	if err != nil {
		return nil, notFound(err)
	}
	return s.MailboxByID(ctx, Staff, id)
}

// UsePasswordLink sets the password of the mailbox the link belongs to and
// marks the link used, in one transaction: two people with the same link
// cannot both set a password. Every session and webmail token of the
// mailbox ends, as when staff set the password.
func (s *Store) UsePasswordLink(ctx context.Context, secret, password string) (*Mailbox, error) {
	if err := auth.CheckPasswordPolicy(password); err != nil {
		return nil, err
	}
	h, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	hash := auth.HashToken("pwlink", secret)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var id string
	err = tx.QueryRow(ctx, `UPDATE mailbox_password_links SET used_at=$2
		WHERE hash=$1 AND used_at IS NULL AND expires_at > $2 RETURNING mailbox_id::text`, hash, s.now()).Scan(&id)
	if err != nil {
		return nil, notFound(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mailboxes SET web_password_hash=$2 WHERE id=$1`, id, h); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mail_sessions WHERE mailbox_id=$1`, id); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM app_passwords WHERE mailbox_id=$1 AND kind='webmail'`, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.MailboxByID(ctx, Staff, id)
}

// DropPasswordLinks invalidates the open links of a mailbox. It is called
// whenever the password is set another way, so a link that is still in
// somebody's mailbox cannot take the mailbox over afterwards.
func (s *Store) DropPasswordLinks(ctx context.Context, mailboxID string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM mailbox_password_links WHERE mailbox_id=$1 AND used_at IS NULL`, mailboxID)
	return err
}

// PasswordLinks lists what was sent for a mailbox (newest first), for the
// mailbox page and the audit.
func (s *Store) PasswordLinks(ctx context.Context, mailboxID string) ([]PasswordLink, error) {
	rows, err := s.db.Query(ctx, `SELECT mailbox_id::text, sent_to, created_by, created_at, expires_at, used_at
		FROM mailbox_password_links WHERE mailbox_id=$1 ORDER BY created_at DESC LIMIT 20`, mailboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PasswordLink
	for rows.Next() {
		var l PasswordLink
		if err := rows.Scan(&l.MailboxID, &l.SentTo, &l.CreatedBy, &l.CreatedAt, &l.ExpiresAt, &l.UsedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CleanPasswordLinks removes links that ran out (the nightly clean-up).
func (s *Store) CleanPasswordLinks(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM mailbox_password_links WHERE expires_at < $1`, s.now().Add(-7*24*time.Hour))
	return err
}
