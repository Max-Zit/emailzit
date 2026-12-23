//go:build linux

package mailhelper

import (
	"context"
	"errors"
	"os/exec"
	"strings"
)

// kick cuts the connections a mailbox already has. Switching a mailbox
// off, suspending its customer, setting a new password or revoking an app
// password all stop the NEXT sign-in; until this existed, somebody already
// connected over IMAP kept reading new mail for as long as the client held
// the connection open (found in the review of 2026-12-23). The containment
// a central console was given in 0.16 did not contain.
//
// doveadm kick names the user; Dovecot answers how many connections it
// closed. A mailbox with no open connection is not an error.
func (s *Server) kick(ctx context.Context, r Request) error {
	addr := strings.ToLower(strings.TrimSpace(r.Local + "@" + r.Domain))
	if !localRE.MatchString(strings.ToLower(r.Local)) || !domainRE.MatchString(strings.ToLower(r.Domain)) {
		return errors.New("kick needs a mailbox")
	}
	bin, err := exec.LookPath("doveadm")
	if err != nil {
		// Dovecot is not installed on this machine (a panel without the
		// mail stack): nothing holds a connection either.
		return nil
	}
	// #nosec G204 -- the local part and the domain are checked above
	out, err := exec.CommandContext(ctx, bin, "kick", addr).CombinedOutput()
	if err != nil {
		// "no matches" is how older Dovecot says there was nothing to cut
		if strings.Contains(strings.ToLower(string(out)), "no matches") {
			return nil
		}
		return errors.New("doveadm kick: " + strings.TrimSpace(string(out)))
	}
	s.Log.Info("mail sessions cut", "mailbox", addr, "out", strings.TrimSpace(string(out)))
	return nil
}
