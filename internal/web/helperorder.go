package web

import (
	"context"
	"errors"

	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/store"
)

// The order of "the database" and "the mail server", and what the person is
// told when the mail server does not take a change.
//
// The rule, written down after the review of 2026-12-25 found three places
// that reported a change as done although the root helper had refused it:
//
//  1. Where the mail server can be asked first, ask it first and write the
//     row afterwards. Closing a shared folder (shares.go) works that way:
//     a refusal means nothing was changed anywhere, and the person is told
//     to try again.
//
//     Since 0.20 the Sieve scripts are NOT such a case any more. The
//     helper writes them from the database (mda_sieve), the way it writes
//     the spam scripts, so the row has to exist before it can be asked -
//     they moved to rule 2. That is the price of being able to write them
//     at all for a switched-off mailbox, and of being able to write them
//     AGAIN at every apply, which is what makes a refusal heal instead of
//     standing until somebody saves the page once more.
//  2. Where the row has to exist before the helper can do its part (a new
//     mailbox, a new customer), a refusal must NOT be reported as success:
//     the person gets errSavedNotApplied, the administrators get a notice,
//     and the failure is in the log with the object it belongs to.
//  3. A step that only moves data away (the trash of a deleted mailbox) is
//     asked BEFORE the row goes, because once the row is gone nothing can
//     retry and nothing shows the leftover.
//
// internal/web/helperrefuses_test.go drives every one of these writes with a
// helper that refuses every call and insists that no refusal is answered
// with a success message. A new write that asks the helper belongs in that
// test.

// errSavedNotApplied is a change that is in the database but which the mail
// server did not take. It is not a user mistake and not a server error: the
// person sees what happened and can try again.
var errSavedNotApplied = errors.New("saved here, but the mail server did not take it")

// savedNotApplied is what the person reads in that case.
const savedNotApplied = "Saved here, but the mail server did not take the change. Try again in a moment."

// mailStepFailed logs a step the mail server refused after the row was
// already written, and tells the administrators, because nothing on a page
// will show it otherwise. what is a short description ("spam scripts"),
// object the thing it is about ("mailbox:ana@example.com").
func (s *Server) mailStepFailed(ctx context.Context, what, object string, err error) {
	// A helper that does not know the action at all is an UPDATE in
	// progress, not a mail system that refused anything: for a few seconds
	// the new panel runs against the old helper, and it heals as soon as
	// that helper restarts. Seen for real on the lab upgrade to 0.20.0,
	// where the new "sieve" action cost the administrators a notice saying
	// nothing had been written. It is logged and nobody is woken.
	if mailhelper.IsUnknownAction(err) {
		s.log.Warn("the mail helper is older than the panel and does not know this step yet; it is done again at the next apply",
			"step", what, "object", object, "err", err)
		return
	}
	s.log.Error("the mail server refused a step", "step", what, "object", object, "err", err)
	s.notifyAdmins(ctx, "mail-step-"+what,
		"a change was not written to the mail system",
		"The panel stored a change, but the mail system did not take it.\n\n"+
			"What: "+what+"\nWhich: "+object+"\nWhy: "+err.Error()+"\n\n"+
			"The panel and the mail server disagree until somebody saves it again. "+
			"Look at the mail helper (systemctl status emailzit-mail-helper) and save the change again.")
}

// customerDirMade asks the helper for the customer's mail directory. It
// returns false when the helper refused: the customer exists and heals
// itself as soon as a mailbox is made, but the person must not read
// "Customer created." as if the mail side were ready too.
func (s *Server) customerDirMade(ctx context.Context, c *store.Customer) bool {
	if s.Mail == nil {
		return true
	}
	if err := s.Mail.CustomerCreated(ctx, c); err != nil {
		s.mailStepFailed(ctx, "customer mail directory", "customer:"+c.ID, err)
		return false
	}
	return true
}

// ---- mail of a deleted mailbox or domain (finding N2)
//
// The helper refuses to move mail away while a row for that address still
// exists (server_linux.go, trash), which is a sound safety net: it is what
// keeps a live mailbox's mail from being moved. So the row has to go first,
// and the mail step after it cannot be retried by the person - the page the
// button was on does not exist any more. Until 0.19 a refusal there was one
// line in the log: the mail stayed at the live path, the 7-day purge of the
// trash never saw it, and an address made again later - a new employee on
// the old name - started with the previous person's mail.
//
// Now: the helper is asked whether it answers at all BEFORE the row goes
// (that is the usual failure: the helper is down), a refusal afterwards is
// written into mail_leftovers and told to the administrators, every apply
// tries those again, and a new mailbox clears the path first.

// helperThere reports whether the mail helper answers. A deletion asks this
// before it removes a row.
func (s *Server) helperThere(ctx context.Context) error {
	if s.Mail == nil {
		return nil
	}
	return s.Mail.Ping(ctx)
}

// mailGoneAway asks the helper to move the mail of a deleted mailbox
// (local set) or domain away. The row is already gone when this runs, so a
// refusal is written down and retried instead of being lost. It reports
// whether the mail is really away.
func (s *Server) mailGoneAway(ctx context.Context, what, customerID, domain, local string) bool {
	if s.Mail == nil {
		return true
	}
	err := s.Mail.Trash(ctx, customerID, domain, local)
	if err == nil {
		return true
	}
	addr := domain
	if local != "" {
		addr = local + "@" + domain
	}
	s.log.Error("moving the mail of a deleted object away", "what", what, "address", addr, "err", err)
	if addErr := s.store.AddMailLeftover(ctx, customerID, domain, local, what, err.Error()); addErr != nil {
		s.log.Error("writing down the mail that was left behind", "address", addr, "err", addErr)
	}
	s.notifyAdmins(ctx, "mail-leftover",
		"the mail of a deleted "+what+" was not moved away",
		"The "+what+" "+addr+" is deleted in the panel, but the mail system did not move its mail\n"+
			"out of /var/vmail. Until it does, that mail is neither deleted nor reachable, and a\n"+
			"new mailbox on the same address would start with it.\n\n"+
			"Why: "+err.Error()+"\n\n"+
			"The panel tries again at every apply of the mail configuration. Look at the mail\n"+
			"helper (systemctl status emailzit-mail-helper); nothing else has to be done by hand.")
	return false
}

// clearLeftoverMail moves a Maildir that belongs to no row aside before a
// new mailbox is given that path. The helper answers without doing anything
// when there is nothing there, so this is cheap; it runs BEFORE the row is
// created, which is the only moment the helper will touch that path.
func (s *Server) clearLeftoverMail(ctx context.Context, customerID, domain, local string) {
	if s.Mail == nil || local == "" {
		return
	}
	// A local part the helper would refuse is a typo in the form; the row
	// is refused in a moment anyway, and the administrators do not need a
	// notice about it.
	if !mailhelper.ValidLocalPart(local) {
		return
	}
	if err := s.Mail.Trash(ctx, customerID, domain, local); err != nil {
		// Not fatal: the mailbox is still made. Mail that was left there
		// would show up in it, so the administrators hear about it.
		s.mailStepFailed(ctx, "clearing the mail of the old address", "mailbox:"+local+"@"+domain, err)
	}
}

// retryMailLeftovers tries the mail that was left behind again. It runs at
// every apply of the mail configuration, after the shares and the spam
// scripts.
func (s *Server) retryMailLeftovers(ctx context.Context) {
	if s.Mail == nil {
		return
	}
	list, err := s.store.MailLeftovers(ctx)
	if err != nil {
		s.log.Error("reading the mail that was left behind", "err", err)
		return
	}
	for _, l := range list {
		if err := s.Mail.Trash(ctx, l.CustomerID, l.Domain, l.LocalPart); err != nil {
			if err := s.store.MailLeftoverFailed(ctx, l.ID, err.Error()); err != nil {
				s.log.Error("writing down a failed try", "address", l.Address(), "err", err)
			}
			continue
		}
		s.log.Info("the mail of a deleted object was moved away after all", "what", l.What, "address", l.Address(), "tries", l.Tries+1)
		if err := s.store.MailLeftoverDone(ctx, l.ID); err != nil {
			s.log.Error("removing a leftover that is done", "address", l.Address(), "err", err)
		}
	}
}
