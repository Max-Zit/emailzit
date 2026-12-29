package web

// The panel page that brings mail back (/mailboxes/{id}/restore).
//
// It is a page of its own, not a part of the mailbox page: listing the
// copies means talking to the backup target, and the mailbox page is
// opened all day long by people who want none of that.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/sieve"
	"github.com/max-zit/emailzit/internal/store"
)

type restoreData struct {
	M       *store.Mailbox
	Copies  []mailCopy
	Chosen  *mailCopy
	Folders []folderList
	NoIndex bool
	Whole   bool // the chosen copy has no index: only the whole mailbox
	Job     *job
	Err     string
}

// restoreRoutes registers the page.
func (s *Server) restoreRoutes(app, write func(string, http.HandlerFunc)) {
	app("GET /mailboxes/{id}/restore", s.handleRestorePage)
	write("POST /mailboxes/{id}/auto_reply", s.handleMailboxAutoReply)
	write("POST /mailboxes/{id}/restore", s.fourEyes("mailbox.restore", s.handleRestoreStart))
}

func (s *Server) handleRestorePage(w http.ResponseWriter, r *http.Request) {
	m := s.loadMailbox(w, r)
	if m == nil {
		return
	}
	d := &restoreData{M: m, Job: s.lastRestore(m.ID)}
	list, err := s.mailCopiesOf(r.Context(), m.CustomerID)
	if err != nil {
		d.Err = s.restoreErrText(err)
		s.render(w, r, http.StatusOK, "restore", &Page{Title: "Bring mail back", Data: d})
		return
	}
	d.Copies = list
	stamp := r.URL.Query().Get("backup")
	if stamp == "" {
		s.render(w, r, http.StatusOK, "restore", &Page{Title: "Bring mail back", Data: d})
		return
	}
	c, err := s.copyByStamp(r.Context(), m.CustomerID, stamp)
	if err != nil {
		d.Err = s.restoreErrText(err)
		s.render(w, r, http.StatusOK, "restore", &Page{Title: "Bring mail back", Data: d})
		return
	}
	d.Chosen = c
	ix, err := s.indexOf(r.Context(), c)
	switch {
	case err != nil:
		d.Err = s.restoreErrText(err)
	case ix == nil:
		d.NoIndex, d.Whole = true, true
	default:
		d.Folders = ix.foldersOf(m.Address)
		if len(d.Folders) == 0 {
			d.Err = "This copy holds no mail of this mailbox."
		}
	}
	s.render(w, r, http.StatusOK, "restore", &Page{Title: "Bring mail back", Data: d})
}

// handleRestoreStart begins the restore as a job. It is behind fourEyes,
// so on a server that asks for two pairs of eyes a second administrator
// agrees first - bringing back mail somebody deleted is exactly the kind
// of change that is worth a second look.
func (s *Server) handleRestoreStart(w http.ResponseWriter, r *http.Request) {
	m := s.loadMailbox(w, r)
	if m == nil {
		return
	}
	folder := r.FormValue("folder")
	if r.FormValue("whole") == "1" {
		folder = restoreWholeMailbox
	}
	p, err := s.planRestore(r.Context(), m, r.FormValue("backup"), folder)
	if err != nil {
		s.redirectErr(w, r, "/mailboxes/"+m.ID+"/restore", s.restoreErrText(err))
		return
	}
	if _, err := s.startRestore(m, p, userFrom(r).Username); err != nil {
		s.redirectErr(w, r, "/mailboxes/"+m.ID+"/restore", s.restoreErrText(err))
		return
	}
	s.redirect(w, r, "/mailboxes/"+m.ID+"/restore", "Mail is being brought back. Reload this page in a moment.")
}

// startRestore runs one restore in the background and keeps its job.
func (s *Server) startRestore(m *store.Mailbox, p *restorePlan, by string) (*job, error) {
	s.jobs.Lock()
	if s.jobs.m == nil {
		s.jobs.m = map[string]*job{}
	}
	for _, j := range s.jobs.m {
		if j.Kind == "restore" && j.Status == "running" {
			s.jobs.Unlock()
			return nil, errRestoreRunning
		}
	}
	j := &job{ID: "job_" + auth.RandomToken(12), Kind: "restore", CustomerID: m.CustomerID,
		MailboxID: m.ID, Status: "running", Started: time.Now().UTC()}
	s.jobs.m[j.ID] = j
	s.jobs.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), mailhelper.ExportTimeout)
		defer cancel()
		res, err := s.runMailRestore(ctx, m, p, by)
		now := time.Now().UTC()
		s.jobs.Lock()
		j.Finished, j.Restore = &now, res
		if err != nil {
			j.Status, j.Error = "failed", s.restoreErrText(err)
			s.log.Error("restore", "mailbox", m.Address, "err", err)
		} else {
			j.Status = "done"
		}
		s.jobs.Unlock()
	}()
	return j, nil
}

// lastRestore is the newest restore job of a mailbox (for its page).
func (s *Server) lastRestore(mailboxID string) *job {
	s.jobs.Lock()
	defer s.jobs.Unlock()
	var last *job
	for _, j := range s.jobs.m {
		if j.MailboxID == mailboxID && j.Kind == "restore" && (last == nil || j.Started.After(last.Started)) {
			c := *j
			last = &c
		}
	}
	return last
}

// ---- the auto-reply, set by staff (0.20)
//
// F4 of the FullZit review turned this up on the way: the auto-reply
// existed over the API and on the mail user's own page, and NOWHERE for
// the staff who look after the mailbox. For a mailbox that is switched
// off - the person has left - the owner cannot sign in to set one, so
// until now nobody could. The helper writes the script with no sign-in,
// so there is nothing left in the way.

// handleMailboxAutoReply sets a mailbox's auto-reply from the panel.
func (s *Server) handleMailboxAutoReply(w http.ResponseWriter, r *http.Request) {
	m := s.loadMailbox(w, r)
	if m == nil {
		return
	}
	back := "/mailboxes/" + m.ID + "#autoreply"
	ar := sieve.AutoReply{On: r.FormValue("ar_on") == "1", Subject: r.FormValue("ar_subject"),
		Body: r.FormValue("ar_body"), From: r.FormValue("ar_from"), Until: r.FormValue("ar_until"),
		Days: formInt(r, "ar_days")}
	if err := s.setMailboxAutoReply(r.Context(), m, ar); err != nil {
		if errors.Is(err, errSavedNotApplied) {
			s.redirectErr(w, r, back, savedNotApplied)
			return
		}
		s.redirectErr(w, r, back, s.autoReplyErrText(err))
		return
	}
	s.audit(r, "mailbox.auto-reply", "mailbox:"+m.Address, "the auto-reply of %s was switched %s", m.Address, onOff(ar.On))
	if ar.On {
		s.redirect(w, r, back, "The automatic reply is on.")
	} else {
		s.redirect(w, r, back, "The automatic reply is off.")
	}
}

// autoReplyErrText keeps a Sieve or store error off the page.
func (s *Server) autoReplyErrText(err error) string {
	var say uiMsg
	if errors.As(err, &say) {
		return say.Error()
	}
	// sieve.Settings.Validate answers in sentences meant for a person
	// (the length of the text, a date that is not one): those are shown.
	if v := err.Error(); len(v) < 120 && !strings.ContainsAny(v, "\n") {
		return v
	}
	s.log.Error("the auto-reply could not be saved", "err", err)
	return "The automatic reply could not be saved. Try again."
}
