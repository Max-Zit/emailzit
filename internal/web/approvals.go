package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/max-zit/emailzit/internal/store"
)

// Four-eyes approval: when it is on, a risky change by staff (terminating a
// customer, deleting a domain or mailbox, resetting a second factor, staff
// accounts, sign-in and network settings) is stored instead of done, and
// runs only when another administrator approves it. Customers changing
// their own mail are not affected.

const settingFourEyes = "four_eyes"

func (s *Server) fourEyesOn(ctx context.Context) bool {
	var on bool
	_ = s.store.GetSetting(ctx, settingFourEyes, &on)
	return on
}

type approvedKey struct{}

// formSkip are form fields not kept with a request.
var formSkip = map[string]bool{"csrf": true}

// summaryFields are shown in the list of requests (never passwords).
// "backup", "folder" and "whole" belong to a restore (0.20): without
// them a second administrator would be approving "mailbox.restore" with
// no idea which night or which folder, which is not an approval at all.
var summaryFields = []string{"status", "reason", "role", "username", "display_name", "disabled", "on",
	"backup", "folder", "whole"}

// fourEyes wraps a risky handler.
//
// WHO IT APPLIES TO, written down in 0.21 because until then it was the
// silent consequence of one `!u.IsStaff()` and read like a hole:
//
// Four eyes is about the PROVIDER's own people. A customer login acts
// only on its own domains, mailboxes and aliases, and is let through at
// once - it does not wait for the provider to agree to a change in the
// customer's own mail. That is how the panels of this kind work: in
// cPanel a user deletes their own mail account the moment they ask, and
// nobody from the hosting company agrees to it first. Making it
// otherwise would mean a tenant cannot run their own mail without the
// provider on duty.
//
// What that costs is that `mailbox.delete`, `mailbox.reset-2fa` and
// `domain.delete` are not four-eyed for a customer acting on their own
// objects. That is the decision, not an oversight; `fourcustomer_test.go`
// holds it. Anything that reaches OUTSIDE the customer's own objects must
// therefore not be a `write` route at all - which is why bringing mail
// back out of the provider's nightly copies became staff-only in 0.21
// (A1) instead of being left to four eyes it never reached.
func (s *Server) fourEyes(action string, h http.HandlerFunc) http.HandlerFunc {
	if s.approvalHandlers == nil {
		s.approvalHandlers = map[string]http.HandlerFunc{}
	}
	s.approvalHandlers[action] = h
	return func(w http.ResponseWriter, r *http.Request) {
		u := userFrom(r)
		if u == nil || !u.IsStaff() || r.Context().Value(approvedKey{}) != nil || !s.fourEyesOn(r.Context()) {
			h(w, r)
			return
		}
		_ = r.ParseForm()
		form := url.Values{}
		for k, v := range r.PostForm {
			if !formSkip[k] {
				form[k] = v
			}
		}
		pv := map[string]string{}
		for _, k := range []string{"id", "pid"} {
			if v := r.PathValue(k); v != "" {
				pv[k] = v
			}
		}
		var sum []string
		for _, k := range summaryFields {
			if v := form.Get(k); v != "" {
				sum = append(sum, k+"="+trimLen(v, 60))
			}
		}
		b, _ := json.Marshal(form)
		a := &store.Approval{Action: action, Path: r.URL.Path, PathValues: pv, Form: s.store.SealSecret("approval", string(b)),
			Summary: strings.Join(sum, ", "), RequestedBy: u.ID}
		if err := s.store.CreateApproval(r.Context(), a); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "approval.request", fmt.Sprintf("approval:%d", a.ID), "%s %s %s", action, r.URL.Path, a.Summary)
		s.redirect(w, r, "/approvals", "Waiting for another administrator to approve this change.")
	}
}

type approvalsData struct {
	List []*store.Approval
	On   bool
	Me   int64
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Approvals(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "approvals", &Page{Title: "Approvals", Nav: "approvals",
		Data: &approvalsData{List: list, On: s.fourEyesOn(r.Context()), Me: userFrom(r).ID}})
}

// handleApprovalDecide approves (and then runs) or rejects a request.
func (s *Server) handleApprovalDecide(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	approve := r.FormValue("decision") == "approve"
	if approve && !u.IsAdmin() {
		s.redirectErr(w, r, "/approvals", "Only an administrator can approve.")
		return
	}
	if !approve && !u.IsAdmin() {
		// others may only withdraw their own request
		if list, err := s.store.Approvals(r.Context()); err == nil {
			mine := false
			for _, a := range list {
				mine = mine || (a.ID == id && a.RequestedBy == u.ID)
			}
			if !mine {
				s.redirectErr(w, r, "/approvals", "Only an administrator can approve.")
				return
			}
		}
	}
	a, err := s.store.DecideApproval(r.Context(), id, u.ID, approve)
	switch {
	case errors.Is(err, store.ErrSelfApproval):
		s.redirectErr(w, r, "/approvals", "Another administrator must approve your own request.")
		return
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrNotFound):
		s.redirectErr(w, r, "/approvals", "The request is no longer waiting.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	target := fmt.Sprintf("approval:%d", a.ID)
	if !approve {
		s.audit(r, "approval.reject", target, "%s %s requested by %s", a.Action, a.Path, a.Requester)
		s.redirect(w, r, "/approvals", "Rejected.")
		return
	}
	// A request that came through the REST API is not an HTTP form: it is
	// run by its own runner with the stored body.
	//
	// 0.21 runs it APART from this page request. It used to run inside it,
	// which had two consequences the FullZit routine asked to be rid of:
	// a restore can take minutes, and when the administrator's browser
	// went away the request context ended it half-written; and a failure
	// put the request back to 'pending', so a console polling in between
	// read 'approved' for something that never happened. Now the decision
	// is written once, the work runs on its own, and what came of it is
	// in `result` for the console to read.
	if a.APITokenID != "" {
		s.audit(r, "approval.approve", target, "%s %s requested by the API token %s, approved by %s",
			a.Action, a.Target, a.Requester, u.Username)
		s.startAPIApproval(a, u.Username)
		s.redirect(w, r, "/approvals", "Approved. It is being carried out; the console is told what came of it.")
		return
	}
	h := s.approvalHandlers[a.Action]
	raw, err := s.store.OpenSecret("approval", a.Form)
	var form url.Values
	if h == nil || err != nil || json.Unmarshal([]byte(raw), &form) != nil {
		s.audit(r, "approval.failed", target, "%s %s could not be run", a.Action, a.Path)
		s.redirectErr(w, r, "/approvals", "The approved change could not be run.")
		return
	}
	s.audit(r, "approval.approve", target, "%s %s requested by %s, approved by %s", a.Action, a.Path, a.Requester, u.Username)
	// run the stored request as the approving administrator
	r2 := r.Clone(context.WithValue(r.Context(), approvedKey{}, a.ID))
	r2.URL.Path = a.Path
	r2.Form, r2.PostForm = form, form
	keys := make([]string, 0, len(a.PathValues))
	for k := range a.PathValues {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r2.SetPathValue(k, a.PathValues[k])
	}
	h(w, r2)
}

// handleFourEyes turns the approval rule on or off (off goes through an
// approval itself while it is on).
func (s *Server) handleFourEyes(w http.ResponseWriter, r *http.Request) {
	on := r.FormValue("on") == "1"
	if on {
		if n, err := s.store.ActiveAdmins(r.Context()); err != nil || n < 2 {
			s.redirectErr(w, r, "/settings/security", "Four-eyes approval needs at least two active administrators.")
			return
		}
	}
	if err := s.store.SetSetting(r.Context(), settingFourEyes, on); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.four-eyes", "settings", "four-eyes approval %v", on)
	s.redirect(w, r, "/settings/security", "Saved.")
}
