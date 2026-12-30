package web

// Managing mailboxes over the API, for a central console (FullZit).
//
// Three rules hold for everything in this file:
//
//   - Nothing here is on after an update. A write needs a token with one
//     of the new permissions, and an administrator has to tick it by hand.
//   - Nothing here deletes anything. A mailbox that is switched off keeps
//     receiving mail; only the sign-in stops. Deleting a mailbox or a
//     domain stays in the panel.
//   - No password ever travels through the API. A new mailbox gets a
//     random password nobody is told, and its owner sets the first one
//     through a link sent by mail. A token cannot set a password, so a
//     stolen token cannot take a mailbox over - only stop it.
//
// A token may be told that its writes wait for a second administrator in
// EmailZit (four eyes for the API). Switching a compromised mailbox off
// and signing it out may be exempt from that wait, because an account that
// is sending spam has to stop now; switching a mailbox back ON never is.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/sieve"
	"github.com/max-zit/emailzit/internal/store"
)

// API actions that may be stored for an approval. The name is what the
// approval list shows and what the runner is looked up by.
const (
	apiActionMailboxDisable  = "api.mailbox.disable"
	apiActionMailboxEnable   = "api.mailbox.enable"
	apiActionMailboxSignOut  = "api.mailbox.sign-out"
	apiActionMailboxCreate   = "api.mailbox.create"
	apiActionMailboxLink     = "api.mailbox.password-link"
	apiActionMailboxForward  = "api.mailbox.forward"
	apiActionMailboxReply    = "api.mailbox.auto-reply"
	apiActionMailboxDelegate = "api.mailbox.delegate"
)

// disableNoticeThreshold: when more than this many mailboxes are switched
// off through the API within an hour, the administrators get a notice
// naming the token. A stolen offboard token is a way to take a company's
// mail down - nothing is lost, but nobody signs in - and a hard limit
// would be wrong, because switching many mailboxes off at once is exactly
// what a real incident needs. So it warns and never stands in the way.
const disableNoticeThreshold = 10

// apiNeedKey refuses a write without an Idempotency-Key and otherwise
// replays the stored answer of a repeated call. A retried create must
// never make a second mailbox, and guessing which call is a retry is
// worse than asking for the header.
func (s *Server) apiNeedKey(w http.ResponseWriter, r *http.Request) (key string, done bool) {
	key = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if key == "" {
		apiError(w, http.StatusBadRequest, "invalid",
			"this call needs an Idempotency-Key header, so a repeated call cannot do the same thing twice", "Idempotency-Key")
		return "", true
	}
	if len(key) > 200 {
		apiError(w, http.StatusBadRequest, "invalid", "the Idempotency-Key is too long", "Idempotency-Key")
		return "", true
	}
	if st, body, ok := s.store.IdempotentAnswer(r.Context(), apiToken(r).ID, key); ok {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Idempotent-Replayed", "true")
		w.WriteHeader(st)
		_, _ = w.Write([]byte(body)) // #nosec G705 -- our own stored JSON answer, sent as application/json with nosniff
		return key, true
	}
	return key, false
}

// apiWriteAnswer writes the answer of a write and remembers it for the
// Idempotency-Key, so the same call answers the same thing again.
func (s *Server) apiWriteAnswer(w http.ResponseWriter, r *http.Request, key string, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	if key != "" {
		s.store.SaveIdempotentAnswer(r.Context(), apiToken(r).ID, key, status, buf.String())
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// apiMailboxOf loads the mailbox of the path and writes the answer when it
// does not exist. Staff scope: a central console sees every customer, the
// same way it reads them.
func (s *Server) apiMailboxOf(w http.ResponseWriter, r *http.Request) *store.Mailbox {
	id := r.PathValue("id")
	if !store.ValidID(id) {
		apiError(w, http.StatusNotFound, "not_found", "no such mailbox", "")
		return nil
	}
	m, err := s.store.MailboxByID(r.Context(), store.Staff, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", "no such mailbox", "")
		return nil
	case err != nil:
		s.apiInternal(w, r, err)
		return nil
	}
	// A link that serves only its own customers is told nothing about the
	// others: their mailboxes answer as if they did not exist, exactly as
	// their customers and domains do (E13).
	if !s.apiServes(r, m.CustomerID) {
		apiError(w, http.StatusNotFound, "not_found", "no such mailbox", "")
		return nil
	}
	return m
}

// ---- four eyes for the API

// apiWaits reports whether this call has to wait for a second
// administrator. containment marks the two calls that stop a compromised
// mailbox; they may be exempt when the administrator ticked that at the
// token.
func apiWaits(t *store.APIToken, containment bool) bool {
	if !t.Approvals {
		return false
	}
	return !(containment && t.ApprovalsExceptContainment)
}

// apiOwnApproval names every call that carries out the waiting itself:
// it stores the request, answers 202 with an approval id and runs when an
// administrator agrees. EVERY OTHER call that changes something is
// refused outright for a token that must wait (apiApprovalGate), because
// letting it through would break the promise the token page makes.
//
// It is keyed by METHOD + the route pattern, not by the path, so a path
// that happens to look like one of these cannot slip in.
var apiOwnApproval = map[string]bool{
	"POST /api/v1/domains/{id}/mailboxes":         true,
	"PUT /api/v1/mailboxes/{id}/forward":          true,
	"PUT /api/v1/mailboxes/{id}/auto_reply":       true,
	"POST /api/v1/mailboxes/{id}/delegate":        true,
	"POST /api/v1/mailboxes/{id}/disable":         true,
	"POST /api/v1/mailboxes/{id}/enable":          true,
	"POST /api/v1/mailboxes/{id}/sessions/revoke": true,
	"POST /api/v1/mailboxes/{id}/password-link":   true,
	"POST /api/v1/mailboxes/{id}/restore":         true,
}

// apiContainmentRoute names the calls that stop something that is already
// going wrong. They run at once for a token whose administrator ticked
// "except containment" - suspending a customer that is sending spam is
// the same decision as disabling a mailbox. Letting one back IN never is.
var apiContainmentRoute = map[string]bool{
	"POST /api/v1/customers/{id}/suspend": true,
}

// apiTakesAway names a change that only ever REMOVES the caller's own
// access. Making a console wait for an administrator to let go of its
// own tokens would leave access alive that somebody wants gone.
var apiTakesAway = map[string]bool{
	"DELETE /api/v1/connect": true,
}

// apiApprovalGate refuses a change that cannot wait for an administrator
// although the token says every change must. Until 0.16.0 the waiting was
// checked inside the mailbox handlers only, so a token with the setting on
// could still terminate a customer or mint an SSO link straight away -
// while the panel promised "API changes need approval in EmailZit".
func (s *Server) apiApprovalGate(pattern string, next http.HandlerFunc) http.HandlerFunc {
	method, _, _ := strings.Cut(pattern, " ")
	if method == http.MethodGet || apiOwnApproval[pattern] || apiTakesAway[pattern] {
		return next // reads change nothing; the others wait by themselves or only give access up
	}
	containment := apiContainmentRoute[pattern]
	return func(w http.ResponseWriter, r *http.Request) {
		if t := apiToken(r); t != nil && apiWaits(t, containment) {
			apiError(w, http.StatusConflict, "approval_required",
				"this token may only change things an administrator of this EmailZit approves, and this call cannot wait for one; "+
					"ask an administrator to make the change in the panel, or use a token without that setting", "")
			return
		}
		next(w, r)
	}
}

// apiApprovalRunner is what runs when an administrator approves an API
// write. It gets the stored body, not an HTTP request: faking a request
// for the API from the panel would be the kind of plumbing nobody can
// follow later.
type apiApprovalRunner func(ctx context.Context, a *store.Approval, body []byte) error

// apiApprovalRunners is filled by registerAPIApproval at start.
func (s *Server) registerAPIApproval(action string, run apiApprovalRunner) {
	if s.apiApprovalRunners == nil {
		s.apiApprovalRunners = map[string]apiApprovalRunner{}
	}
	s.apiApprovalRunners[action] = run
}

// apiStoreApproval puts the call aside for a second administrator and
// answers 202 with the approval's id, so the console can ask what became
// of it (GET /api/v1/approvals/{id}) instead of saying "waiting" for ever.
func (s *Server) apiStoreApproval(w http.ResponseWriter, r *http.Request, key, action, target, summary string, body any) {
	raw, err := json.Marshal(body)
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	t := apiToken(r)
	a := &store.Approval{Action: action, Path: r.URL.Path, Target: target, Summary: trimLen(summary, 200),
		Form: s.store.SealSecret("approval", string(raw)), APITokenID: t.ID,
		// The right this call needed, so it can be asked for again when
		// an administrator approves it (R6/R7).
		NeedScope: apiNeedScope(r)}
	if err := s.store.CreateApproval(r.Context(), a); err != nil {
		s.apiInternal(w, r, err)
		return
	}
	s.apiAudit(r, "approval.request", fmt.Sprintf("approval:%d", a.ID), "%s %s (waiting for an administrator)", action, target)
	s.apiWriteAnswer(w, r, key, http.StatusAccepted, map[string]any{
		"approval_id": a.ID,
		// the same word GET /api/v1/approvals/{id} answers
		"status":     "pending",
		"expires_at": a.RequestedAt.Add(store.ApprovalTimeout).UTC(),
		"message":    "an administrator of this EmailZit has to approve the change",
	})
}

// errRightGone is what a stored request gets when the console that asked
// for it may no longer ask. It is a uiMsg, so the sentence reaches the
// console as the reason instead of a line of our own insides.
var errRightGone = uiMsg("the connection no longer has this right")

// runAPIApproval runs an approved API request. The approving
// administrator is the one in the audit line: it is their decision.
func (s *Server) runAPIApproval(ctx context.Context, a *store.Approval) error {
	run := s.apiApprovalRunners[a.Action]
	if run == nil {
		return fmt.Errorf("unknown API action %q", a.Action)
	}
	// R6/R7 of 0.21: a stored request must not outlive the right it was
	// made with. Until now nothing here looked at the token again - not
	// whether it still existed, not whether it had expired, not whether
	// it still carried the right - so a request made before a token was
	// deleted, expired or narrowed was still carried out afterwards. It
	// matters from 0.21 on in particular, because unticking the restore
	// box on a re-connect is exactly how that right is taken away.
	ctx, err := s.approvalTokenCtx(ctx, a)
	if err != nil {
		return err
	}
	raw, err := s.store.OpenSecret("approval", a.Form)
	if err != nil {
		return err
	}
	return run(ctx, a, []byte(raw))
}

// approvalTokenCtx checks the token behind a stored request and puts it,
// with the HostZit link it belongs to, into the context - so a runner can
// ask which customers that console may touch, the same question
// apiServes answers during a call.
func (s *Server) approvalTokenCtx(ctx context.Context, a *store.Approval) (context.Context, error) {
	if a.APITokenID == "" {
		return ctx, nil // a request of the panel's own four eyes
	}
	t, err := s.store.APITokenByID(ctx, a.APITokenID)
	if err != nil {
		s.log.Warn("an approved request belongs to a token that is gone or expired",
			"approval", a.ID, "action", a.Action, "err", err)
		return ctx, errRightGone
	}
	if a.NeedScope != "" && !t.Has(a.NeedScope) {
		s.log.Warn("an approved request needs a right the token no longer has",
			"approval", a.ID, "action", a.Action, "scope", a.NeedScope)
		return ctx, errRightGone
	}
	ctx = context.WithValue(ctx, apiCtxKey{}, t)
	if l, err := s.store.HostZitLinkByToken(ctx, t.ID); err == nil {
		ctx = context.WithValue(ctx, apiLinkKey{}, l)
	}
	return ctx, nil
}

// ctxServes is apiServes without a request: whether the console behind an
// approved request may see this customer. A token with no HostZit link
// (the billing system's) sees everything, as it always did.
func (s *Server) ctxServes(ctx context.Context, customerID string) bool {
	l, _ := ctx.Value(apiLinkKey{}).(*store.HostZitLink)
	return s.store.LinkServes(ctx, l, customerID)
}

// apiApprovals answers what became of a stored request. A token sees only
// its own requests: the state of somebody else's change is none of its
// business.
func (s *Server) apiApprovalState(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		apiError(w, http.StatusNotFound, "not_found", "no such approval", "")
		return
	}
	a, err := s.store.ApprovalByID(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", "no such approval", "")
		return
	case err != nil:
		s.apiInternal(w, r, err)
		return
	}
	if a.APITokenID != apiToken(r).ID {
		apiError(w, http.StatusNotFound, "not_found", "no such approval", "")
		return
	}
	// result and the fields with it are 0.21. They are null while there is
	// nothing to say (still waiting, or rejected) and then move forward
	// only: running -> done or failed. Before this a console could read
	// "approved" for a change that failed a moment later and was put back
	// to "pending", which is what the FullZit routine asked to be rid of.
	out := map[string]any{"approval_id": a.ID, "status": a.Status, "action": a.Action, "target": a.Target,
		"requested_at": a.RequestedAt.UTC(), "decided_at": nil, "decided_by": nil,
		"result": nil, "result_message": nil, "result_folder": nil, "result_messages": nil, "result_at": nil}
	if a.DecidedAt != nil {
		out["decided_at"] = a.DecidedAt.UTC()
	}
	if a.DecidedBy != "" {
		out["decided_by"] = a.DecidedBy
	}
	if a.Result != "" {
		out["result"] = a.Result
		if a.ResultMessage != "" {
			out["result_message"] = a.ResultMessage
		}
		if a.ResultFolder != "" {
			out["result_folder"] = a.ResultFolder
		}
		if a.ResultMessages > 0 {
			out["result_messages"] = a.ResultMessages
		}
		if a.ResultAt != nil {
			out["result_at"] = a.ResultAt.UTC()
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- containment: switch a mailbox off, sign it out, switch it on

// apiMailboxDisable switches the sign-in of a mailbox off. The mail keeps
// arriving (the view mda_users still lists it) and nothing is deleted:
// this is isolating a compromised account, not ending it.
func (s *Server) apiMailboxDisable(w http.ResponseWriter, r *http.Request) {
	s.apiSetMailboxDisabled(w, r, true)
}

// apiMailboxEnable switches the sign-in back on. It works only on a token
// whose writes wait for an administrator: switching a mailbox on again is
// always a person's decision. On a token without that setting it answers
// 409 and points at the panel - also on a server with a single
// administrator, where four eyes cannot be turned on at all.
func (s *Server) apiMailboxEnable(w http.ResponseWriter, r *http.Request) {
	if !apiToken(r).Approvals {
		apiError(w, http.StatusConflict, "approval_required",
			"switching a mailbox on again is a person's decision: do it in the panel, or give this token the setting \"API changes need approval in EmailZit\"", "")
		return
	}
	s.apiSetMailboxDisabled(w, r, false)
}

func (s *Server) apiSetMailboxDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	key, done := s.apiNeedKey(w, r)
	if done {
		return
	}
	m := s.apiMailboxOf(w, r)
	if m == nil {
		return
	}
	action, word := apiActionMailboxEnable, "switched on"
	if disabled {
		action, word = apiActionMailboxDisable, "switched off"
	}
	// Only switching OFF may be exempt from the approval.
	if apiWaits(apiToken(r), disabled) {
		s.apiStoreApproval(w, r, key, action, "mailbox:"+m.Address,
			fmt.Sprintf("the sign-in of %s is %s", m.Address, word), map[string]any{"mailbox_id": m.ID})
		return
	}
	if err := s.setMailboxDisabled(r.Context(), m, disabled); err != nil {
		storeAPIError(w, err)
		return
	}
	s.auditFor(r, m.CustomerID, "api:"+apiToken(r).Name, "mailbox."+strings.TrimPrefix(action, "api.mailbox."),
		"mailbox:"+m.Address, "the sign-in of %s was %s over the API", m.Address, word)
	if disabled {
		s.noticeManyDisabled(r, m)
	}
	if fresh, err := s.store.MailboxByID(r.Context(), store.Staff, m.ID); err == nil {
		m = fresh
	}
	s.apiWriteAnswer(w, r, key, http.StatusOK, s.apiMailboxState(r.Context(), m))
}

// setMailboxDisabled is the change itself, shared by the call and the
// approved request. UpdateMailbox ends the open sessions when it disables
// a mailbox, so nothing else is needed for that.
func (s *Server) setMailboxDisabled(ctx context.Context, m *store.Mailbox, disabled bool) error {
	if m.Disabled == disabled {
		return nil // nothing to do; the answer says the state either way
	}
	if err := s.store.UpdateMailbox(ctx, store.Staff, m.ID, store.MailboxUpdate{
		DisplayName: m.DisplayName, QuotaMB: m.QuotaMB, Disabled: disabled,
		SendBlocked: m.SendBlocked, SendPerHour: m.SendPerHour, SendPerDay: m.SendPerDay, PackageID: m.PackageID,
	}); err != nil {
		return err
	}
	if disabled {
		// the sessions in the database are gone; the connection a client
		// is holding open is not, until Dovecot is told
		s.cutMailSessions(ctx, m.Address)
	}
	return nil
}

// signOutMailbox ends the sessions and webmail tokens of a mailbox, and its
// app passwords as well when revoke is set. It is shared by the call and
// the approved request, so both cut the open connections (finding N1).
func (s *Server) signOutMailbox(ctx context.Context, m *store.Mailbox, revoke bool) (sessions, apps int, err error) {
	sessions, err = s.store.SignOutMailbox(ctx, store.Staff, m.ID)
	if err != nil {
		return 0, 0, err
	}
	if revoke {
		if apps, err = s.store.DeleteAppPasswords(ctx, m.ID); err != nil {
			return sessions, 0, err
		}
	}
	// Signing out has to reach the connection a mail program is holding
	// open, or "every session ended" is not true of the one that matters.
	s.cutMailSessions(ctx, m.Address)
	return sessions, apps, nil
}

// apiMailboxSignOut ends every session and webmail token of a mailbox. The
// app passwords of mail programs are kept unless revoke_app_passwords is
// set: ending those silently stops the mail on somebody's phone, which is a
// different decision from signing a session out, so the caller says it.
func (s *Server) apiMailboxSignOut(w http.ResponseWriter, r *http.Request) {
	key, done := s.apiNeedKey(w, r)
	if done {
		return
	}
	m := s.apiMailboxOf(w, r)
	if m == nil {
		return
	}
	var in struct {
		Revoke bool `json:"revoke_app_passwords"`
	}
	if r.ContentLength > 0 && !decodeJSON(w, r, &in) {
		return
	}
	if apiWaits(apiToken(r), true) {
		what := "every session of " + m.Address + " is ended"
		if in.Revoke {
			what += ", and its app passwords are revoked"
		}
		s.apiStoreApproval(w, r, key, apiActionMailboxSignOut, "mailbox:"+m.Address,
			what, map[string]any{"mailbox_id": m.ID, "revoke_app_passwords": in.Revoke})
		return
	}
	n, apps, err := s.signOutMailbox(r.Context(), m, in.Revoke)
	if err != nil {
		storeAPIError(w, err)
		return
	}
	kept := "app passwords of mail programs were kept"
	if in.Revoke {
		kept = fmt.Sprintf("%d app password(s) revoked", apps)
	}
	s.auditFor(r, m.CustomerID, "api:"+apiToken(r).Name, "mailbox.sign-out", "mailbox:"+m.Address,
		"%d session(s) of %s were ended over the API, the open connections cut; %s", n, m.Address, kept)
	s.apiWriteAnswer(w, r, key, http.StatusOK, map[string]any{"mailbox_id": m.ID, "address": m.Address,
		"sessions_ended": n, "app_passwords_revoked": apps})
}

// noticeManyDisabled warns the administrators when a token switches off
// many mailboxes in a short time.
func (s *Server) noticeManyDisabled(r *http.Request, m *store.Mailbox) {
	t := apiToken(r)
	n, err := s.store.CountAudit(r.Context(), "mailbox.disable", "api:"+t.Name, s.now().Add(-time.Hour))
	if err != nil || n <= disableNoticeThreshold {
		return
	}
	s.notifyAdmins(r.Context(), "api-mass-disable", "Many mailboxes switched off over the API",
		fmt.Sprintf("The API token %q switched off %d mailboxes within an hour (the last one was %s). "+
			"If that was not meant to happen, revoke the token under Settings → API tokens.", t.Name, n, m.Address))
}

// ---- a new mailbox with a link by which its owner sets the password

func (s *Server) apiMailboxCreate(w http.ResponseWriter, r *http.Request) {
	key, done := s.apiNeedKey(w, r)
	if done {
		return
	}
	d := s.apiLoadDomain(w, r)
	if d == nil {
		return
	}
	var in struct {
		LocalPart   string `json:"local_part"`
		DisplayName string `json:"display_name"`
		QuotaMB     int    `json:"quota_mb"`
		Package     string `json:"package"`
		// SendLinkTo is where the one-time link for the first password
		// goes. There is no fall-back to the customer's contact address:
		// mail with a link that takes a mailbox over must go exactly
		// where the technician said.
		SendLinkTo string `json:"send_link_to"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	to := strings.TrimSpace(in.SendLinkTo)
	if to == "" {
		apiError(w, http.StatusBadRequest, "invalid",
			"send_link_to is required: the first password is set through a one-time link sent to that address", "send_link_to")
		return
	}
	if _, err := mail.ParseAddress(to); err != nil || len(to) > 320 {
		apiError(w, http.StatusBadRequest, "invalid", "send_link_to is not a valid address", "send_link_to")
		return
	}
	if apiWaits(apiToken(r), false) {
		s.apiStoreApproval(w, r, key, apiActionMailboxCreate, "domain:"+d.Name,
			fmt.Sprintf("the mailbox %s@%s is created and a set-password link is sent to %s", in.LocalPart, d.Name, to),
			map[string]any{"domain_id": d.ID, "local_part": in.LocalPart, "display_name": in.DisplayName,
				"quota_mb": in.QuotaMB, "package": in.Package, "send_link_to": to})
		return
	}
	m, link, err := s.createMailboxWithLink(r.Context(), d, in.LocalPart, in.DisplayName, in.QuotaMB, in.Package, to, "api:"+apiToken(r).Name)
	if err != nil {
		s.apiMailboxLinkError(w, err)
		return
	}
	s.auditFor(r, m.CustomerID, "api:"+apiToken(r).Name, "mailbox.create", "mailbox:"+m.Address,
		"created over the API; a set-password link was sent to %s and runs out %s", to, link.ExpiresAt.UTC().Format(time.RFC3339))
	out := s.apiMailboxState(r.Context(), m)
	out["sent_to"] = to
	out["expires_at"] = link.ExpiresAt.UTC()
	s.apiWriteAnswer(w, r, key, http.StatusCreated, out)
}

func (s *Server) apiMailboxLinkError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrTooSoon):
		apiError(w, http.StatusTooManyRequests, "rate_limited",
			"a set-password link for this mailbox was sent less than an hour ago", "")
	case errors.Is(err, errMailNotSent):
		apiError(w, http.StatusBadGateway, "mail_failed", err.Error(), "send_link_to")
	default:
		storeAPIError(w, err)
	}
}

// errMailNotSent: the mailbox exists but the link could not be sent.
var errMailNotSent = errors.New("the mailbox was created, but the set-password link could not be sent; send a new link from the panel")

// createMailboxWithLink makes the mailbox with a random password nobody is
// told and sends the one-time link that sets the first password.
func (s *Server) createMailboxWithLink(ctx context.Context, d *store.Domain, local, name string, quotaMB int, pkg, to, by string) (*store.Mailbox, *store.PasswordLink, error) {
	n := store.NewMailbox{DomainID: d.ID, LocalPart: local, DisplayName: name, QuotaMB: quotaMB,
		Password: store.NewAppPassword() + "-" + store.NewAppPassword()}
	if pkg != "" {
		p, err := s.store.PackageBySlug(ctx, pkg)
		if err != nil {
			return nil, nil, errors.New("unknown plan")
		}
		n.PackageID = p.ID
	}
	// Mail of an address of this name deleted earlier is moved aside while
	// there is still no row for it (helperorder.go, finding N2).
	s.clearLeftoverMail(ctx, d.CustomerID, d.Name, strings.ToLower(strings.TrimSpace(local)))
	m, err := s.store.CreateMailbox(ctx, store.Staff, n)
	if err != nil {
		return nil, nil, err
	}
	// The spam scripts of the new mailbox, as the panel writes them. A
	// refusal is told to the administrators (helperorder.go); the mailbox
	// itself is made, so the call does not fail on it.
	_ = s.syncSpam(ctx, m.CustomerID, m.Address)
	secret, link, err := s.store.CreatePasswordLink(ctx, m.ID, to, by)
	if err != nil {
		return nil, nil, err
	}
	if err := s.sendPasswordLink(ctx, m, to, secret, link.ExpiresAt); err != nil {
		s.log.Error("sending the set-password link", "mailbox", m.Address, "to", to, "err", err)
		// The link is useless if nobody got it: it goes, so the address is
		// not left with a link somewhere in a failed queue.
		_ = s.store.DropPasswordLinks(ctx, m.ID)
		return nil, nil, errMailNotSent
	}
	return m, link, nil
}

// ---- forwarding, auto-reply, delegation

// apiMailboxForward sets what a mailbox forwards. Forwarding IS an alias
// on the mailbox's own address, so keep_copy means the mailbox itself is
// one of the destinations - the same shape the panel writes.
func (s *Server) apiMailboxForward(w http.ResponseWriter, r *http.Request) {
	key, done := s.apiNeedKey(w, r)
	if done {
		return
	}
	m := s.apiMailboxOf(w, r)
	if m == nil {
		return
	}
	var in struct {
		To       []string `json:"to"`
		KeepCopy bool     `json:"keep_copy"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if apiWaits(apiToken(r), false) {
		s.apiStoreApproval(w, r, key, apiActionMailboxForward, "mailbox:"+m.Address,
			fmt.Sprintf("%s forwards to %s (keep a copy: %v)", m.Address, strings.Join(in.To, ", "), in.KeepCopy),
			map[string]any{"mailbox_id": m.ID, "to": in.To, "keep_copy": in.KeepCopy})
		return
	}
	dest, err := s.setMailboxForward(r.Context(), m, in.To, in.KeepCopy)
	if err != nil {
		storeAPIError(w, err)
		return
	}
	s.auditFor(r, m.CustomerID, "api:"+apiToken(r).Name, "mailbox.forward", "mailbox:"+m.Address,
		"forwarding of %s over the API: %s", m.Address, strings.Join(dest, ", "))
	s.apiWriteAnswer(w, r, key, http.StatusOK, map[string]any{"mailbox_id": m.ID, "address": m.Address, "forward_to": dest})
}

// setMailboxForward writes the forwarding alias (or removes it when the
// list is empty).
func (s *Server) setMailboxForward(ctx context.Context, m *store.Mailbox, to []string, keepCopy bool) ([]string, error) {
	var dest []string
	for _, a := range to {
		if a = strings.TrimSpace(a); a != "" {
			dest = append(dest, a)
		}
	}
	existing, err := s.store.AliasByAddress(ctx, store.Staff, m.Address)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if len(dest) == 0 {
		// No forwarding: the alias on the mailbox's own address goes, and
		// the mailbox is delivered to as usual again.
		if existing != nil {
			if err := s.store.DeleteAlias(ctx, store.Staff, existing.ID); err != nil {
				return nil, err
			}
		}
		return []string{}, nil
	}
	if keepCopy {
		dest = append(dest, m.Address)
	}
	if existing != nil {
		if err := s.store.UpdateAlias(ctx, store.Staff, existing.ID, dest, existing.SendAs); err != nil {
			return nil, err
		}
		return dest, nil
	}
	if _, err := s.store.CreateAlias(ctx, store.Staff, m.DomainID, m.LocalPart, dest, false); err != nil {
		return nil, err
	}
	return dest, nil
}

// apiMailboxAutoReply sets the mailbox's automatic reply (holiday notice).
func (s *Server) apiMailboxAutoReply(w http.ResponseWriter, r *http.Request) {
	key, done := s.apiNeedKey(w, r)
	if done {
		return
	}
	m := s.apiMailboxOf(w, r)
	if m == nil {
		return
	}
	var in struct {
		On      *bool  `json:"on"`
		Subject string `json:"subject"`
		Body    string `json:"body"`
		From    string `json:"from"`
		Until   string `json:"until"`
		Days    int    `json:"days"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	on := true
	if in.On != nil {
		on = *in.On
	}
	if apiWaits(apiToken(r), false) {
		s.apiStoreApproval(w, r, key, apiActionMailboxReply, "mailbox:"+m.Address,
			fmt.Sprintf("the auto-reply of %s is switched %s", m.Address, onOff(on)),
			map[string]any{"mailbox_id": m.ID, "on": on, "subject": in.Subject, "body": in.Body,
				"from": in.From, "until": in.Until, "days": in.Days})
		return
	}
	ar := sieve.AutoReply{On: on, Subject: in.Subject, Body: in.Body, From: in.From, Until: in.Until, Days: in.Days}
	if err := s.setMailboxAutoReply(r.Context(), m, ar); err != nil {
		storeAPIError(w, err)
		return
	}
	s.auditFor(r, m.CustomerID, "api:"+apiToken(r).Name, "mailbox.auto-reply", "mailbox:"+m.Address,
		"the auto-reply of %s was switched %s over the API", m.Address, onOff(on))
	s.apiWriteAnswer(w, r, key, http.StatusOK, map[string]any{"mailbox_id": m.ID, "address": m.Address, "auto_reply": on})
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// setMailboxAutoReply stores the auto-reply and installs the Sieve script
// on the mail server. The script is installed with a short-lived webmail
// token of the mailbox, which Dovecot accepts from this server only; the
// token is removed again at once, so nothing is left that could sign in.
func (s *Server) setMailboxAutoReply(ctx context.Context, m *store.Mailbox, ar sieve.AutoReply) error {
	var st sieve.Settings
	if raw, err := s.store.MailboxSieve(ctx, m.ID); err == nil && len(raw) > 0 {
		// the filters the user made stay as they are
		_ = json.Unmarshal(raw, &st)
	}
	st.AutoReply = ar
	if err := st.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := s.store.SetMailboxSieve(ctx, m.ID, raw); err != nil {
		return err
	}
	return s.syncSieve(ctx, m.CustomerID, m.Address)
}

// apiMailboxDelegate gives another mailbox of the SAME customer access to
// a folder of this one (the shared folders of 0.12). Read rights by
// default: a delegate reads the mail, it does not become the mailbox.
func (s *Server) apiMailboxDelegate(w http.ResponseWriter, r *http.Request) {
	key, done := s.apiNeedKey(w, r)
	if done {
		return
	}
	m := s.apiMailboxOf(w, r)
	if m == nil {
		return
	}
	var in struct {
		ToMailbox string `json:"to_mailbox"`
		Folder    string `json:"folder"`
		Rights    string `json:"rights"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	folder := strings.TrimSpace(in.Folder)
	if folder == "" {
		folder = "INBOX"
	}
	rights := strings.TrimSpace(in.Rights)
	if rights == "" {
		rights = store.ShareRead
	}
	if apiWaits(apiToken(r), false) {
		s.apiStoreApproval(w, r, key, apiActionMailboxDelegate, "mailbox:"+m.Address,
			fmt.Sprintf("%s may read %s of %s", in.ToMailbox, folder, m.Address),
			map[string]any{"mailbox_id": m.ID, "to_mailbox": in.ToMailbox, "folder": folder, "rights": rights})
		return
	}
	with, err := s.delegateMailbox(r.Context(), m, in.ToMailbox, folder, rights)
	if err != nil {
		storeAPIError(w, err)
		return
	}
	s.auditFor(r, m.CustomerID, "api:"+apiToken(r).Name, "mailbox.delegate", "mailbox:"+m.Address,
		"%s may %s the folder %s of %s (over the API)", with.Address, rights, folder, m.Address)
	s.apiWriteAnswer(w, r, key, http.StatusOK, map[string]any{"mailbox_id": m.ID, "address": m.Address,
		"to_mailbox": with.Address, "folder": folder, "rights": rights})
}

// delegateMailbox shares a folder with another mailbox of the same
// customer. AddShare checks that itself; the address is looked up first so
// a console may name a mailbox by address as well as by id.
func (s *Server) delegateMailbox(ctx context.Context, m *store.Mailbox, to, folder, rights string) (*store.Mailbox, error) {
	to = strings.TrimSpace(to)
	if to == "" {
		return nil, errors.New("to_mailbox is required")
	}
	var with *store.Mailbox
	var err error
	if store.ValidID(to) {
		with, err = s.store.MailboxByID(ctx, store.Staff, to)
	} else {
		with, err = s.store.MailboxByAddress(ctx, strings.ToLower(to))
	}
	if err != nil {
		return nil, err
	}
	if with.CustomerID != m.CustomerID {
		return nil, errors.New("a delegate must be a mailbox of the same customer")
	}
	if _, _, err := s.store.AddShare(ctx, store.Staff, m.ID, with.ID, folder, rights); err != nil {
		return nil, err
	}
	return with, nil
}

// ---- the audit log over the API

// apiAuditList answers the audit entries, newest first, in cursor pages.
// customer= narrows to one customer; the guide says that entries written
// before 0.16 carry no customer and are matched by their text instead.
func (s *Server) apiAuditList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AuditFilter{Query: q.Get("q"), Limit: apiPageLimit(r), CustomerID: strings.TrimSpace(q.Get("customer"))}
	if f.CustomerID != "" && !store.ValidID(f.CustomerID) {
		apiError(w, http.StatusBadRequest, "invalid", "customer is not an id of this server", "customer")
		return
	}
	if cur := q.Get("cursor"); cur != "" {
		before, err := strconv.ParseInt(cur, 10, 64)
		if err != nil || before <= 0 {
			apiError(w, http.StatusBadRequest, "invalid", "the cursor is not one of ours", "cursor")
			return
		}
		f.Before = before
	}
	list, err := s.store.AuditEntries(r.Context(), f)
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	out := []map[string]any{}
	for _, e := range list {
		actor, kind := e.Username, "panel"
		if name, ok := strings.CutPrefix(actor, "api:"); ok {
			actor, kind = name, "api-token"
		} else if actor == "-" {
			kind = "server"
		}
		item := map[string]any{"id": e.ID, "at": e.At.UTC(), "actor": actor, "actor_kind": kind,
			"action": e.Action, "object": e.Target, "message": e.Detail}
		if e.CustomerID != "" {
			item["customer_id"] = e.CustomerID
		}
		out = append(out, item)
	}
	res := map[string]any{"items": out}
	if len(out) == f.Limit && len(out) > 0 {
		res["next_cursor"] = strconv.FormatInt(list[len(list)-1].ID, 10)
	}
	writeJSON(w, http.StatusOK, res)
}

// ---- shared bits

// apiMailboxState is the answer of every mailbox write: what the mailbox
// looks like now. No password, app password or second factor is ever part
// of it.
func (s *Server) apiMailboxState(ctx context.Context, m *store.Mailbox) map[string]any {
	status := "active"
	if m == nil {
		return map[string]any{}
	}
	if m.Disabled {
		status = "disabled"
	}
	out := map[string]any{"id": m.ID, "address": m.Address, "name": m.DisplayName, "status": status,
		"quota_bytes": int64(m.QuotaMB) << 20, "used_bytes": m.UsedBytes, "customer_id": m.CustomerID,
		"domain_id": m.DomainID}
	if m.PackageName != "" {
		out["package"] = m.PackageName
	}
	return out
}

// registerAPIApprovals says what runs when an administrator approves an
// API write. Every runner reads the stored body and does exactly what the
// call would have done; nothing is retried blindly, and an object that is
// gone by then answers with an error the approval page shows.
func (s *Server) registerAPIApprovals() {
	mailboxOf := func(ctx context.Context, body []byte) (*store.Mailbox, map[string]any, error) {
		var in map[string]any
		if err := json.Unmarshal(body, &in); err != nil {
			return nil, nil, err
		}
		id, _ := in["mailbox_id"].(string)
		m, err := s.store.MailboxByID(ctx, store.Staff, id)
		if err != nil {
			return nil, in, err
		}
		// Read with the staff scope, because the stored id was already
		// checked when the call came in - but the link may have changed
		// in the meantime, so ask again whether this console still serves
		// that customer (the second half of R6/R7).
		if !s.ctxServes(ctx, m.CustomerID) {
			return nil, in, errRightGone
		}
		return m, in, nil
	}
	s.registerAPIApproval(apiActionMailboxDisable, func(ctx context.Context, a *store.Approval, body []byte) error {
		m, _, err := mailboxOf(ctx, body)
		if err != nil {
			return err
		}
		return s.setMailboxDisabled(ctx, m, true)
	})
	s.registerAPIApproval(apiActionMailboxEnable, func(ctx context.Context, a *store.Approval, body []byte) error {
		m, _, err := mailboxOf(ctx, body)
		if err != nil {
			return err
		}
		return s.setMailboxDisabled(ctx, m, false)
	})
	s.registerAPIApproval(apiActionMailboxSignOut, func(ctx context.Context, a *store.Approval, body []byte) error {
		m, in, err := mailboxOf(ctx, body)
		if err != nil {
			return err
		}
		revoke, _ := in["revoke_app_passwords"].(bool)
		_, _, err = s.signOutMailbox(ctx, m, revoke)
		return err
	})
	s.registerAPIApproval(apiActionMailboxForward, func(ctx context.Context, a *store.Approval, body []byte) error {
		m, in, err := mailboxOf(ctx, body)
		if err != nil {
			return err
		}
		var to []string
		for _, x := range anyList(in["to"]) {
			if sx, ok := x.(string); ok {
				to = append(to, sx)
			}
		}
		keep, _ := in["keep_copy"].(bool)
		_, err = s.setMailboxForward(ctx, m, to, keep)
		return err
	})
	s.registerAPIApproval(apiActionMailboxReply, func(ctx context.Context, a *store.Approval, body []byte) error {
		m, in, err := mailboxOf(ctx, body)
		if err != nil {
			return err
		}
		on, _ := in["on"].(bool)
		days, _ := in["days"].(float64)
		ar := sieve.AutoReply{On: on, Subject: str(in["subject"]), Body: str(in["body"]),
			From: str(in["from"]), Until: str(in["until"]), Days: int(days)}
		return s.setMailboxAutoReply(ctx, m, ar)
	})
	s.registerAPIApproval(apiActionMailboxDelegate, func(ctx context.Context, a *store.Approval, body []byte) error {
		m, in, err := mailboxOf(ctx, body)
		if err != nil {
			return err
		}
		_, err = s.delegateMailbox(ctx, m, str(in["to_mailbox"]), str(in["folder"]), str(in["rights"]))
		return err
	})
	s.registerAPIApproval(apiActionMailboxLink, func(ctx context.Context, a *store.Approval, body []byte) error {
		var in struct {
			MailboxID  string `json:"mailbox_id"`
			SendLinkTo string `json:"send_link_to"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			return err
		}
		m, err := s.store.MailboxByID(ctx, store.Staff, in.MailboxID)
		if err != nil {
			return err
		}
		_, err = s.sendNewPasswordLink(ctx, m, in.SendLinkTo, "approval")
		return err
	})
	s.registerAPIApproval(apiActionMailboxCreate, func(ctx context.Context, a *store.Approval, body []byte) error {
		var in map[string]any
		if err := json.Unmarshal(body, &in); err != nil {
			return err
		}
		d, err := s.store.DomainByID(ctx, store.Staff, str(in["domain_id"]))
		if err != nil {
			return err
		}
		quota, _ := in["quota_mb"].(float64)
		_, _, err = s.createMailboxWithLink(ctx, d, str(in["local_part"]), str(in["display_name"]),
			int(quota), str(in["package"]), str(in["send_link_to"]), "approval:"+strconv.FormatInt(a.ID, 10))
		return err
	})
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func anyList(v any) []any {
	l, _ := v.([]any)
	return l
}

// cutMailSessions ends the IMAP and POP3 connections a mailbox is holding
// RIGHT NOW. Everything else (disabling, a new password, a revoked app
// password, a suspended customer) only stops the next sign-in, so without
// this somebody already connected keeps reading new mail for as long as
// the client leaves the connection open.
//
// It is best effort by design: the change in the database has already
// happened and must not be rolled back because Dovecot could not be
// reached. A failure is a warning in the log, not a failed call.
func (s *Server) cutMailSessions(ctx context.Context, address string) {
	if s.Mail == nil || address == "" {
		return
	}
	if err := s.Mail.Kick(ctx, address); err != nil {
		s.log.Warn("the open mail connections could not be cut", "mailbox", address, "err", err)
	}
}

// cutCustomerSessions cuts the open mail connections of every mailbox of
// a customer. Suspending a customer stops the next sign-in for all of
// them at once (the views leave a suspended customer out), so the
// connections already open are the only way its mail keeps flowing.
func (s *Server) cutCustomerSessions(ctx context.Context, customerID string) {
	if s.Mail == nil {
		return
	}
	boxes, err := s.store.Mailboxes(ctx, store.Staff, store.MailboxFilter{CustomerID: customerID, Limit: store.All})
	if err != nil {
		s.log.Warn("the mailboxes of the customer could not be read to cut their connections", "customer", customerID, "err", err)
		return
	}
	for _, m := range boxes {
		s.cutMailSessions(ctx, m.Address)
	}
}

// apiMailboxPasswordLink sends a NEW one-time set-password link for a
// mailbox that exists. Until 0.17 a link could only ever be made by the
// call that creates a mailbox, so a send that failed, or an address a
// technician mistyped, left nobody - not the API, not staff in the panel -
// able to send another one, and the error message pointed at a panel that
// could not do it either.
func (s *Server) apiMailboxPasswordLink(w http.ResponseWriter, r *http.Request) {
	key, done := s.apiNeedKey(w, r)
	if done {
		return
	}
	m := s.apiMailboxOf(w, r)
	if m == nil {
		return
	}
	var in struct {
		SendLinkTo string `json:"send_link_to"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	to := strings.TrimSpace(in.SendLinkTo)
	if to == "" {
		apiError(w, http.StatusBadRequest, "invalid",
			"send_link_to is required: a link that takes a mailbox over goes exactly where it is said to", "send_link_to")
		return
	}
	if _, err := mail.ParseAddress(to); err != nil || len(to) > 320 {
		apiError(w, http.StatusBadRequest, "invalid", "send_link_to is not a valid address", "send_link_to")
		return
	}
	if apiWaits(apiToken(r), false) {
		s.apiStoreApproval(w, r, key, apiActionMailboxLink, "mailbox:"+m.Address,
			fmt.Sprintf("a set-password link for %s is sent to %s", m.Address, to),
			map[string]any{"mailbox_id": m.ID, "send_link_to": to})
		return
	}
	link, err := s.sendNewPasswordLink(r.Context(), m, to, "api:"+apiToken(r).Name)
	if err != nil {
		s.apiMailboxLinkError(w, err)
		return
	}
	s.auditFor(r, m.CustomerID, "api:"+apiToken(r).Name, "mailbox.password-link", "mailbox:"+m.Address,
		"a set-password link was sent to %s over the API and runs out %s", to, link.ExpiresAt.UTC().Format(time.RFC3339))
	s.apiWriteAnswer(w, r, key, http.StatusOK, map[string]any{
		"mailbox_id": m.ID, "address": m.Address, "sent_to": to, "expires_at": link.ExpiresAt.UTC(),
	})
}

// sendNewPasswordLink makes a link for a mailbox that exists and sends it.
// Any link made earlier stops working, the way setting a password another
// way already ends them.
func (s *Server) sendNewPasswordLink(ctx context.Context, m *store.Mailbox, to, by string) (*store.PasswordLink, error) {
	secret, link, err := s.store.CreatePasswordLink(ctx, m.ID, to, by)
	if err != nil {
		return nil, err
	}
	if err := s.sendPasswordLink(ctx, m, to, secret, link.ExpiresAt); err != nil {
		s.log.Error("sending the set-password link", "mailbox", m.Address, "to", to, "err", err)
		_ = s.store.DropPasswordLinks(ctx, m.ID)
		return nil, errMailNotSent
	}
	return link, nil
}

// startAPIApproval carries out an approved API request apart from the
// page that approved it, and writes down what came of it.
//
// Apart, because the work can take minutes (a restore reads a whole
// customer's mail off the backup target) and because the administrator's
// browser must not be able to end it by going away. The state only ever
// moves forward - 'running' to 'done' or 'failed' - so a console that
// reads an answer once never has to ask whether it still holds.
func (s *Server) startAPIApproval(a *store.Approval, by string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), mailhelper.ExportTimeout)
		defer cancel()
		result, msg := store.ResultDone, ""
		if err := s.runAPIApproval(ctx, a); err != nil {
			result, msg = store.ResultFailed, s.approvalResultText(err)
			s.log.Error("an approved API request could not be carried out",
				"approval", a.ID, "action", a.Action, "target", a.Target, "err", err)
			_ = s.store.Audit(ctx, by, "local", "approval.failed", fmt.Sprintf("approval:%d", a.ID),
				fmt.Sprintf("%s %s could not be run: %s", a.Action, a.Target, err.Error()))
		}
		if err := s.store.FinishApproval(ctx, a.ID, result, msg, a.ResultFolder, a.ResultMessages); err != nil {
			s.log.Error("what came of an approved request could not be written down",
				"approval", a.ID, "result", result, "err", err)
		}
	}()
}

// approvalResultText is the sentence a console reads when its request
// failed. A sentence meant for a person (uiMsg) is passed on, because
// that is what it is for; anything else becomes one line and stays in the
// log - an approval can touch the backup target over SSH, and its host
// name, paths and key fingerprints are nobody's business.
func (s *Server) approvalResultText(err error) string {
	var say uiMsg
	if errors.As(err, &say) {
		return say.Error()
	}
	return "the change could not be carried out; an administrator of this EmailZit can see why in the log"
}

// FailStaleApprovals ends a request that was still being carried out when
// the server stopped. Nothing can be running at start-up: the job died
// with the process. Without it a console would poll "running" for ever
// (FullZit's condition, 2026-12-30). The sentence says what it cannot
// know - whether anything was written - rather than claiming nothing was.
func (s *Server) FailStaleApprovals(ctx context.Context) {
	n, err := s.store.FailStaleApprovals(ctx,
		"interrupted when the server stopped; part of the change may have been made")
	switch {
	case err != nil:
		s.log.Error("the interrupted approvals could not be ended", "err", err)
	case n > 0:
		s.log.Warn("approved requests were still being carried out when the server stopped; "+
			"they are marked as failed", "count", n)
	}
}
