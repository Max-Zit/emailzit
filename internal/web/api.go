package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
	"github.com/max-zit/emailzit/internal/store"
)

// The REST API for billing systems (the MaxZit portal) and HostZit, with
// the conventions agreed with HostZit: /api/v1, JSON with snake_case,
// Bearer tokens with scopes, errors {"error":{"code","message","field"}},
// cursor pages, Idempotency-Key on creates, ids as UUID or ext:<external_id>.

type apiCtxKey struct{}

type apiLinkKey struct{}

// apiScopeKey carries the right the current route needed.
type apiScopeKey struct{}

func apiToken(r *http.Request) *store.APIToken {
	t, _ := r.Context().Value(apiCtxKey{}).(*store.APIToken)
	return t
}

// apiNeedScope is the right this route needed, so that a request stored
// to wait for an administrator can be checked against the token again
// when it is carried out, minutes or hours later.
func apiNeedScope(r *http.Request) string {
	sc, _ := r.Context().Value(apiScopeKey{}).(string)
	return sc
}

// apiLink is the HostZit link the token of this call belongs to, or nil
// for every other token (the billing system's). An "assigned" link only
// ever sees its own customers (INTEGRATION.md E13).
func (s *Server) apiLink(r *http.Request) *store.HostZitLink {
	l, _ := r.Context().Value(apiLinkKey{}).(*store.HostZitLink)
	return l
}

// apiServes reports whether the token of this call may see a customer.
func (s *Server) apiServes(r *http.Request, customerID string) bool {
	return s.store.LinkServes(r.Context(), s.apiLink(r), customerID)
}

// apiError writes an error answer.
func apiError(w http.ResponseWriter, status int, code, msg, field string) {
	e := map[string]string{"code": code, "message": msg}
	if field != "" {
		e["field"] = field
	}
	writeJSON(w, status, map[string]any{"error": e})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// apiRate limits each token to 600 calls a minute (and the address
// buckets of the sign-in pages to their own numbers). Keys nothing was
// counted for in the last minute are forgotten once a minute, so a flood
// from many addresses cannot grow the map without end.
type apiRate struct {
	mu    sync.Mutex
	hits  map[string][]time.Time
	swept time.Time
}

// trustedFailsPerMinute is what a trusted API client may get wrong per
// minute. It is not counted toward the block of the address, so this is
// the only thing that stands between a stale console and an endless row
// of tries.
const trustedFailsPerMinute = 30

func (a *apiRate) allow(id string, now time.Time) bool {
	return a.allowN(id, now, 600)
}

func (a *apiRate) allowN(id string, now time.Time, max int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hits == nil {
		a.hits = map[string][]time.Time{}
	}
	if len(a.hits) > 256 && now.Sub(a.swept) > time.Minute {
		a.swept = now
		for k, v := range a.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > time.Minute {
				delete(a.hits, k)
			}
		}
	}
	l := prune(a.hits[id], now.Add(-time.Minute))
	if len(l) >= max {
		a.hits[id] = l
		return false
	}
	a.hits[id] = append(l, now)
	return true
}

func (s *Server) apiHandler() http.Handler {
	mux := http.NewServeMux()
	s.apiRoutes = nil
	add := func(pattern, scope string, alsoRead bool, h http.HandlerFunc) {
		s.apiRoutes = append(s.apiRoutes, routeInfo{pattern: pattern, who: scope, alsoRead: alsoRead})
		mux.Handle(pattern, s.apiAuth(scope, alsoRead, s.apiApprovalGate(pattern, h)))
	}
	// need: only the named scope opens the call.
	need := func(pattern, scope string, h http.HandlerFunc) { add(pattern, scope, false, h) }
	// read: the read-only scope opens it as well. Only state is read this
	// way - never a change, and never a customer's exported mail.
	read := func(pattern, scope string, h http.HandlerFunc) { add(pattern, scope, true, h) }
	// alsoNeed: a second scope opens the call as well. Used where a narrow
	// scope was carved out of a wide one (customers:suspend out of
	// customers:write), so a token that exists keeps working.
	alsoNeed := func(pattern, scope, other string, h http.HandlerFunc) {
		s.apiRoutes = append(s.apiRoutes, routeInfo{pattern: pattern, who: scope, also: other})
		mux.Handle(pattern, s.apiAuthAny(s.apiApprovalGate(pattern, h), scope, other))
	}
	// anyToken: every valid token opens the call, whatever its
	// permissions. Only for a call that answers about the token's own
	// requests and shows nothing of anybody else.
	anyToken := func(pattern string, h http.HandlerFunc) {
		s.apiRoutes = append(s.apiRoutes, routeInfo{pattern: pattern, who: anyScope})
		mux.Handle(pattern, s.apiAuth(anyScope, false, s.apiApprovalGate(pattern, h)))
	}
	mux.HandleFunc("GET /api/v1/zit/info", s.apiInfo)
	read("GET /api/v1/packages", store.ScopeCustomersRead, s.apiPackages)
	read("GET /api/v1/customers", store.ScopeCustomersRead, s.apiCustomers)
	need("POST /api/v1/customers", store.ScopeCustomersWrite, s.apiCustomerCreate)
	read("GET /api/v1/customers/{id}", store.ScopeCustomersRead, s.apiCustomer)
	need("PATCH /api/v1/customers/{id}", store.ScopeCustomersWrite, s.apiCustomerUpdate)
	// Suspend and unsuspend are also opened by the narrow scope
	// customers:suspend, which a connected console gets instead of the
	// wide customers:write (that one also creates, terminates, exports
	// and imports - a whole role).
	alsoNeed("POST /api/v1/customers/{id}/suspend", store.ScopeCustomersWrite, store.ScopeCustomersSuspend, s.apiCustomerStatus(store.CustomerSuspended))
	alsoNeed("POST /api/v1/customers/{id}/unsuspend", store.ScopeCustomersWrite, store.ScopeCustomersSuspend, s.apiCustomerStatus(store.CustomerActive))
	need("POST /api/v1/customers/{id}/terminate", store.ScopeCustomersWrite, s.apiCustomerStatus(store.CustomerTerminated))
	need("PUT /api/v1/customers/{id}/package", store.ScopeCustomersWrite, s.apiCustomerPackage)
	need("PUT /api/v1/customers/{id}/mailbox-packages", store.ScopeCustomersWrite, s.apiCustomerMailboxPackages)
	read("GET /api/v1/customers/{id}/usage", store.ScopeUsage, s.apiCustomerUsage)
	need("PUT /api/v1/customers/{id}/web-uids", store.ScopeCustomersWrite, s.apiWebUIDs)
	need("POST /api/v1/customers/{id}/export", store.ScopeCustomersWrite, s.apiExport)
	need("POST /api/v1/customers/{id}/import", store.ScopeCustomersWrite, s.apiImport)
	read("GET /api/v1/customers/{id}/exports", store.ScopeCustomersRead, s.apiExports)
	need("GET /api/v1/customers/{id}/exports/{name}", store.ScopeCustomersWrite, s.apiExportDownload)
	read("GET /api/v1/jobs/{id}", store.ScopeCustomersRead, s.apiJob)
	read("GET /api/v1/server/status", store.ScopeCustomersRead, s.apiServerStatus)
	read("GET /api/v1/customers/{id}/domains", store.ScopeCustomersRead, s.apiCustomerDomains)
	read("GET /api/v1/domains/{id}/mailboxes", store.ScopeCustomersRead, s.apiDomainMailboxes)
	read("GET /api/v1/domains/{id}/aliases", store.ScopeCustomersRead, s.apiDomainAliases)
	need("POST /api/v1/customers/{id}/sso", store.ScopeSSO, s.apiCustomerSSO)
	// Managing mailboxes (0.16). Nothing here is open to the read scope,
	// and every one of them refuses a write without an Idempotency-Key.
	need("POST /api/v1/domains/{id}/mailboxes", store.ScopeMailboxesWrite, s.apiMailboxCreate)
	need("POST /api/v1/mailboxes/{id}/password-link", store.ScopeMailboxesWrite, s.apiMailboxPasswordLink)
	need("PUT /api/v1/mailboxes/{id}/forward", store.ScopeMailboxesOffboard, s.apiMailboxForward)
	need("PUT /api/v1/mailboxes/{id}/auto_reply", store.ScopeMailboxesOffboard, s.apiMailboxAutoReply)
	need("POST /api/v1/mailboxes/{id}/delegate", store.ScopeMailboxesOffboard, s.apiMailboxDelegate)
	need("POST /api/v1/mailboxes/{id}/disable", store.ScopeMailboxesOffboard, s.apiMailboxDisable)
	need("POST /api/v1/mailboxes/{id}/enable", store.ScopeMailboxesOffboard, s.apiMailboxEnable)
	need("POST /api/v1/mailboxes/{id}/sessions/revoke", store.ScopeMailboxesOffboard, s.apiMailboxSignOut)
	// Bringing mail back (0.20): a right of its own, off by default. The
	// listing is here too, because the folder names it returns are the
	// same thing seen from the other side.
	need("GET /api/v1/mailboxes/{id}/backups", store.ScopeMailboxesRestore, s.apiMailboxBackups)
	need("POST /api/v1/mailboxes/{id}/restore", store.ScopeMailboxesRestore, s.apiMailboxRestore)
	// What became of a write that is waiting for an administrator. Any
	// valid token may ask about ITS OWN requests and sees nothing else, so
	// a console does not need a second permission to learn what happened
	// to the call it made.
	anyToken("GET /api/v1/approvals/{id}", s.apiApprovalState)
	// The audit is NOT part of the plain read scope: it shows who did
	// what, with the names of administrators and customers, so it has a
	// permission of its own that an administrator ticks on purpose.
	need("GET /api/v1/audit", store.ScopeAuditRead, s.apiAuditList)
	// CONNECT v1: a central console is connected with one click. The first
	// two calls carry no token at all (the code of the connection is the
	// proof), the third the console's own read token.
	mux.HandleFunc("GET /api/v1/connect", s.apiConnectVersion)
	mux.HandleFunc("POST /api/v1/connect/token", s.apiConnectToken)
	anyToken("DELETE /api/v1/connect", s.apiConnectDelete)
	// pairing: step 1 carries the pairing code instead of a token, the
	// other two the token of the paired HostZit
	mux.HandleFunc("POST /api/v1/link/hostzit", s.handleLinkHostZit)
	need("PUT /api/v1/link/hostzit/dns-token", store.ScopeCustomersWrite, s.handleLinkDNSToken)
	need("DELETE /api/v1/link/hostzit", store.ScopeCustomersWrite, s.handleLinkDelete)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		apiError(w, http.StatusNotFound, "not_found", "unknown API path", "")
	})
	return mux
}

// apiTokenOf checks the token of a call: the block of the address, the
// token itself, its address list and its rate. It writes the answer and
// returns false when the call may not go on.
//
// A wrong or run-out token from a "trusted API client" (Settings →
// Sign-in and security) is NOT counted toward the block of the address: a
// console whose token was revoked or has expired must not be able to lock
// the administrators out of their own panel. Those addresses are held back
// by a small rate limit of their own instead, and the sign-in of the panel
// is guarded for them exactly as for everybody else.
func (s *Server) apiTokenOf(w http.ResponseWriter, r *http.Request) (*store.APIToken, bool) {
	ip := clientIP(r)
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	tok = strings.TrimSpace(tok)
	if !ok || tok == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="EmailZit API"`)
		apiError(w, http.StatusUnauthorized, "unauthorized", "an API token is required", "")
		return nil, false
	}
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
		apiError(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts from this address", "")
		return nil, false
	}
	t, err := s.store.APITokenBySecret(r.Context(), tok, ip)
	if err != nil {
		reason, msg := "invalid_token", "the API token is not valid"
		if errors.Is(err, store.ErrExpired) {
			reason, msg = "expired_token", "the API token has expired"
		}
		if s.trustedAPIClient(r.Context(), ip) {
			if !s.apiRate.allowN("trusted:"+ip, s.now(), trustedFailsPerMinute) {
				w.Header().Set("Retry-After", "60")
				apiError(w, http.StatusTooManyRequests, "rate_limited", "too many calls; try again in a minute", "")
				return nil, false
			}
		} else {
			s.guard.fail(r.Context(), ip, "", "API token")
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="`+reason+`"`)
		apiError(w, http.StatusUnauthorized, "unauthorized", msg, "")
		return nil, false
	}
	if !t.AllowsIP(ip) {
		apiError(w, http.StatusForbidden, "forbidden", "the token may not be used from this address", "")
		return nil, false
	}
	if !s.apiRate.allow(t.ID, s.now()) {
		w.Header().Set("Retry-After", "60")
		apiError(w, http.StatusTooManyRequests, "rate_limited", "too many calls; try again in a minute", "")
		return nil, false
	}
	return t, true
}

// apiAuth checks the token and the scope of a call. alsoRead marks a call
// the read-only scope opens besides its own scope.
func (s *Server) apiAuth(scope string, alsoRead bool, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t, ok := s.apiTokenOf(w, r)
		if !ok {
			return
		}
		if scope != anyScope && !t.Has(scope) && !(alsoRead && t.Has(store.ScopeRead)) {
			missing := scope
			if alsoRead {
				missing = scope + " or " + store.ScopeRead
			}
			apiError(w, http.StatusForbidden, "forbidden", "the token lacks the permission "+missing, "")
			return
		}
		s.apiWithToken(w, r, t, scope, next)
	})
}

// apiWithToken puts the token (and the HostZit link it belongs to) into
// the request and runs the call. scope is the right this route needed, so
// a request that WAITS for an administrator can record it and have it
// checked again when it is finally carried out (R6/R7 of 0.21); "" for a
// route that needs no particular right.
func (s *Server) apiWithToken(w http.ResponseWriter, r *http.Request, t *store.APIToken, scope string, next http.HandlerFunc) {
	ctx := context.WithValue(r.Context(), apiCtxKey{}, t)
	if scope != "" && scope != anyScope {
		ctx = context.WithValue(ctx, apiScopeKey{}, scope)
	}
	switch l, err := s.store.HostZitLinkByToken(r.Context(), t.ID); {
	case err == nil:
		ctx = context.WithValue(ctx, apiLinkKey{}, l)
	case t.CreatedBy == pairingBy:
		// a token the pairing made for a link that is gone does nothing
		// any more, even if it was not revoked
		apiError(w, http.StatusUnauthorized, "unauthorized", "the API token is not valid", "")
		return
	}
	next(w, r.WithContext(ctx))
}

func (s *Server) apiAudit(r *http.Request, action, target, format string, args ...any) {
	s.auditAs(r, "api:"+apiToken(r).Name, action, target, format, args...)
}

// anyScope marks a call every valid token opens, whatever its
// permissions: it answers only about the token's own requests.
const anyScope = "*"

// apiVersion is the version of this API. It is raised only if a call ever
// had to change shape; everything so far was added next to what was there.
const apiVersion = 1

// apiFeatures says what this server can do, so a console asks only for
// what it will get instead of trying every call (C1 of the Zit API
// convention shared by all MaxZit products).
var apiFeatures = []string{"customers", "usage", "sso", "exports", "imports", "hostzit-link",
	"read-scope", "instance-id", "domains", "mailboxes", "aliases", "server-status", "trusted-api-clients",
	// 0.16: managing mailboxes
	"mailboxes.disable", "sessions.revoke", "mailboxes.create", "mailboxes.forward",
	"mailboxes.auto-reply", "mailboxes.delegate", "audit.read", "approvals",
	// 0.21: bringing mail back out of a nightly copy. ONE name for both
	// calls - listing the copies and starting a restore are one right and
	// one feature (agreed with FullZit, 2026-12-30).
	"mailboxes.restore"}

// apiInfo says what this server is. Without a token it answers what it
// always has. With one it adds the installation's own id and what the
// token may do, so a central console sees a reinstalled server and can
// warn about a token with more rights than it needs. A token that IS sent
// must be valid: a wrong one is refused here as on every other call.
func (s *Server) apiInfo(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	out := map[string]any{"product": "emailzit", "version": s.Version, "api_version": apiVersion,
		"panel_url": scheme + "://" + r.Host + "/", "features": apiFeatures}
	if r.Header.Get("Authorization") != "" {
		t, ok := s.apiTokenOf(w, r)
		if !ok {
			return
		}
		id, err := s.store.InstanceID(r.Context())
		if err != nil {
			s.apiInternal(w, r, err)
			return
		}
		scopes := t.Scopes
		if scopes == nil {
			scopes = []string{}
		}
		// approvals says whether this token's writes wait for an
		// administrator, so a console can show or hide its Enable button
		// without a trial call. It learns only what it may do anyway.
		tok := map[string]any{"name": t.Name, "scopes": scopes, "expires_at": nil,
			"approvals": t.Approvals, "approvals_except_containment": t.ApprovalsExceptContainment}
		if t.ExpiresAt != nil {
			tok["expires_at"] = t.ExpiresAt.UTC()
		}
		out["instance_id"], out["token"] = id, tok
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- JSON shapes

type apiPackage struct {
	Slug            string `json:"slug"`
	Name            string `json:"name"`
	MaxDomains      int    `json:"max_domains"`
	MaxMailboxes    int    `json:"max_mailboxes"`
	MaxAliases      int    `json:"max_aliases"`
	StorageMB       int    `json:"storage_mb"`
	MailboxMB       int    `json:"mailbox_mb"`
	MaxMailboxMB    int    `json:"max_mailbox_mb"`
	SendPerHour     int    `json:"send_per_hour"`
	SendPerDay      int    `json:"send_per_day"`
	CustomerPerHour int    `json:"customer_per_hour"`
}

type apiCustomer struct {
	ID         string    `json:"id"`
	ExternalID string    `json:"external_id,omitempty"`
	Username   string    `json:"username,omitempty"`
	Name       string    `json:"name"`
	Email      string    `json:"email,omitempty"`
	Package    string    `json:"package"`
	Plans      []apiPlan `json:"mailbox_packages"`
	Status     string    `json:"status"`
	Reason     string    `json:"status_reason,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	StatusAt   time.Time `json:"status_at"`
}

// apiPlan is one mail plan of a customer: a package is the plan of one
// mailbox, so a customer holds as many of each as were ordered.
type apiPlan struct {
	Package   string `json:"package"`
	Mailboxes int    `json:"mailboxes"`
	Used      int    `json:"used"`
}

func (s *Server) toAPICustomer(ctx context.Context, c *store.Customer) apiCustomer {
	slug := ""
	if p, err := s.store.PackageByID(ctx, c.PackageID); err == nil {
		slug = p.Slug
	}
	return apiCustomer{ID: c.ID, ExternalID: c.ExternalID, Username: c.Username, Name: c.Name, Email: c.Email, Package: slug,
		Plans: s.customerPlans(ctx, c.ID), Status: c.Status, Reason: c.StatusReason, CreatedAt: c.CreatedAt.UTC(), StatusAt: c.StatusAt.UTC()}
}

// customerPlans lists the customer's mail plans for the API.
func (s *Server) customerPlans(ctx context.Context, id string) []apiPlan {
	out := []apiPlan{}
	list, err := s.store.CustomerPackages(ctx, store.Staff, id)
	if err != nil {
		s.log.Warn("api: the mail plans of a customer cannot be read", "customer", id, "err", err)
		return out
	}
	for _, p := range list {
		out = append(out, apiPlan{Package: p.Package.Slug, Mailboxes: p.Mailboxes, Used: p.Used})
	}
	return out
}

func (s *Server) apiPackages(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Packages(r.Context())
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	out := []apiPackage{}
	for _, p := range list {
		out = append(out, apiPackage{p.Slug, p.Name, p.MaxDomains, p.MaxMailboxes, p.MaxAliases, p.StorageMB, p.MailboxMB, p.MaxMailboxMB, p.SendPerHour, p.SendPerDay, p.CustomerPerHour})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) apiInternal(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("api", "path", r.URL.Path, "err", err)
	apiError(w, http.StatusInternalServerError, "internal", "internal error", "")
}

// apiLoadCustomer finds the customer of {id} (UUID or ext:<external_id>).
func (s *Server) apiLoadCustomer(w http.ResponseWriter, r *http.Request) *store.Customer {
	id := r.PathValue("id")
	var c *store.Customer
	var err error
	if ext, ok := strings.CutPrefix(id, "ext:"); ok {
		c, err = s.store.CustomerByExternalID(r.Context(), ext)
	} else {
		c, err = s.store.CustomerByID(r.Context(), strings.ToLower(id))
	}
	// A link that serves only its own customers is told nothing about the
	// others: they answer as if they did not exist (E13).
	if err != nil || !s.apiServes(r, c.ID) {
		apiError(w, http.StatusNotFound, "customer_not_found", "no such customer", "")
		return nil
	}
	return c
}

func (s *Server) apiCustomers(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	// A link sees only the customers it serves (E13), and the query itself
	// leaves the others out: filtered afterwards, the cursor of a page
	// named the last customer of the WHOLE list, which told an assigned
	// link the name and UUID of a customer of someone else (review of
	// 2026-12-24, E-R2).
	list, err := s.store.Customers(r.Context(), store.CustomerFilter{Query: r.URL.Query().Get("q"), Status: r.URL.Query().Get("status"),
		Limit: limit, After: r.URL.Query().Get("cursor"), Link: s.apiLink(r)})
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	out := []apiCustomer{}
	for _, c := range list {
		out = append(out, s.toAPICustomer(r.Context(), c))
	}
	res := map[string]any{"items": out}
	if len(list) == limit {
		last := list[len(list)-1]
		res["next_cursor"] = strings.ToLower(last.Name) + "|" + last.ID
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) apiCustomer(w http.ResponseWriter, r *http.Request) {
	if c := s.apiLoadCustomer(w, r); c != nil {
		writeJSON(w, http.StatusOK, s.toAPICustomer(r.Context(), c))
	}
}

// decodeJSON reads a JSON body (unknown fields refused).
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		apiError(w, http.StatusBadRequest, "invalid", "the body is not valid JSON for this call: "+err.Error(), "")
		return false
	}
	return true
}

// storeAPIError maps store errors to API errors.
func storeAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrConflict):
		apiError(w, http.StatusConflict, "conflict", "already exists", "")
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", "not found", "")
	case errors.Is(err, store.ErrLimit):
		apiError(w, http.StatusConflict, "limit_reached", err.Error(), "")
	default:
		apiError(w, http.StatusBadRequest, "invalid", err.Error(), "")
	}
}

// idempotent replays the stored answer of a repeated create call.
func (s *Server) idempotent(w http.ResponseWriter, r *http.Request) (key string, done bool) {
	key = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if key == "" || len(key) > 200 {
		return "", false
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

func (s *Server) apiCustomerCreate(w http.ResponseWriter, r *http.Request) {
	key, done := s.idempotent(w, r)
	if done {
		return
	}
	var in struct {
		ID         string `json:"id"`
		ExternalID string `json:"external_id"`
		Username   string `json:"username"`
		Name       string `json:"name"`
		Email      string `json:"email"`
		Package    string `json:"package"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	p, err := s.store.PackageBySlug(r.Context(), in.Package)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid", "unknown package", "package")
		return
	}
	// A link that serves only its own customers may bring the UUID of its
	// customer (the same UUID in both products, P1) only while that UUID
	// is unknown here: not a customer, and not named as the customer of a
	// website by another HostZit. The customer is then that link's alone,
	// and no link for all customers serves it (LinkServes), so a UUID of
	// another HostZit's customer gains nothing (review of 2026-12-24,
	// E-R9). Without an id the UUID is made here, as for everyone.
	if l := s.apiLink(r); l != nil && !l.ScopeAll && in.ID != "" {
		if s.store.CustomerNamedByOtherLink(r.Context(), strings.ToLower(in.ID), l.ID) {
			apiError(w, http.StatusConflict, "conflict", "this customer ID belongs to a customer of another HostZit", "id")
			return
		}
	}
	c, err := s.store.CreateCustomer(r.Context(), store.NewCustomer{ID: in.ID, ExternalID: in.ExternalID, Name: in.Name, Email: in.Email, PackageID: p.ID})
	if err != nil {
		storeAPIError(w, err)
		return
	}
	if in.Username != "" {
		if err := s.store.SetCustomerUsername(r.Context(), c.ID, in.Username); err != nil {
			_ = s.store.SetCustomerStatus(r.Context(), c.ID, store.CustomerTerminated, "username refused")
			storeAPIError(w, err)
			return
		}
		c, _ = s.store.CustomerByID(r.Context(), c.ID)
	}
	// A refusal is told to the administrators (helperorder.go); the
	// directory is made again with the first mailbox, so the call itself
	// still answers with the customer.
	_ = s.customerDirMade(r.Context(), c)
	// a customer created by a link that serves only its own customers
	// belongs to that link (E13), otherwise it could not see it
	if l := s.apiLink(r); l != nil && !l.ScopeAll {
		if err := s.store.AssignCustomerToLink(r.Context(), l.ID, c.ID); err != nil {
			s.log.Error("assigning the customer to the HostZit link", "customer", c.ID, "err", err)
		}
	}
	s.apiAudit(r, "customer.create", "customer:"+c.ID, "%s (package %s) via API", c.Name, p.Slug)
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(s.toAPICustomer(r.Context(), c))
	if key != "" {
		s.store.SaveIdempotentAnswer(r.Context(), apiToken(r).ID, key, http.StatusCreated, buf.String())
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) apiCustomerUpdate(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoadCustomer(w, r)
	if c == nil {
		return
	}
	var in struct {
		Name       *string `json:"name"`
		Email      *string `json:"email"`
		ExternalID *string `json:"external_id"`
		Username   *string `json:"username"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	name, email, ext := c.Name, c.Email, c.ExternalID
	if in.Name != nil {
		name = *in.Name
	}
	if in.Email != nil {
		email = *in.Email
	}
	if in.ExternalID != nil {
		ext = *in.ExternalID
	}
	if err := s.store.UpdateCustomer(r.Context(), c.ID, name, email, ext); err != nil {
		storeAPIError(w, err)
		return
	}
	if in.Username != nil {
		if err := s.store.SetCustomerUsername(r.Context(), c.ID, *in.Username); err != nil {
			storeAPIError(w, err)
			return
		}
	}
	s.apiAudit(r, "customer.update", "customer:"+c.ID, "updated via API")
	c, _ = s.store.CustomerByID(r.Context(), c.ID)
	writeJSON(w, http.StatusOK, s.toAPICustomer(r.Context(), c))
}

func (s *Server) apiCustomerStatus(status string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := s.apiLoadCustomer(w, r)
		if c == nil {
			return
		}
		var in struct {
			Reason string `json:"reason"`
		}
		if r.ContentLength != 0 && !decodeJSON(w, r, &in) {
			return
		}
		if err := s.store.SetCustomerStatus(r.Context(), c.ID, status, in.Reason); err != nil {
			storeAPIError(w, err)
			return
		}
		if status != store.CustomerActive {
			// suspended or terminated: the open connections go too, or the
			// mail of a customer that was stopped keeps being read
			s.cutCustomerSessions(r.Context(), c.ID)
		}
		s.apiAudit(r, "customer.status", "customer:"+c.ID, "%s → %s via API (%s)", c.Status, status, in.Reason)
		c, _ = s.store.CustomerByID(r.Context(), c.ID)
		writeJSON(w, http.StatusOK, s.toAPICustomer(r.Context(), c))
	}
}

func (s *Server) apiCustomerPackage(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoadCustomer(w, r)
	if c == nil {
		return
	}
	var in struct {
		Package string `json:"package"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	p, err := s.store.PackageBySlug(r.Context(), in.Package)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid", "unknown package", "package")
		return
	}
	if err := s.store.SetCustomerPackage(r.Context(), c.ID, p.ID); err != nil {
		storeAPIError(w, err)
		return
	}
	s.apiAudit(r, "customer.package", "customer:"+c.ID, "package %s via API", p.Slug)
	c, _ = s.store.CustomerByID(r.Context(), c.ID)
	writeJSON(w, http.StatusOK, s.toAPICustomer(r.Context(), c))
}

// apiCustomerMailboxPackages replaces the customer's mail plans: how many
// mailboxes of each package the customer has. Mail is sold per mailbox,
// so the billing system sends what was ordered, for example
// {"packages":[{"package":"mail-10","mailboxes":3},{"package":"mail-100","mailboxes":2}]}.
// A plan that is left out is removed, which works while no mailbox uses
// it.
func (s *Server) apiCustomerMailboxPackages(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoadCustomer(w, r)
	if c == nil {
		return
	}
	var in struct {
		Packages []struct {
			Package   string `json:"package"`
			Mailboxes int    `json:"mailboxes"`
		} `json:"packages"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	counts, detail := map[int64]int{}, make([]string, 0, len(in.Packages))
	for _, p := range in.Packages {
		pkg, err := s.store.PackageBySlug(r.Context(), p.Package)
		if err != nil {
			apiError(w, http.StatusBadRequest, "invalid", "unknown package", "packages")
			return
		}
		counts[pkg.ID] += p.Mailboxes
		detail = append(detail, fmt.Sprintf("%s=%d", pkg.Slug, p.Mailboxes))
	}
	if err := s.store.ReplaceCustomerPackages(r.Context(), c.ID, counts); err != nil {
		storeAPIError(w, err)
		return
	}
	s.apiAudit(r, "customer.plans", "customer:"+c.ID, "mail plans via API: %s", strings.Join(detail, ", "))
	writeJSON(w, http.StatusOK, map[string]any{"customer_id": c.ID, "mailbox_packages": s.customerPlans(r.Context(), c.ID)})
}

func (s *Server) apiCustomerUsage(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoadCustomer(w, r)
	if c == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"customer_id": c.ID, "domains": c.Domains, "mailboxes": c.Mailboxes, "aliases": c.Aliases,
		"storage_quota_mb": c.QuotaMB, "storage_used_bytes": c.UsedBytes})
}

// apiCustomerSSO gives a one-time link into the customer panel (60 s) for
// the customer's first enabled panel login. Like cPanel, where every
// account has its login, a customer with no panel login at all gets one on
// the first click (from a linked HostZit or the billing system); a login
// staff switched off stays off and the answer is 409 no_login.
func (s *Server) apiCustomerSSO(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoadCustomer(w, r)
	if c == nil {
		return
	}
	if !c.Active() {
		apiError(w, http.StatusConflict, "customer_inactive", "the customer is suspended or terminated", "")
		return
	}
	// the same rules as Sign in with HostZit (customerPanelLogin): a
	// missing login is made, one staff switched off stays off
	u, made, err := s.customerPanelLogin(r.Context(), c)
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	if u == nil {
		apiError(w, http.StatusConflict, "no_login", "the customer has no enabled panel login", "")
		return
	}
	if made {
		s.apiAudit(r, "customer.login.create", "customer:"+c.ID, "panel login %s made for a one-time link", u.Username)
	}
	tok, exp, err := s.store.CreateSSOTicket(r.Context(), u.ID)
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	s.apiAudit(r, "customer.sso", "customer:"+c.ID, "one-time sign-in link created via API")
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": scheme + "://" + r.Host + "/sso/" + tok, "expires_at": exp.UTC()})
}

// handleSSO signs a customer in with a one-time link from the API.
func (s *Server) handleSSO(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	uid, err := s.store.UseSSOTicket(r.Context(), r.PathValue("token"))
	if err != nil {
		// A limit of its own, NOT the block that guards the panel's
		// sign-in: this is a plain GET, so any page on the internet can
		// make a visitor's browser fetch /sso/<anything>. Counting that
		// as a failed sign-in let a stranger's page lock a whole office
		// out of the panel with a handful of hidden images (found in the
		// review of 2026-12-23). The tickets are long random strings;
		// guessing one is not the risk here.
		if !s.apiRate.allowN("sso:"+ip, s.now(), ssoTriesPerMinute) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many attempts; try again in a minute", http.StatusTooManyRequests)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	u, err := s.store.UserByID(r.Context(), uid)
	if err != nil || u.Disabled || !s.customerActive(r.Context(), u) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	x := &store.Session{UserID: u.ID, IP: ip, UserAgent: r.UserAgent(), Via: store.ViaSSO}
	if s.finishLogin(w, r, x, u, "one-time link") {
		// HostZit's link comes from another site: a 303 would arrive
		// without the Strict session cookie and land on the sign-in page
		s.bounce(w, r, "/")
	}
}

// oneClickLogin makes the panel login of a customer who comes in with one
// click: the username the customer shares with HostZit (or c-<id> when it is
// missing or taken) and a random password nobody knows. The customer needs
// no password for one-click sign-ins and may choose one in My account to
// sign in here directly (then with two-factor sign-in, like every login).
func (s *Server) oneClickLogin(ctx context.Context, c *store.Customer) (*store.User, error) {
	names := []string{"c-" + strings.ReplaceAll(c.ID, "-", "")[:12]}
	if c.Username != "" {
		names = append([]string{c.Username}, names...)
	}
	var err error
	for _, n := range names {
		var u *store.User
		u, err = s.store.CreateUser(ctx, store.NewUser{Username: n, DisplayName: c.Name, Password: auth.RandomToken(24),
			CustomerID: c.ID, MustChangePassword: true})
		if err == nil {
			return u, nil
		}
		// two clicks at once: the other one made the login already
		if list, lerr := s.store.CustomerUsers(ctx, c.ID); lerr == nil && len(list) > 0 && !list[0].Disabled {
			return list[0], nil
		}
	}
	return nil, err
}

// apiAuthAny opens a call to either of two scopes. It exists for the
// narrow scopes carved out of a wide one: customers:suspend opens suspend
// and unsuspend, and customers:write - which every billing system already
// has - keeps opening them as well.
func (s *Server) apiAuthAny(next http.HandlerFunc, scopes ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t, ok := s.apiTokenOf(w, r)
		if !ok {
			return
		}
		has := false
		for _, sc := range scopes {
			has = has || t.Has(sc)
		}
		if !has {
			apiError(w, http.StatusForbidden, "forbidden", "the token lacks the permission "+strings.Join(scopes, " or "), "")
			return
		}
		s.apiWithToken(w, r, t, "", next)
	})
}
