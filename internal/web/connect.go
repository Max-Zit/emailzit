package web

// CONNECT v1 (the FINAL text of 2026-12-22, the same in all six products):
// a central console (FullZit) is connected with one click instead of API
// tokens copied back and forth. FullZit sends an administrator's browser
// here, the administrator approves, and the two servers exchange the
// tokens (OAuth 2.0 authorization code with PKCE). Hand-made tokens keep
// working exactly as before.
//
// This page hands out access to the server, so it is the most carefully
// guarded page EmailZit has:
//
//   - The request is checked before anything is shown and **kept on the
//     server**: the form carries nothing but the id of that stored
//     request, so no field of it can be changed between the page and
//     Allow.
//   - **An address this console does not know is TYPED by the
//     administrator, never approved by click.** Anybody can send an
//     administrator a link with their own redirect address; approving what
//     such a link claims would be consent phishing. The typed address must
//     equal the origin of the redirect address, and it enters the list of
//     connections only after a completed exchange. Host and port both
//     count. The name the console sends is shown only for a known one.
//   - **A console cannot approve itself**: an unknown one cannot be
//     allowed from a session that its own company sign-in made.
//   - Nothing is redirected before it is checked: anything wrong is an
//     error page here. Even Cancel goes back only to an address we know.
//   - Approving is confirmed with the administrator's **two-factor code**
//     (the password only for an account that has no second factor), with
//     the Origin check of every form, and goes to the audit log.
//   - This page alone carries the checked origin in form-action, because
//     Chrome applies form-action to the redirect after the form too.
//   - The session cookie is SameSite=Strict, so the first request from the
//     other console carries no session: it gets a small fixed page with no
//     text of the request that opens the same address again, same-site.
//   - Wrong codes at the exchange are rate limited per address and never
//     counted toward the block that also guards the panel's sign-in: the
//     address is the console's, and a console with a stale code must not
//     lock the administrators out of their own panel.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/max-zit/emailzit/internal/auth"
	"github.com/max-zit/emailzit/internal/store"
)

// connectPath is the page FullZit opens in the browser.
const connectPath = "/connect"

// ssoTriesPerMinute: wrong one-time sign-in links a minute per address.
// A page on another site can make a browser fetch these, so they get a
// limit of their own and never feed the panel's sign-in block.
const ssoTriesPerMinute = 20

// connectTriesPerMinute: ten wrong codes a minute per address, then 429.
// A code is 32 random bytes and lives two minutes, so this is not what
// stops guessing - it is what stops a stale console from hammering us.
const connectTriesPerMinute = 10

// connectMaxRedirect is how long a redirect address may be.
const connectMaxRedirect = 300

// connectClients are the consoles this version knows how to talk to.
var connectClients = map[string]string{"fullzit": "FullZit"}

// connectParams are the query parameters of the page; anything else, or
// any of them twice, is refused.
var connectParams = map[string]bool{"client": true, "v": true, "name": true, "redirect_uri": true,
	"state": true, "code_challenge": true, "access": true, "public_key": true, "b": true, "req": true}

type connectData struct {
	// Req is the id of the checked request kept on the server; the form
	// carries this and nothing else of what the console sent.
	Req        string
	ClientName string
	Name       string
	Origin     string
	Access     string
	// Known is the HOST of a console this panel is already connected
	// with, shown in the address field; empty means the administrator has
	// to type it. Never an IP address: what is typed is compared with the
	// host of the redirect address, and the IP the exchange has to come
	// from is a different thing (KnownIP).
	Known string
	// KnownIP is the address the existing connection last exchanged from,
	// so a code that leaks is of no use anywhere else. Empty for a console
	// this panel does not know yet: the first exchange is what sets it.
	KnownIP string
	// HasEnable says the connection that exists now carries the extra
	// right, so it is not lost by accident; Code2FA asks for the second
	// factor instead of the password.
	HasEnable bool
	// HasRestore says the same about the right to bring mail back
	// (0.21). What the page shows is what the token gets, so a re-connect
	// with this box clear takes the right away - which is why the box
	// starts ticked when the live connection has it.
	HasRestore bool
	Code2FA    bool
	TwoAdmins  bool
	// Typed is what the administrator typed into the address field, shown
	// again with the error after a wrong address or confirmation.
	Typed string
	// SelfSSO: the console is unknown and the administrator's session was
	// made by the company sign-in of that same console. A FullZit must not
	// approve itself, so the page has no Allow form.
	SelfSSO bool
	// Bounce is the address of the same page, same-site (the strict-cookie
	// page). Nothing of the request is shown on it.
	Bounce string
	// Err is a refusal that must not be redirected anywhere.
	Err string
}

func (s *Server) connectRoutes(mux *http.ServeMux) {
	// GET is NOT behind requireUser: the console opens it cross-site, so
	// the SameSite=Strict session cookie is not sent and the first request
	// has to answer a page of its own. The handler asks for the session
	// itself from there on. The POST comes from our own page.
	mux.HandleFunc("GET "+connectPath, s.handleConnectPage)
	s.routes = append(s.routes, routeInfo{pattern: "POST " + connectPath, who: "admin"})
	mux.Handle("POST "+connectPath, s.requireUser(s.requireAdmin(s.handleConnectDecide)))
}

// checkConnectRequest reads and checks everything the console sent. The
// error it returns is shown HERE and never redirected anywhere.
func checkConnectRequest(q url.Values) (*store.ConnectRequest, string, error) {
	for k, v := range q {
		if !connectParams[k] {
			return nil, "", errors.New("the console sent something this version does not know")
		}
		if len(v) > 1 {
			return nil, "", errors.New("the console sent the same thing twice")
		}
	}
	r := &store.ConnectRequest{Client: q.Get("client"), Name: trimLen(strings.TrimSpace(q.Get("name")), 60),
		RedirectURI: q.Get("redirect_uri"), State: q.Get("state"), Challenge: q.Get("code_challenge"),
		Access: q.Get("access"), PublicKey: q.Get("public_key")}
	name, ok := connectClients[r.Client]
	if !ok {
		return nil, "", errors.New("this version does not know a console of that kind")
	}
	if q.Get("v") != "1" {
		return nil, "", errors.New("this console speaks version 1 of the connect flow")
	}
	if len(r.RedirectURI) > connectMaxRedirect {
		return nil, "", errors.New("the address the console wants to be sent back to is too long")
	}
	u, err := url.Parse(r.RedirectURI)
	switch {
	case err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "":
		return nil, "", errors.New("the address the console wants to be sent back to is not usable")
	case u.Path != "/connect/callback":
		return nil, "", errors.New("the address the console wants to be sent back to is not a connect callback")
	}
	// The origin is what the administrator is shown and what identifies
	// the console.
	r.Origin = "https://" + strings.ToLower(u.Host)
	if len(r.State) < 32 || len(r.State) > 200 {
		return nil, "", errors.New("the console sent no usable state")
	}
	if !auth.ValidPKCEChallenge(r.Challenge) {
		return nil, "", errors.New("the console sent no usable code challenge")
	}
	if r.Access != store.ConnectRead && r.Access != store.ConnectReadAct {
		return nil, "", errors.New("the console asked for rights this version does not know")
	}
	// EmailZit has no vaults; a key belongs to another product and is not
	// quietly ignored.
	if r.PublicKey != "" {
		return nil, "", errors.New("this console has no vaults to give")
	}
	return r, name, nil
}

// connectCSP lets THIS page post to the console that asked, and nothing
// else: Chrome applies form-action to the redirect after the form too.
func (s *Server) connectCSP(w http.ResponseWriter, origin string) {
	w.Header().Set("Cache-Control", "no-store")
	if origin == "" {
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "+
		"connect-src 'self'; font-src 'self'; form-action 'self' "+origin+"; frame-ancestors 'none'; base-uri 'none'")
}

func (s *Server) handleConnectPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// The clean address: once the request is saved, the page is opened
	// again as /connect?req=<id> and nothing the console sent is in the
	// address bar any more. Hiding the claimed address on the page of an
	// unknown console is worth nothing while it can be read out of the
	// address bar and typed into the field that is meant to check it.
	if id := q.Get("req"); id != "" && len(q) == 1 {
		s.showSavedConnect(w, r, id)
		return
	}
	// What the console sent is checked BEFORE anything else is answered.
	// Until 0.19 the same-site page below came first, so a request with an
	// unusable redirect_uri was answered with a page and a sign-in - and
	// its text travelled on in the link of that page - before anybody
	// looked at it. The checks need no session, so this costs nothing.
	req, clientName, err := checkConnectRequest(q)
	if err != nil {
		s.renderConnect(w, r, http.StatusBadRequest, &connectData{Err: err.Error()}, "")
		return
	}
	// The strict-cookie page: no session was sent, and signing in again
	// would be asked of an administrator who IS signed in. One fixed page
	// with nothing of the request on it, which opens the same address
	// again - same-site, so the cookie comes along.
	if q.Get("b") != "1" {
		q.Set("b", "1")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		to := connectPath + "?" + q.Encode()
		// Both, as connect-v1.md 2.2 asks and the sign-in bounce already
		// does: the refresh for everybody, the link for a browser that
		// does not follow it.
		s.render(w, r, http.StatusOK, "connect", &Page{Title: "Connect a console",
			Refresh: to, Data: &connectData{Bounce: to}})
		return
	}
	// From here on it is an administrator's page.
	u := userFrom(r)
	switch {
	case u == nil:
		http.Redirect(w, r, "/login?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
		return
	case !u.IsAdmin():
		s.forbidden(w, r)
		return
	}
	req.ApproverID = u.ID
	if err := s.store.SaveConnectRequest(r.Context(), req); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "connect.shown", "connect:"+req.Origin, "%s (%s) asked for %s", clientName, req.Origin, req.Access)
	http.Redirect(w, r, connectPath+"?req="+url.QueryEscape(req.ID), http.StatusSeeOther)
}

// showSavedConnect draws the page of a request that is already checked and
// saved, read by its id. The id says nothing: the request belongs to this
// administrator or it is not found.
func (s *Server) showSavedConnect(w http.ResponseWriter, r *http.Request, id string) {
	u := userFrom(r)
	switch {
	case u == nil:
		http.Redirect(w, r, "/login?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
		return
	case !u.IsAdmin():
		s.forbidden(w, r)
		return
	}
	req, err := s.store.ConnectRequestByID(r.Context(), id, u.ID)
	if err != nil {
		// Expired, decided already, or somebody else's: the same answer
		// for all three, so the id tells a guesser nothing.
		s.renderConnect(w, r, http.StatusNotFound, &connectData{}, "")
		return
	}
	s.renderConnect(w, r, http.StatusOK, s.connectPageData(r, req, connectClients[req.Client]), req.Origin)
}

// connectPageData fills what the page shows about a checked request.
func (s *Server) connectPageData(r *http.Request, req *store.ConnectRequest, clientName string) *connectData {
	d := &connectData{Req: req.ID, ClientName: clientName, Name: req.Name, Origin: req.Origin, Access: req.Access}
	if c, err := s.store.ConnectClientByOrigin(r.Context(), req.Origin); err == nil {
		d.Known = strings.TrimPrefix(c.Origin, "https://")
		d.KnownIP, d.HasEnable, d.HasRestore = c.Address, c.ExtraEnable, c.RestoreEnable
	}
	if n, err := s.store.ActiveAdmins(r.Context()); err == nil {
		d.TwoAdmins = n >= 2
	}
	if u := userFrom(r); u != nil {
		// An account with an authenticator app confirms with a code; one
		// that has only a security key cannot type a code on this page, so
		// it confirms with its password (0.19, finding N8). The page asks
		// the same question as the check that follows it.
		d.Code2FA = s.connectWantsCode(r, u)
	}
	d.SelfSSO = d.Known == "" && s.connectSelfSSO(r, req.Origin)
	return d
}

// connectSelfSSO reports whether the current session was made by the
// company sign-in (OIDC, with or without the second factor that followed
// it) of the console at origin: the issuer under Settings → Company
// sign-in has the same origin (host and port) as the redirect address.
// The session does not keep the issuer, so the current setting is
// compared; a company sign-in session while no issuer can be read any more
// (the setting was removed) counts as such too, since it cannot be shown
// to come from another provider.
func (s *Server) connectSelfSSO(r *http.Request, origin string) bool {
	x := sessionFrom(r)
	if x == nil || x.Via != store.ViaCompany {
		return false
	}
	iss, err := url.Parse(strings.TrimSpace(s.oidcSettings(r.Context()).Issuer))
	if err != nil || iss.Host == "" {
		return true
	}
	if !strings.EqualFold(iss.Scheme, "https") {
		return false // an http issuer is never the https origin of the console
	}
	return connectOriginKey("https://"+iss.Host) == connectOriginKey(origin)
}

// connectOriginKey is an https origin in lower case without the default
// port, so that host:443 and host compare equal.
func connectOriginKey(origin string) string {
	return strings.TrimSuffix(strings.ToLower(origin), ":443")
}

func (s *Server) renderConnect(w http.ResponseWriter, r *http.Request, status int, d *connectData, origin string) {
	s.connectCSP(w, origin)
	p := &Page{Title: "Connect a console", Data: d}
	if d.Err != "" {
		p.Error = translate(s.lang(r, userFrom(r)), d.Err)
	}
	s.render(w, r, status, "connect", p)
}

func (s *Server) handleConnectDecide(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	// Nothing of the request comes from the form: only the id of what was
	// checked and stored when the page was shown.
	req, err := s.store.ConnectRequestByID(r.Context(), r.FormValue("req"), u.ID)
	if err != nil {
		s.renderConnect(w, r, http.StatusBadRequest,
			&connectData{Err: "This request is no longer open. Start again in the console that asked."}, "")
		return
	}
	clientName := connectClients[req.Client]
	d := s.connectPageData(r, req, clientName)
	back := func(status int, msg string) {
		d.Err = msg
		s.renderConnect(w, r, status, d, req.Origin)
	}
	// What the administrator types is a HOST, and it is compared with the
	// host of the address the console wants to be sent back to. The
	// address a code is tied to is the IP of a connection that already
	// exists (KnownIP) - for a first connection there is none, and the
	// exchange itself sets it.
	addr := strings.TrimSpace(r.FormValue("address"))
	if d.Known == "" {
		d.Typed = trimLen(addr, connectMaxRedirect)
	}
	if addr == "" {
		addr = d.Known
	}
	addr = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(addr), "/"), "https://")
	if r.FormValue("decision") != "allow" {
		// Cancel goes back only to an address we know; otherwise it stays
		// here, so a stranger's link learns nothing from a refusal either.
		_ = s.store.DeleteConnectRequest(r.Context(), req.ID)
		if d.Known == "" {
			// the request is gone: the page without a form
			s.renderConnect(w, r, http.StatusOK, &connectData{Err: "Nothing was connected. Start again in the console that asked."}, "")
			return
		}
		s.audit(r, "connect.cancel", "connect:"+req.Origin, "%s (%s) was refused", clientName, req.Origin)
		s.connectBack(w, r, req, url.Values{"error": {"access_denied"}, "state": {req.State}})
		return
	}
	if d.SelfSSO {
		// the page had no Allow form; a crafted post is refused the same way
		// and the request stays open for a session that may allow it
		s.audit(r, "connect.refused", "connect:"+req.Origin, "%s (%s) refused: the session came from the company sign-in of that console", clientName, req.Origin)
		back(http.StatusForbidden, "")
		return
	}
	// A wrong address or confirmation shows the form again with the error
	// and what was typed; the request stays open, and a wrong confirmation
	// counts toward the sign-in block (connectConfirmed).
	switch {
	case addr == "":
		back(http.StatusBadRequest, "Type the address of the console that asks, as you know it.")
		return
	case connectOriginKey("https://"+addr) != connectOriginKey(req.Origin):
		back(http.StatusBadRequest, "That is not the address the console wants to be sent back to.")
		return
	}
	// Approving hands out access to this server, so the administrator
	// proves again that it is them: the second-factor code, or the
	// password for an account that has no second factor.
	if !s.connectConfirmed(r, u) {
		back(http.StatusUnauthorized, ifStr(s.connectWantsCode(r, u), "The code is wrong or was already used.", "The password is wrong."))
		return
	}
	// "Carry out actions" has its own tick the administrator may clear.
	access := req.Access
	if access == store.ConnectReadAct && r.FormValue("act") != "1" {
		access = store.ConnectRead
	}
	extra := d.TwoAdmins && r.FormValue("extra_enable") == "1"
	// F1 of 0.21: the right to bring mail back out of the nightly copies,
	// with the folder names that come with it. Off unless the
	// administrator ticks it, and only where the console may act at all -
	// a read-only connection has nothing to carry it.
	restore := access == store.ConnectReadAct && r.FormValue("restore_enable") == "1"
	code, err := s.store.CreateConnectCode(r.Context(), store.ConnectCode{
		Client: req.Client, Name: req.Name, Origin: req.Origin, RedirectURI: req.RedirectURI,
		Challenge: req.Challenge, Access: access, Address: d.KnownIP, ApproverID: u.ID, ExtraEnable: extra,
		RestoreEnable: restore,
	})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	_ = s.store.DeleteConnectRequest(r.Context(), req.ID)
	s.audit(r, "connect.allow", "connect:"+req.Origin, "%s (%s) may %s from %s%s%s", clientName, req.Origin,
		access, addr, ifStr(extra, ", and switch mailboxes on with a second administrator", ""),
		ifStr(restore, ", and bring mail back from the nightly copies with an administrator's approval", ""))
	s.connectBack(w, r, req, url.Values{"code": {code}, "state": {req.State}})
}

// connectConfirmed checks the administrator's second factor, or the
// password when the account has none.
func (s *Server) connectConfirmed(r *http.Request, u *store.User) bool {
	ip := clientIP(r)
	fail := func() bool {
		s.guard.fail(r.Context(), ip, u.Username, "connect approval")
		return false
	}
	if s.connectWantsCode(r, u) {
		code := strings.ReplaceAll(strings.TrimSpace(r.FormValue("code")), " ", "")
		if len(code) != 6 {
			return fail()
		}
		// Any of the account's apps, each with its own replay guard
		// (0.19, finding N8).
		if _, ok := s.checkAppCode(r.Context(), store.OwnerUser, userOwnerID(u), code); !ok {
			return fail()
		}
		return true
	}
	who, err := s.store.CheckPassword(r.Context(), u.Username, r.FormValue("password"))
	if err != nil || who == nil || who.ID != u.ID {
		return fail()
	}
	return true
}

func ifStr(cond bool, yes, no string) string {
	if cond {
		return yes
	}
	return no
}

// connectBack sends the browser back to the console that asked.
func (s *Server) connectBack(w http.ResponseWriter, r *http.Request, req *store.ConnectRequest, q url.Values) {
	s.connectCSP(w, req.Origin)
	http.Redirect(w, r, req.RedirectURI+"?"+q.Encode(), http.StatusSeeOther)
}

// ---- the three API calls

// apiConnectVersion says that this console can be connected with one
// click. It answers without a token, like /api/v1/zit/info.
func (s *Server) apiConnectVersion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"version": store.ConnectVersion})
}

// apiConnectToken is the exchange, server to server, without a token.
func (s *Server) apiConnectToken(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	w.Header().Set("Cache-Control", "no-store")
	// A rate limit of its own: never the block that also guards the
	// panel's sign-in, because this address is the console's.
	if !s.apiRate.allowN("connect:"+ip, s.now(), connectTriesPerMinute) {
		w.Header().Set("Retry-After", "60")
		apiError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts; try again in a minute", "")
		return
	}
	var in struct {
		Code        string `json:"code"`
		Verifier    string `json:"code_verifier"`
		RedirectURI string `json:"redirect_uri"`
		PublicKey   string `json:"public_key"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	// One and the same answer for an unknown, used, run-out code, a wrong
	// verifier and another redirect address. The code itself never
	// reaches a log, an audit entry or an error.
	refuse := func() { apiError(w, http.StatusBadRequest, "invalid_grant", "the code is not valid", "") }
	c, err := s.store.UseConnectCode(r.Context(), in.Code, in.Verifier, in.RedirectURI)
	if errors.Is(err, store.ErrConnectReplay) {
		// Somebody replayed a code that leaked: the connection it made is
		// gone, the administrators hear about it, and the console will
		// have to be allowed again by a person.
		s.auditAs(r, "connect", "connect.replay", "connect:replayed",
			"a code was used a second time from %s; the connection it made was ended", ip)
		s.notifyAdmins(r.Context(), "connect-replay", "A connect code was used twice",
			fmt.Sprintf("A code of the one-click connection was presented a second time from the address %s. "+
				"The connection it had made was ended, so nothing of it keeps working. Connect the console again if that was you.", ip))
		refuse()
		return
	}
	if err != nil {
		refuse()
		return
	}
	// A connection that already exists has an address: the exchange has to
	// come from it again, so a code that leaks is of no use anywhere else.
	// A first connection has none - the address below is what it gets.
	if c.Address != "" && c.Address != ip {
		s.auditAs(r, "connect", "connect.refused", "connect:"+c.Origin, "the exchange came from %s, not from %s", ip, c.Address)
		refuse()
		return
	}
	// The approver must still be an active administrator.
	if ok, err := s.store.IsActiveAdmin(r.Context(), c.ApproverID); err != nil || !ok {
		s.auditAs(r, "connect", "connect.refused", "connect:"+c.Origin, "the administrator who allowed it is no longer one")
		refuse()
		return
	}
	out, err := s.connectHandOut(r, c, ip)
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// connectHandOut makes (or renews) the tokens of a connection.
func (s *Server) connectHandOut(r *http.Request, c *store.ConnectCode, ip string) (map[string]any, error) {
	ctx := r.Context()
	id, err := s.store.InstanceID(ctx)
	if err != nil {
		return nil, err
	}
	host := strings.TrimPrefix(c.Origin, "https://")
	days := store.ConnectTokenDays
	if ok, err := s.store.SignsInElsewhere(ctx, c.ApproverID); err == nil && ok {
		// an account of a directory or SSO can be taken away without this
		// server noticing, so its connection lives a quarter as long
		days = store.ConnectTokenDaysSSO
	}
	rec, _ := s.store.ConnectClientByOrigin(ctx, c.Origin)
	base := store.NewAPIToken{IPs: []string{ip}, By: "connect", Days: days, ApproverID: c.ApproverID}
	readIn := base
	readIn.Name, readIn.Scopes = "FullZit "+host+" (read)", []string{store.ScopeRead}
	readTok, readRec, err := s.connectToken(ctx, idOf(rec, true), readIn)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"product": "emailzit", "instance_id": id, "read_token": readTok,
		"action_token": nil, "expires_at": nil, "service": nil}
	if readRec.ExpiresAt != nil {
		out["expires_at"] = readRec.ExpiresAt.UTC()
	}
	actID := ""
	if c.Access == store.ConnectReadAct {
		actIn := base
		actIn.Name = "FullZit " + host + " (actions)"
		// Exactly the calls of section 6 and nothing else: suspend and
		// unsuspend through a scope of their own, and the three mailbox
		// permissions of 0.16. Never customers:write, which would be a
		// whole role.
		actIn.Scopes = []string{store.ScopeCustomersSuspend, store.ScopeMailboxesWrite,
			store.ScopeMailboxesOffboard, store.ScopeAuditRead}
		// 0.21 (F1): and the restore right if the administrator ticked
		// it. It is added here and nowhere else, so what the Allow page
		// showed is what the token holds - a re-connect with the box
		// clear hands out a token without it, which takes it away.
		if c.RestoreEnable {
			actIn.Scopes = append(actIn.Scopes, store.ScopeMailboxesRestore)
		}
		actIn.Approvals = c.ExtraEnable
		actTok, actRec, err := s.connectToken(ctx, idOf(rec, false), actIn)
		if err != nil {
			return nil, err
		}
		out["action_token"] = actTok
		actID = actRec.ID
	} else if rec != nil && rec.ActTokenID != "" {
		// The console asked for reading only this time: the action token
		// of the last connection goes.
		_ = s.store.DeleteAPIToken(ctx, rec.ActTokenID)
	}
	saved := &store.ConnectClient{Client: c.Client, Name: c.Name, Origin: c.Origin, RedirectURI: c.RedirectURI,
		Address: ip, Access: c.Access, ExtraEnable: c.ExtraEnable, RestoreEnable: c.RestoreEnable,
		ApproverID: c.ApproverID, ReadTokenID: readRec.ID, ActTokenID: actID}
	if rec != nil {
		saved.ID = rec.ID
	}
	if err := s.store.SaveConnectClient(ctx, saved); err != nil {
		return nil, err
	}
	s.auditAs(r, "connect", "connect.tokens", "connect:"+c.Origin,
		"tokens handed to %s at %s (%s, valid %d days)", host, ip, c.Access, days)
	// A new address was connected: the other administrators are told.
	if rec == nil {
		s.notifyAdmins(ctx, "connect-new", "A central console was connected",
			fmt.Sprintf("The console %s was connected with this mail server from the address %s. "+
				"It may %s. If you did not expect this, end the connection under Settings → FullZit connections.",
				c.Origin, ip, c.Access))
	}
	return out, nil
}

// idOf is the token id of an existing connection (read or action token).
func idOf(c *store.ConnectClient, read bool) string {
	if c == nil {
		return ""
	}
	if read {
		return c.ReadTokenID
	}
	return c.ActTokenID
}

// connectToken renews the token of an earlier connection where there is
// one, and otherwise makes a new one. Renewing keeps the id, because the
// idempotency store, the rate limit and the approvals the token left
// waiting all hang on it.
func (s *Server) connectToken(ctx context.Context, id string, n store.NewAPIToken) (string, *store.APIToken, error) {
	if id != "" {
		tok, rec, err := s.store.RenewAPIToken(ctx, id, n)
		if err == nil {
			return tok, rec, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return "", nil, err
		}
		// the token was revoked by hand in the meantime: make a new one
	}
	return s.store.CreateAPITokenFull(ctx, n)
}

// apiConnectDelete ends the connection of the calling token.
func (s *Server) apiConnectDelete(w http.ResponseWriter, r *http.Request) {
	t := apiToken(r)
	c, err := s.store.ConnectClientByToken(r.Context(), t.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", "this token does not belong to a connected console", "")
		return
	case err != nil:
		s.apiInternal(w, r, err)
		return
	}
	if err := s.store.DeleteConnectClient(r.Context(), c.ID); err != nil {
		s.apiInternal(w, r, err)
		return
	}
	s.auditAs(r, "api:"+t.Name, "connect.end", "connect:"+c.Origin, "the console ended its own connection")
	w.WriteHeader(http.StatusNoContent)
}

// ---- Settings → FullZit connections

type connectListData struct {
	List []*store.ConnectClient
}

func (s *Server) handleConnectList(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ConnectClients(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "connections", &Page{Title: "FullZit connections", Nav: "settings",
		Data: &connectListData{List: list}})
}

func (s *Server) handleConnectEnd(w http.ResponseWriter, r *http.Request) {
	c, err := s.store.ConnectClientByID(r.Context(), r.PathValue("id"))
	if err != nil {
		s.redirectErr(w, r, "/settings/connections", "Not found.")
		return
	}
	if err := s.store.DeleteConnectClient(r.Context(), c.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "connect.end", "connect:"+c.Origin, "the connection with %s was ended", c.Origin)
	s.redirect(w, r, "/settings/connections", "The connection was ended.")
}

// connectWantsCode reports whether the Allow page asked this account for a
// code (it has an authenticator app) rather than for its password. A
// question the database cannot answer counts as yes: the password alone
// must never be enough for an account that has an app.
func (s *Server) connectWantsCode(r *http.Request, u *store.User) bool {
	n, err := s.store.CountFactors(r.Context(), store.OwnerUser, userOwnerID(u), store.FactorTOTP)
	if err != nil {
		s.log.Error("counting the authenticator apps of an account", "user", u.Username, "err", err)
		return true
	}
	return n > 0
}
