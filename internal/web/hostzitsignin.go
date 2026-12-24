package web

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/max-zit/emailzit/internal/auth"
	"github.com/max-zit/emailzit/internal/store"
)

// "Sign in with HostZit" for CUSTOMERS (HostZit 0.15 plan S1, EmailZit
// 0.18). A customer on the sign-in page presses the button of a paired
// HostZit, signs in there, and comes back signed in to this panel. The pull
// direction of the one-click link (apiCustomerSSO).
//
// This is NOT the company sign-in (oidc.go): that one is for staff, matches
// a verified e-mail address to a staff account (StaffByUsername) and is
// never reachable from here. This flow has its own start, its own callback,
// its own state cookie, and finds the customer only by the customer UUID
// the two products share - never by an e-mail address, which could be a
// staff member's.
//
// The partner is the HostZit of a paired link. Nothing new was exchanged at
// pairing time: EmailZit asks that HostZit, with the link's hzt_ token,
// GET /api/v1/link/emailzit/signin for the client id (the link's id over
// there), the address to send the browser to, the one redirect address
// HostZit accepts for this link and the public keys of its assertions.
// The code is exchanged with the same token (POST
// /api/v1/link/emailzit/signin/token) over the link's checked TLS channel,
// and the answer is an ES256 assertion that names the customer UUID and the
// link. A link typed in by hand has no token of a pairing on HostZit's
// side, so it gets no button ("pair again").

const (
	signinCookie   = "ezhzsignin"
	signinStart    = "/login/hostzit"
	signinCallback = "/login/hostzit/callback"
	signinTyp      = "hostzit-signin+jwt"
	// signinTriesPerMinute: starts, and failed returns, per address and
	// minute. Neither counts toward the block of the sign-in page: any web
	// page can make a visitor's browser open these addresses.
	signinTriesPerMinute = 20
	// signinStale: a link's details older than this are asked for again
	// when the sign-in page is shown (in the background).
	signinStale = time.Hour
)

// The notes of a link whose HostZit does not offer the sign-in (Settings →
// HostZit). label marks them for the catalogs.
var (
	signinNoteHand   = label("Linked by hand: pair again to offer Sign in with HostZit.")
	signinNoteOld    = label("This HostZit does not offer Sign in with HostZit yet (HostZit 0.15 or later).")
	signinNoteToken  = label("HostZit refuses this link's token: pair again.")
	signinNoteAnswer = label("HostZit's answer about the sign-in cannot be used.")
)

// signinDetails is HostZit's answer to GET /api/v1/link/emailzit/signin.
type signinDetails struct {
	V             int                `json:"v"`
	ClientID      string             `json:"client_id"`
	Issuer        string             `json:"issuer"`
	Authorization string             `json:"authorization_endpoint"`
	RedirectURI   string             `json:"redirect_uri"`
	Typ           string             `json:"assertion_typ"`
	JWKS          jose.JSONWebKeySet `json:"jwks"`
}

// check refuses an answer that is not exactly what the protocol says.
func (d *signinDetails) check() error {
	if d.V != 1 || d.Typ != signinTyp || d.ClientID == "" || len(d.ClientID) > 64 || strings.ContainsAny(d.ClientID, " /?#&") {
		return signinError("version, type or client id")
	}
	iss, err := url.Parse(d.Issuer)
	if err != nil || iss.Scheme != "https" || iss.Host == "" || iss.User != nil || iss.RawQuery != "" || iss.Fragment != "" {
		return signinError("issuer")
	}
	au, err := url.Parse(d.Authorization)
	if err != nil || au.Scheme != "https" || !strings.EqualFold(au.Host, iss.Host) || au.User != nil || au.RawQuery != "" || au.Fragment != "" {
		return signinError("authorization address")
	}
	ru, err := url.Parse(d.RedirectURI)
	if err != nil || ru.Scheme != "https" || ru.Host == "" || ru.User != nil || ru.Path != signinCallback || ru.RawQuery != "" || ru.Fragment != "" {
		return signinError("redirect address")
	}
	keys := 0
	for _, k := range d.JWKS.Keys {
		if k.IsPublic() && k.Valid() && k.Algorithm == string(jose.ES256) && k.KeyID != "" {
			keys++
		}
	}
	if keys == 0 || keys != len(d.JWKS.Keys) {
		return signinError("keys")
	}
	return nil
}

// refreshSignin asks the link's HostZit for its sign-in details and stores
// the answer. A HostZit that cannot be reached keeps what was known (the
// error is returned); an answer that says no is stored as a note.
func (s *Server) refreshSignin(ctx context.Context, l *store.HostZitLink) (*store.HostZitSignin, error) {
	d := &store.HostZitSignin{LinkID: l.ID}
	if !l.Paired() {
		d.Note = signinNoteHand
		return d, s.store.SaveHostZitSignin(ctx, d)
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st, b, err := s.hostzitCall(cctx, l, http.MethodGet, "/api/v1/link/emailzit/signin", nil)
	switch {
	case err != nil:
		return nil, err
	case st == http.StatusOK:
		var det signinDetails
		if json.Unmarshal(b, &det) != nil || det.check() != nil {
			d.Note = signinNoteAnswer
			break
		}
		keys, _ := json.Marshal(det.JWKS)
		d.OK, d.ClientID, d.Issuer, d.AuthorizeURL, d.RedirectURI, d.JWKS = true, det.ClientID, strings.TrimRight(det.Issuer, "/"), det.Authorization, det.RedirectURI, string(keys)
	case st == http.StatusNotFound || st == http.StatusMethodNotAllowed || st == 0:
		d.Note = signinNoteOld
	case st == http.StatusUnauthorized || st == http.StatusForbidden:
		d.Note = signinNoteToken
	default:
		return nil, fmt.Errorf("HostZit answered %d", st)
	}
	return d, s.store.SaveHostZitSignin(ctx, d)
}

// signinAsked keeps the background questions apart: one per link a minute.
var signinAsked sync.Map // link id → time.Time

// refreshSigninSoon asks a link's HostZit again in the background when its
// details are missing or old.
func (s *Server) refreshSigninSoon(ctx context.Context, l *store.HostZitLink, d *store.HostZitSignin) {
	if d != nil && s.now().Sub(d.CheckedAt) < signinStale {
		return
	}
	if v, ok := signinAsked.Load(l.ID); ok && s.now().Sub(v.(time.Time)) < time.Minute {
		return
	}
	signinAsked.Store(l.ID, s.now())
	go func() {
		if _, err := s.refreshSignin(context.WithoutCancel(ctx), l); err != nil {
			s.log.Info("HostZit sign-in details not refreshed", "link", l.ID, "err", err)
		}
	}()
}

// signinButton is one "Sign in with HostZit" button on the sign-in page.
type signinButton struct {
	Link int64
	Host string // the HostZit the customer signs in at
}

// signinButtons are the buttons of the customer sign-in page: one per
// paired link whose HostZit offers the sign-in.
func (s *Server) signinButtons(ctx context.Context) []signinButton {
	links := s.links(ctx)
	if len(links) == 0 {
		return nil
	}
	known, err := s.store.HostZitSignins(ctx)
	if err != nil {
		return nil
	}
	var out []signinButton
	for _, l := range links {
		if !l.Paired() {
			continue
		}
		d := known[l.ID]
		s.refreshSigninSoon(ctx, l, d)
		if d != nil && d.OK {
			host := d.Issuer
			if u, err := url.Parse(d.Issuer); err == nil && u.Host != "" {
				host = u.Hostname()
			}
			out = append(out, signinButton{Link: l.ID, Host: host})
		}
	}
	return out
}

// signinLimited counts one try of the address (starts and failed returns
// apart) and reports whether it is over the limit.
func (s *Server) signinLimited(kind string, r *http.Request) bool {
	return !s.apiRate.allowN("hzsignin-"+kind+":"+clientIP(r), s.now(), signinTriesPerMinute)
}

// handleSigninStart is the button: GET /login/hostzit?link=<id>&next=…
// It asks the link's HostZit for the details again (the stored ones only
// decide whether the button is shown), keeps state, nonce and the PKCE
// verifier in a signed cookie of its own and sends the browser to HostZit.
func (s *Server) handleSigninStart(w http.ResponseWriter, r *http.Request) {
	if s.signinLimited("start", r) {
		s.redirectErr(w, r, "/login", "Too many attempts. Try again in a minute.")
		return
	}
	id, err := strconv.ParseInt(r.FormValue("link"), 10, 64)
	if err != nil {
		s.redirectErr(w, r, "/login", "Sign in with HostZit is not available right now.")
		return
	}
	l, err := s.store.HostZitLinkByID(r.Context(), id)
	if err != nil || !l.Paired() {
		s.redirectErr(w, r, "/login", "Sign in with HostZit is not available right now.")
		return
	}
	d, err := s.refreshSignin(r.Context(), l)
	if err != nil || !d.OK {
		if err != nil {
			s.log.Warn("Sign in with HostZit: details", "link", l.ID, "err", err)
		}
		s.redirectErr(w, r, "/login", "Sign in with HostZit is not available right now.")
		return
	}
	next := safeNext(r.FormValue("next"))
	// the state cookie must be set on the host HostZit sends the customer
	// back to (the address HostZit knows for this link)
	ru, _ := url.Parse(d.RedirectURI)
	if !strings.EqualFold(ru.Host, r.Host) {
		if r.FormValue("h") != "" {
			s.redirectErr(w, r, "/login", "Open this panel at the address HostZit knows it by to sign in with HostZit.")
			return
		}
		http.Redirect(w, r, "https://"+ru.Host+signinStart+"?"+url.Values{"link": {strconv.FormatInt(l.ID, 10)}, "next": {next}, "h": {"1"}}.Encode(), http.StatusSeeOther)
		return
	}
	state, nonce, verifier := auth.RandomToken(24), auth.RandomToken(24), oauth2.GenerateVerifier()
	v := strings.Join([]string{state, nonce, verifier, strconv.FormatInt(l.ID, 10), d.ClientID, next}, "|")
	// Lax: HostZit's redirect back is a top-level GET from another site
	// #nosec G124 -- Secure whenever the request came over TLS
	http.SetCookie(w, &http.Cookie{Name: signinCookie, Value: url.QueryEscape(v + "|" + stateMAC("hostzit|"+v)), Path: signinStart, MaxAge: 600, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode})
	q := url.Values{"response_type": {"code"}, "client_id": {d.ClientID}, "redirect_uri": {d.RedirectURI}, "scope": {"openid"},
		"state": {state}, "nonce": {nonce}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}, "code_challenge_method": {"S256"}}
	http.Redirect(w, r, d.AuthorizeURL+"?"+q.Encode(), http.StatusSeeOther)
}

// signinRefusals are the reasons HostZit names, as the customer reads them.
var signinRefusals = map[string]string{
	"customer_inactive": label("This account is suspended. Contact your provider."),
	"not_served":        label("Your HostZit account has no mail service on this server."),
}

// handleSigninCallback is opened by HostZit's site, so the strict session
// cookie is not sent here and would not be sent on a redirect from here
// either: every answer is the bounce page, which opens the next page of
// this panel same-site.
func (s *Server) handleSigninCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := clientIP(r)
	who := "hostzit"
	refuse := func(reason, msg string) {
		s.log.Warn("Sign in with HostZit refused", "ip", ip, "reason", reason)
		s.auditAs(r, "-", "login.failed", who, "Sign in with HostZit: %s", reason)
		if s.signinLimited("fail", r) {
			msg = label("Too many attempts. Try again in a minute.")
		}
		s.bounceErr(w, r, "/login", msg)
	}
	ck, err := r.Cookie(signinCookie)
	// #nosec G124 -- Secure whenever the request came over TLS
	http.SetCookie(w, &http.Cookie{Name: signinCookie, Path: signinStart, MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode})
	if err != nil {
		refuse("no sign-in was started here, or it took too long", label("Sign in with HostZit failed."))
		return
	}
	raw, _ := url.QueryUnescape(ck.Value)
	i := strings.LastIndex(raw, "|")
	if i < 0 || !hmac.Equal([]byte(raw[i+1:]), []byte(stateMAC("hostzit|"+raw[:i]))) {
		refuse("invalid state", label("Sign in with HostZit failed."))
		return
	}
	parts := strings.SplitN(raw[:i], "|", 6)
	if len(parts) != 6 || !hmac.Equal([]byte(r.FormValue("state")), []byte(parts[0])) {
		refuse("invalid state", label("Sign in with HostZit failed."))
		return
	}
	nonce, verifier, clientID, next := parts[1], parts[2], parts[4], safeNext(parts[5])
	linkID, _ := strconv.ParseInt(parts[3], 10, 64)
	l, err := s.store.HostZitLinkByID(ctx, linkID)
	if err != nil || !l.Paired() {
		refuse("the link is gone", label("Sign in with HostZit failed."))
		return
	}
	who = "hostzit:" + strconv.FormatInt(l.ID, 10)
	if e := r.FormValue("error"); e != "" {
		desc := r.FormValue("error_description")
		msg, ok := signinRefusals[desc]
		if !ok {
			msg = label("HostZit did not sign you in.")
		}
		refuse("HostZit refused: "+trimLen(e, 60)+" "+trimLen(desc, 60), msg)
		return
	}
	d, err := s.store.HostZitSignin(ctx, l.ID)
	if err != nil || !d.OK || d.ClientID != clientID {
		refuse("the details of the link changed", label("Sign in with HostZit failed."))
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	st, b, err := s.hostzitCall(cctx, l, http.MethodPost, "/api/v1/link/emailzit/signin/token",
		map[string]string{"code": r.FormValue("code"), "code_verifier": verifier, "redirect_uri": d.RedirectURI})
	if err != nil || st != http.StatusOK {
		reason := fmt.Sprintf("HostZit refused the code (%d)", st)
		if err != nil {
			reason = "HostZit cannot be reached"
		}
		msg := label("Sign in with HostZit failed.")
		if st == http.StatusConflict {
			msg = signinRefusals["customer_inactive"]
		}
		refuse(reason, msg)
		return
	}
	var out struct {
		Assertion string `json:"assertion"`
	}
	_ = json.Unmarshal(b, &out)
	cl, err := verifySigninAssertion(out.Assertion, d, nonce, s.now())
	if err != nil {
		refuse("invalid assertion: "+err.Error(), label("Sign in with HostZit failed."))
		return
	}
	// The customer: by the shared UUID only, served by this link, active.
	c, err := s.store.CustomerByID(ctx, cl.Subject)
	if err != nil {
		refuse("customer "+cl.Subject+" is not on this server", label("Your HostZit account has no mail service on this server."))
		return
	}
	if !s.store.LinkServes(ctx, l, c.ID) {
		refuse("the link does not serve customer "+c.ID, label("Your HostZit account has no mail service on this server."))
		return
	}
	if !c.Active() {
		refuse("customer "+c.ID+" is suspended or terminated", signinRefusals["customer_inactive"])
		return
	}
	u, made, err := s.customerPanelLogin(ctx, c)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if u == nil {
		refuse("the panel login of customer "+c.ID+" is switched off", label("Your sign-in to EmailZit is switched off. Ask your provider to switch it on."))
		return
	}
	host := d.Issuer
	if pu, err := url.Parse(d.Issuer); err == nil && pu.Host != "" {
		host = pu.Hostname()
	}
	if made {
		s.auditFor(r, c.ID, "hostzit:"+host, "customer.login.create", "customer:"+c.ID, "panel login %s made for a sign-in with HostZit", u.Username)
	}
	how := "Sign in with HostZit " + host
	if cl.ActingAdmin != "" {
		how += ", HostZit administrator " + trimLen(cl.ActingAdmin, 60) + " working in the customer's panel"
	}
	x := &store.Session{UserID: u.ID, IP: ip, UserAgent: r.UserAgent(), Via: store.ViaSSO}
	if s.finishLogin(w, r, x, u, how) {
		s.bounce(w, r, next)
	}
}

// customerPanelLogin is the login a customer who comes in from HostZit (one
// click, or Sign in with HostZit) uses: the first enabled one; none at all
// → one is made (made = true, audit it); only switched-off ones → nil (a
// login staff switched off stays off). It is always a customer login of
// this customer, never a staff account.
func (s *Server) customerPanelLogin(ctx context.Context, c *store.Customer) (*store.User, bool, error) {
	logins, err := s.store.CustomerUsers(ctx, c.ID)
	if err != nil {
		return nil, false, err
	}
	for _, u := range logins {
		if !u.Disabled && u.CustomerID == c.ID && !u.IsStaff() {
			return u, false, nil
		}
	}
	if len(logins) > 0 {
		return nil, false, nil
	}
	u, err := s.oneClickLogin(ctx, c)
	if err != nil {
		return nil, false, err
	}
	return u, true, nil
}

// signinClaims are the claims of an assertion besides the registered ones.
type signinClaims struct {
	jwt.Claims
	Customer    string `json:"customer_id"`
	Link        string `json:"link"`
	Nonce       string `json:"nonce"`
	ActingAdmin string `json:"acting_admin"`
}

// verifySigninAssertion checks an assertion of the link's HostZit: ES256
// with one of the keys HostZit published for the link, the agreed type,
// issuer, audience and link = the link's client id, a lifetime of at most
// five minutes that has not run out, this sign-in's nonce, and a customer
// UUID in sub (and customer_id).
func verifySigninAssertion(raw string, d *store.HostZitSignin, nonce string, now time.Time) (*signinClaims, error) {
	if raw == "" || len(raw) > 8192 {
		return nil, signinError("missing")
	}
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(tok.Headers) != 1 {
		return nil, signinError("not a signed token")
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != signinTyp {
		return nil, signinError("wrong type")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal([]byte(d.JWKS), &set); err != nil {
		return nil, signinError("no keys")
	}
	keys := set.Key(h.KeyID)
	if h.KeyID == "" || len(keys) != 1 || !keys[0].IsPublic() {
		return nil, signinError("unknown key")
	}
	var cl signinClaims
	if err := tok.Claims(keys[0].Key, &cl); err != nil {
		return nil, signinError("bad signature")
	}
	if err := cl.ValidateWithLeeway(jwt.Expected{Issuer: d.Issuer, AnyAudience: jwt.Audience{d.ClientID}, Time: now}, 30*time.Second); err != nil {
		return nil, err
	}
	if cl.Expiry == nil || cl.IssuedAt == nil || cl.Expiry.Time().Sub(cl.IssuedAt.Time()) > 5*time.Minute {
		return nil, signinError("lifetime")
	}
	if cl.Link != d.ClientID {
		return nil, signinError("another link")
	}
	if cl.Nonce == "" || !hmac.Equal([]byte(cl.Nonce), []byte(nonce)) {
		return nil, signinError("nonce")
	}
	if !store.ValidID(cl.Subject) || cl.Customer != cl.Subject {
		return nil, signinError("customer")
	}
	return &cl, nil
}

// signinError is a reason for the log and the audit, never shown on a page.
type signinError string

func (e signinError) Error() string { return string(e) }
