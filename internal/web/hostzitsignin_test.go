package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/max-zit/emailzit/internal/store"
)

// signinBrowser is a small stand-in for a real browser that keeps the
// SameSite rules of cookies, which net/http's cookie jar ignores: a Strict
// cookie goes only with a navigation that began on the cookie's own site
// and never left it, a Lax (or unmarked) cookie also with a top-level GET
// from another site. A site here is scheme://host:port, so the two test
// servers on 127.0.0.1 count as two sites, as EmailZit and HostZit on two
// hosts do. It follows redirects and the meta refresh of a page itself.
type signinBrowser struct {
	t       *testing.T
	c       *http.Client
	mu      sync.Mutex
	cookies map[string]map[string]*http.Cookie // site → name → cookie
	trail   []string
}

func newSigninBrowser(t *testing.T, pool *x509.CertPool) *signinBrowser {
	return &signinBrowser{t: t, cookies: map[string]map[string]*http.Cookie{},
		c: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, DialContext: dialExampleLocal},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func siteOfURL(u *url.URL) string { return u.Scheme + "://" + u.Host }

var signinRefresh = regexp.MustCompile(`<meta http-equiv="refresh" content="0;\s*url=([^"]+)">`)

// open navigates like a click on a link on a page of the site from and
// returns the page it ends on.
func (b *signinBrowser) open(from, target string) (int, string, *url.URL) {
	b.t.Helper()
	cur, err := url.Parse(target)
	if err != nil {
		b.t.Fatal(err)
	}
	crossed := siteOfURL(cur) != from
	for hop := 0; hop < 20; hop++ {
		req, _ := http.NewRequest(http.MethodGet, cur.String(), nil)
		site := siteOfURL(cur)
		b.mu.Lock()
		b.trail = append(b.trail, cur.String())
		for _, ck := range b.cookies[site] {
			if ck.SameSite == http.SameSiteStrictMode && crossed {
				continue
			}
			if ck.Path == "" || strings.HasPrefix(cur.Path, ck.Path) {
				req.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
			}
		}
		b.mu.Unlock()
		resp, err := b.c.Do(req)
		if err != nil {
			b.t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		b.mu.Lock()
		for _, ck := range resp.Cookies() {
			if b.cookies[site] == nil {
				b.cookies[site] = map[string]*http.Cookie{}
			}
			if ck.MaxAge < 0 {
				delete(b.cookies[site], ck.Name)
				continue
			}
			b.cookies[site][ck.Name] = ck
		}
		b.mu.Unlock()
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			next, err := cur.Parse(resp.Header.Get("Location"))
			if err != nil {
				b.t.Fatal(err)
			}
			if siteOfURL(next) != from {
				crossed = true
			}
			cur = next
			continue
		}
		if m := signinRefresh.FindSubmatch(raw); resp.StatusCode == http.StatusOK && m != nil {
			next, err := cur.Parse(html.UnescapeString(string(m[1])))
			if err != nil {
				b.t.Fatal(err)
			}
			from, cur = site, next
			crossed = siteOfURL(next) != from
			continue
		}
		return resp.StatusCode, string(raw), cur
	}
	b.t.Fatal("too many redirects")
	return 0, "", nil
}

// fakeHostZit is HostZit's side of Sign in with HostZit (HostZit 0.15):
// the details call, the authorization page (a customer who is signed in
// there) and the token call, with knobs to make it lie.
type fakeHostZit struct {
	srv      *httptest.Server
	key      *ecdsa.PrivateKey
	mu       sync.Mutex
	token    string // the link's hzt_ token
	clientID string
	redirect string // EmailZit's callback
	codes    map[string][2]string
	// knobs
	subject   string // the customer UUID HostZit vouches for
	refuse    string // error_description of a refusal
	tamper    func(m jwt.Claims, extra map[string]any) (jwt.Claims, map[string]any)
	signWith  *ecdsa.PrivateKey // another key
	typ       string            // another type
	exchanges int
}

func newFakeHostZit(t *testing.T) *fakeHostZit {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeHostZit{key: k, token: "hzt_signin_test", clientID: "ez1a2b3c4d", codes: map[string][2]string{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeHostZit) jwks() jose.JSONWebKeySet {
	return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}}
}

func (f *fakeHostZit) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/api/v1/link/emailzit/signin":
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"v": 1, "client_id": f.clientID, "issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/signin/emailzit",
			"redirect_uri": f.redirect, "assertion_typ": signinTyp, "jwks": f.jwks(), "code_ttl": 60})
	case r.URL.Path == "/signin/emailzit":
		q := r.URL.Query()
		if q.Get("client_id") != f.clientID || q.Get("redirect_uri") != f.redirect || q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		v := url.Values{"state": {q.Get("state")}}
		if f.refuse != "" {
			v.Set("error", "access_denied")
			v.Set("error_description", f.refuse)
		} else {
			code := "code-" + base64.RawURLEncoding.EncodeToString([]byte(time.Now().String()))
			f.codes[code] = [2]string{q.Get("code_challenge"), q.Get("nonce")}
			v.Set("code", code)
		}
		http.Redirect(w, r, f.redirect+"?"+v.Encode(), http.StatusSeeOther)
	case r.URL.Path == "/api/v1/link/emailzit/signin/token" && r.Method == http.MethodPost:
		f.exchanges++
		var in struct{ Code, CodeVerifier, RedirectURI string }
		var raw map[string]string
		_ = json.NewDecoder(r.Body).Decode(&raw)
		in.Code, in.CodeVerifier, in.RedirectURI = raw["code"], raw["code_verifier"], raw["redirect_uri"]
		g, ok := f.codes[in.Code]
		delete(f.codes, in.Code)
		sum := sha256.Sum256([]byte(in.CodeVerifier))
		if r.Header.Get("Authorization") != "Bearer "+f.token || !ok || in.RedirectURI != f.redirect || base64.RawURLEncoding.EncodeToString(sum[:]) != g[0] {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": map[string]string{"code": "invalid_grant"}})
			return
		}
		key, typ := f.key, signinTyp
		if f.signWith != nil {
			key = f.signWith
		}
		if f.typ != "" {
			typ = f.typ
		}
		sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
		now := time.Now()
		std := jwt.Claims{Issuer: f.srv.URL, Subject: f.subject, Audience: jwt.Audience{f.clientID}, IssuedAt: jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)), ID: "j1"}
		extra := map[string]any{"customer_id": f.subject, "link": f.clientID, "nonce": g[1], "username": "boss@example.com", "email": "boss@example.com", "amr": []string{"pwd"}}
		if f.tamper != nil {
			std, extra = f.tamper(std, extra)
		}
		a, _ := jwt.Signed(sig).Claims(std).Claims(extra).Serialize()
		writeJSON(w, http.StatusOK, map[string]any{"assertion": a, "token_type": "hostzit-signin", "expires_in": 60})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// The whole "Sign in with HostZit" path on EmailZit's side: the button on
// the customer sign-in page, the start, HostZit's page on another site, the
// callback, the assertion, the customer found by UUID and the session — in
// a browser that keeps SameSite. Then everything that must be refused,
// above all a customer whose e-mail address is a staff account's username.
func TestSignInWithHostZit(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	ez := httptest.NewTLSServer(s.Handler())
	defer ez.Close()
	// the panel is reached by its own host name (Settings → Mail server)
	// and port, as PublicPanelURL names it; the browser and the fake
	// HostZit find example.com on 127.0.0.1 (the test certificate names it)
	ezURL := signinPanelAt(t, s, st, ez)
	hz := newFakeHostZit(t)
	hz.redirect = ezURL + signinCallback
	pool := x509.NewCertPool()
	pool.AddCert(ez.Certificate())
	pool.AddCert(hz.srv.Certificate())
	emailzit := siteOfURL(mustParse(t, ezURL))

	if err := st.SavePackage(ctx, &store.Package{Slug: "basic", Name: "Basic", MaxDomains: 1, MaxMailboxes: 5, MaxAliases: 5, StorageMB: 1000, MailboxMB: 100, MaxMailboxMB: 500, SendPerHour: 10, SendPerDay: 50, CustomerPerHour: 20, RcptPerMsg: 10}); err != nil {
		t.Fatal(err)
	}
	api, _, err := st.CreateAPIToken(ctx, "portal", store.Scopes, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	const id1 = "5d26365a-3214-4a9a-8c66-c7b8acba3f13"
	const ghost = "7f48587c-5436-4c1c-8e7a-e9d0aecc5135" // a customer HostZit has and EmailZit does not
	if c, m := call(t, h, "POST", "/api/v1/customers", api, `{"id":"`+id1+`","username":"shopper","name":"Shop","email":"boss@example.com","package":"basic"}`); c != 201 {
		t.Fatalf("customer: %d %v", c, m)
	}
	// a staff account whose username is the customer's e-mail address
	boss, err := st.CreateUser(ctx, store.NewUser{Username: "boss@example.com", Password: "a staff passphrase 1", Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	// the link: paired (its HostZit got an ezt_ token), all customers
	_, ezt, err := st.CreateAPIToken(ctx, "HostZit (paired)", store.Scopes, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	l := &store.HostZitLink{URL: hz.srv.URL, ServerName: "h1.test", Token: st.SealSecret("hostzit.token", hz.token), Insecure: true, ScopeAll: true, TokenID: ezt.ID, Pin: certPinOf(hz.srv.Certificate())}
	if err := st.SaveHostZitLink(ctx, l); err != nil {
		t.Fatal(err)
	}
	// a link typed in by hand: never a button
	if err := st.SaveHostZitLink(ctx, &store.HostZitLink{URL: "https://hand.test:8442", Token: st.SealSecret("hostzit.token", "hzt_x"), ScopeAll: true}); err != nil {
		t.Fatal(err)
	}

	// 1. the button: shown once HostZit said it offers the sign-in
	br := newSigninBrowser(t, pool)
	if _, page, _ := br.open(emailzit, ezURL+"/login"); strings.Contains(page, "/login/hostzit") {
		t.Fatal("a button before HostZit was asked")
	}
	if d, err := s.refreshSignin(ctx, l); err != nil || !d.OK || d.ClientID != hz.clientID {
		t.Fatalf("details: %v %+v", err, d)
	}
	hand, _ := st.HostZitLinkByURL(ctx, "https://hand.test:8442")
	if d, _ := s.refreshSignin(ctx, hand); d.OK || d.Note != signinNoteHand {
		t.Fatalf("hand link: %+v", d)
	}
	_, page, _ := br.open(emailzit, ezURL+"/login")
	btn := regexp.MustCompile(`href="(/login/hostzit\?link=\d+&amp;next=[^"]*)"`).FindStringSubmatch(page)
	if btn == nil || strings.Count(page, "/login/hostzit?") != 1 || !strings.Contains(page, "Sign in with HostZit") {
		t.Fatalf("button: %q", page)
	}
	start := ezURL + html.UnescapeString(btn[1])
	if !strings.Contains(br.open2(emailzit, ezURL+"/mail/login"), "Sign in") {
		t.Fatal("webmail sign-in page")
	}

	// 2. the whole path: start → HostZit (another site) → callback →
	// bounce → the panel, signed in as the customer; the login is made
	hz.subject = id1
	if logins, _ := st.CustomerUsers(ctx, id1); len(logins) != 0 {
		t.Fatal("the customer has a login already")
	}
	code, page, at := br.open(emailzit, start)
	if code != 200 || at.Path != "/" || at.Host != mustParse(t, ezURL).Host {
		t.Fatalf("signed in to: %d %s", code, at)
	}
	logins, _ := st.CustomerUsers(ctx, id1)
	if len(logins) != 1 || logins[0].Username != "shopper" || logins[0].CustomerID != id1 {
		t.Fatalf("login made: %+v", logins)
	}
	who := signedInAs(t, st, br, ezURL)
	if who != "shopper" {
		t.Fatalf("signed in as %q, not the customer's login (page %q)", who, page)
	}
	if !auditHas(t, st, "customer.login.create", "") || !auditHas(t, st, "login", "Sign in with HostZit") {
		t.Fatal("audit entries missing")
	}

	// 3. the callback cannot be replayed: the state cookie is gone
	hz.mu.Lock()
	before := hz.exchanges
	hz.mu.Unlock()
	fresh := newSigninBrowser(t, pool)
	_, _, at = fresh.open(siteOfURL(mustParse(t, hz.srv.URL)), ezURL+signinCallback+"?code=code-x&state=whatever")
	if at.Path != "/login" || signedInAs(t, st, fresh, ezURL) != "" {
		t.Fatalf("callback without a started sign-in: %s", at)
	}
	hz.mu.Lock()
	if hz.exchanges != before {
		t.Fatal("a callback without state reached HostZit's token call")
	}
	hz.mu.Unlock()

	// refusals end on the sign-in page with no session, and the audit log
	// names the reason (the limit of returns per address is reset for each,
	// it has a test of its own below)
	refused := func(name, reason string) {
		t.Helper()
		resetSigninLimits(s)
		b := newSigninBrowser(t, pool)
		_, _, at := b.open(emailzit, start)
		if at.Path != "/login" || signedInAs(t, st, b, ezURL) != "" {
			t.Fatalf("%s: signed in or wrong page %s", name, at)
		}
		if got := lastAudit(t, st, "login.failed"); !strings.Contains(got, "Sign in with HostZit: ") || !strings.Contains(got, reason) {
			t.Fatalf("%s: audit says %q, want %q", name, got, reason)
		}
	}

	// 4. an e-mail address equal to a staff account never reaches staff:
	// HostZit vouching for a customer EmailZit does not have (whose address
	// and username are the staff account's) gets nothing
	hz.subject = ghost
	refused("unknown customer with a staff address", "is not on this server")
	if u, _ := st.UserByID(ctx, boss.ID); u.LastLoginAt != nil {
		t.Fatal("the staff account was signed in")
	}
	hz.subject = id1

	// 5. the assertion must be right
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) { e["nonce"] = "another"; return c, e }
	refused("wrong nonce", "invalid assertion: nonce")
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		c.Audience = jwt.Audience{"ez99999999"}
		return c, e
	}
	refused("another audience", "audience")
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		e["link"] = "ez99999999"
		return c, e
	}
	refused("another link", "invalid assertion: another link")
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		c.Expiry = jwt.NewNumericDate(time.Now().Add(-2 * time.Minute))
		return c, e
	}
	refused("expired", "expired")
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		e["customer_id"] = ghost
		return c, e
	}
	refused("two customers", "invalid assertion: customer")
	hz.tamper = nil
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hz.signWith = other
	refused("another key", "invalid assertion: bad signature")
	hz.signWith, hz.typ = nil, "JWT"
	refused("another type", "invalid assertion: wrong type")
	hz.typ = ""

	// 6. HostZit's own refusal
	hz.refuse = "not_served"
	refused("HostZit refused", "HostZit refused: access_denied not_served")
	hz.refuse = ""

	// 7. a link that does not serve the customer: refused
	if err := st.SetLinkScope(ctx, l.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	refused("link does not serve the customer", "the link does not serve customer")
	if err := st.SetLinkScope(ctx, l.ID, true, nil); err != nil {
		t.Fatal(err)
	}

	// 8. an inactive customer: refused
	if err := st.SetCustomerStatus(ctx, id1, store.CustomerSuspended, "billing"); err != nil {
		t.Fatal(err)
	}
	refused("suspended customer", "is suspended or terminated")
	if err := st.SetCustomerStatus(ctx, id1, store.CustomerActive, ""); err != nil {
		t.Fatal(err)
	}

	// 9. a login staff switched off stays off, and no second one is made
	if err := st.SetCustomerUserDisabled(ctx, id1, logins[0].ID, true); err != nil {
		t.Fatal(err)
	}
	refused("login switched off", "is switched off")
	if l2, _ := st.CustomerUsers(ctx, id1); len(l2) != 1 || !l2[0].Disabled {
		t.Fatalf("a login was made next to the switched-off one: %+v", l2)
	}
	if err := st.SetCustomerUserDisabled(ctx, id1, logins[0].ID, false); err != nil {
		t.Fatal(err)
	}

	// failures never block the address for the sign-in
	if until := s.guard.blocked(ctx, "127.0.0.1"); !until.IsZero() {
		t.Fatal("refused sign-ins with HostZit blocked the address")
	}
	// and it still works
	resetSigninLimits(s)
	b := newSigninBrowser(t, pool)
	if _, _, at := b.open(emailzit, start); at.Path != "/" || signedInAs(t, st, b, ezURL) != "shopper" {
		t.Fatalf("after the refusals: %s", at)
	}
	// the HostZit page says the link offers it, and why the hand link does not
	page = staffPage(t, s, st, "/settings/hostzit")
	if !strings.Contains(page, "Offered to its customers") || !strings.Contains(page, "pair again to offer Sign in with HostZit") {
		t.Fatal("Settings → HostZit does not show the sign-in state")
	}

	// ---- the review of 2026-12-24 ----

	// 10. a HostZit administrator working in the customer's panel ("log in
	// as" there, acting_admin): a session of its own kind, which can work
	// in the panel but cannot choose the first password or change the
	// second factor
	resetSigninLimits(s)
	prev, _ := st.UserByID(ctx, logins[0].ID)
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		e["acting_admin"], e["amr"] = "hzadmin", []string{}
		return c, e
	}
	ba := newSigninBrowser(t, pool)
	if _, _, at := ba.open(emailzit, start); at.Path != "/" || signedInAs(t, st, ba, ezURL) != "shopper" {
		t.Fatalf("acting administrator: %s", at)
	}
	hz.tamper = nil
	actTok := sessionCookieOf(t, ba, ezURL)
	if x, err := st.SessionByToken(ctx, actTok, 0); err != nil || x.Via != store.ViaActing {
		t.Fatalf("the session of an acting administrator: %+v %v", x, err)
	}
	if !auditHas(t, st, "login", "HostZit administrator hzadmin working in the customer's panel") {
		t.Fatal("the audit does not name the acting administrator")
	}
	if code, _ := panelAs(t, s, actTok, http.MethodGet, "/", nil); code != http.StatusOK {
		t.Fatalf("an acting administrator is not let into the panel: %d", code)
	}
	if code, body := panelAs(t, s, actTok, http.MethodGet, "/account", nil); code != http.StatusOK || strings.Contains(body, `action="/account/password"`) ||
		strings.Contains(body, `action="/account/recovery"`) || !strings.Contains(body, "as a HostZit administrator") {
		t.Fatalf("account page of an acting administrator: %d", code)
	}
	for _, p := range []string{"/account/password", "/account/recovery"} {
		code, body := panelAs(t, s, actTok, http.MethodPost, p, url.Values{"password": {"an acting passphrase 1"}, "password2": {"an acting passphrase 1"}, "code": {"123456"}})
		if code != http.StatusForbidden || !strings.Contains(body, "cannot be changed here") {
			t.Fatalf("%s by an acting administrator: %d", p, code)
		}
	}
	if after, _ := st.UserByID(ctx, logins[0].ID); after.MustChangePassword != prev.MustChangePassword || after.TOTPEnabled {
		t.Fatalf("the acting administrator changed the login: %+v", after)
	}
	// the customer's own Sign in with HostZit session is not acting
	if x, _ := st.SessionByToken(ctx, sessionCookieOf(t, b, ezURL), 0); x == nil || x.Via != store.ViaSSO {
		t.Fatalf("the customer's session: %+v", x)
	}

	// 11. a login with EmailZit's own second factor keeps it: without "otp"
	// from HostZit, EmailZit's code follows (also for an acting
	// administrator, who has none); with "otp", the sign-in ends here
	if err := st.SetPendingTOTP(ctx, logins[0].ID, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	if err := st.EnableTOTP(ctx, logins[0].ID, 1, []string{}); err != nil {
		t.Fatal(err)
	}
	for _, acting := range []bool{false, true} {
		resetSigninLimits(s)
		hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
			if acting {
				e["acting_admin"], e["amr"] = "hzadmin", []string{}
			}
			return c, e
		}
		bt := newSigninBrowser(t, pool)
		if _, _, at := bt.open(emailzit, start); at.Path != "/login/2fa" || signedInAs(t, st, bt, ezURL) != "" {
			t.Fatalf("second factor (acting %v): ended on %s", acting, at)
		}
		x, err := st.SessionByToken(ctx, sessionCookieOf(t, bt, ezURL), 0)
		want := store.ViaSSO
		if acting {
			want = store.ViaActing
		}
		if err != nil || x.Stage != store.StageMFA || x.Via != want {
			t.Fatalf("second factor (acting %v): session %+v %v", acting, x, err)
		}
	}
	resetSigninLimits(s)
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		e["amr"] = []string{"pwd", "otp"}
		return c, e
	}
	bo := newSigninBrowser(t, pool)
	if _, _, at := bo.open(emailzit, start); at.Path != "/" || signedInAs(t, st, bo, ezURL) != "shopper" {
		t.Fatalf("with otp from HostZit: %s", at)
	}
	hz.tamper = nil
	if err := st.ResetTwoFactor(ctx, logins[0].ID); err != nil {
		t.Fatal(err)
	}

	// 12. the state, one step at a time: a client that does not follow
	// redirects, so the test holds the cookie and the return address
	hz2 := newFakeHostZit(t)
	hz2.token, hz2.clientID, hz2.redirect, hz2.subject = "hzt_signin_test2", "ez2b3c4d5e", ezURL+signinCallback, id1
	pool.AddCert(hz2.srv.Certificate())
	_, ezt2, err := st.CreateAPIToken(ctx, "HostZit 2 (paired)", store.Scopes, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	l2 := &store.HostZitLink{URL: hz2.srv.URL, ServerName: "h2.test", Token: st.SealSecret("hostzit.token", hz2.token), Insecure: true, ScopeAll: true, TokenID: ezt2.ID, Pin: certPinOf(hz2.srv.Certificate())}
	if err := st.SaveHostZitLink(ctx, l2); err != nil {
		t.Fatal(err)
	}
	if d, err := s.refreshSignin(ctx, l2); err != nil || !d.OK {
		t.Fatalf("link 2: %v %+v", err, d)
	}
	raw := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, DialContext: dialExampleLocal},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(u string, cks ...*http.Cookie) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		for _, c := range cks {
			req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
		resp, err := raw.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(body)
	}
	// begin starts a sign-in at a link and goes through its HostZit: the
	// state cookie and the address HostZit sends the browser back to
	begin := func(link int64) (*http.Cookie, *url.URL) {
		t.Helper()
		r1, _ := get(ezURL + signinStart + "?link=" + strconv.FormatInt(link, 10) + "&next=/")
		var ck *http.Cookie
		for _, c := range r1.Cookies() {
			if c.Name == "__Host-"+signinCookie {
				ck = c
			}
		}
		if r1.StatusCode != http.StatusSeeOther || ck == nil || ck.Path != "/" || !ck.Secure || !ck.HttpOnly || ck.Domain != "" {
			t.Fatalf("start: %d %+v", r1.StatusCode, ck)
		}
		r2, _ := get(r1.Header.Get("Location"))
		back, err := url.Parse(r2.Header.Get("Location"))
		if err != nil || back.Query().Get("code") == "" {
			t.Fatalf("HostZit's answer: %d %s", r2.StatusCode, r2.Header.Get("Location"))
		}
		return ck, back
	}
	// finish opens the return address with the cookie: signed in or not,
	// and the page
	finish := func(ck *http.Cookie, back *url.URL) (bool, string) {
		t.Helper()
		resp, body := get(back.String(), ck)
		for _, c := range resp.Cookies() {
			if c.Name == "__Host-ezsession" && c.Value != "" && c.MaxAge >= 0 {
				x, err := st.SessionByToken(ctx, c.Value, 0)
				return err == nil && x.Stage == store.StageFull, body
			}
		}
		return false, body
	}
	exchanges := func(f *fakeHostZit) int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.exchanges
	}
	with := func(u *url.URL, k, v string) *url.URL {
		c := *u
		q := c.Query()
		q.Set(k, v)
		c.RawQuery = q.Encode()
		return &c
	}

	// a valid cookie with a wrong state: refused before HostZit is asked
	resetSigninLimits(s)
	ck, back := begin(l.ID)
	n := exchanges(hz)
	if ok, _ := finish(ck, with(back, "state", "another-state-0123456789abcdef")); ok || exchanges(hz) != n {
		t.Fatal("a cookie with another state signed in or reached HostZit")
	}
	if got := lastAudit(t, st, "login.failed"); !strings.Contains(got, "invalid state") {
		t.Fatalf("wrong state: audit %q", got)
	}
	// a cookie of link 1 with a code of link 2: the code goes to link 1's
	// HostZit, which does not know it
	ck1, back1 := begin(l.ID)
	_, back2 := begin(l2.ID)
	n1, n2 := exchanges(hz), exchanges(hz2)
	if ok, _ := finish(ck1, with(back1, "code", back2.Query().Get("code"))); ok || exchanges(hz) != n1+1 || exchanges(hz2) != n2 {
		t.Fatalf("a code of link 2 with a cookie of link 1: exchanges %d→%d, %d→%d", n1, exchanges(hz), n2, exchanges(hz2))
	}
	if got := lastAudit(t, st, "login.failed"); !strings.Contains(got, "HostZit refused the code (400)") {
		t.Fatalf("code of another link: audit %q", got)
	}
	// the same cookie and state work once
	ck, back = begin(l.ID)
	if ok, _ := finish(ck, back); !ok {
		t.Fatal("a fresh sign-in failed")
	}
	n = exchanges(hz)
	if ok, _ := finish(ck, back); ok || exchanges(hz) != n {
		t.Fatal("a replayed state signed in again or reached HostZit")
	}
	if got := lastAudit(t, st, "login.failed"); !strings.Contains(got, "already used") {
		t.Fatalf("replay: audit %q", got)
	}
	// the start time is inside the signed value: an old cookie is refused
	// even when the browser still sends it and its state is known
	old := strings.Join([]string{"old-state-0123456789abcdef", "n", "v", strconv.FormatInt(l.ID, 10), hz.clientID, strconv.FormatInt(time.Now().Add(-11*time.Minute).Unix(), 10), "/"}, "|")
	signinStates.put("old-state-0123456789abcdef", time.Now())
	oldCk := &http.Cookie{Name: "__Host-" + signinCookie, Value: url.QueryEscape(old + "|" + stateMAC("hostzit|"+old))}
	if ok, _ := finish(oldCk, mustParse(t, ezURL+signinCallback+"?code=x&state=old-state-0123456789abcdef")); ok {
		t.Fatal("a cookie of 11 minutes ago signed in")
	}
	if got := lastAudit(t, st, "login.failed"); !strings.Contains(got, "took too long") {
		t.Fatalf("old cookie: audit %q", got)
	}

	// 13. the limit of returns per address stops BEFORE the exchange
	resetSigninLimits(s)
	ck, back = begin(l.ID)
	for i := 0; i < signinTriesPerMinute; i++ {
		_, _ = get(ezURL + signinCallback + "?code=x&state=y")
	}
	n = exchanges(hz)
	if ok, _ := finish(ck, back); ok || exchanges(hz) != n || !signinStates.take(back.Query().Get("state"), time.Now()) {
		// the state is still there: nothing was looked at
		t.Fatalf("over the limit: signed in %v, exchanges %d→%d (or the state was used)", ok, n, exchanges(hz))
	}

	// 14. a link that does not check HostZit's certificate (no pin) offers
	// nothing, and a sign-in begun before the switch is refused at its return
	resetSigninLimits(s)
	ck, back = begin(l.ID)
	l.Pin = ""
	if err := st.SaveHostZitLink(ctx, l); err != nil {
		t.Fatal(err)
	}
	n = exchanges(hz)
	if ok, _ := finish(ck, back); ok || exchanges(hz) != n {
		t.Fatal("a link without a checked certificate signed in")
	}
	if got := lastAudit(t, st, "login.failed"); !strings.Contains(got, "no longer checks") {
		t.Fatalf("insecure link: audit %q", got)
	}
	for _, v := range s.hostzitPage(ctx).Links {
		if v.L.ID == l.ID && (v.Signin == nil || v.Signin.OK || v.Signin.Note != signinNoteInsecure) {
			t.Fatalf("Settings → HostZit for an insecure link: %+v", v.Signin)
		}
	}
	for _, bt := range s.signinButtons(ctx) {
		if bt.Link == l.ID {
			t.Fatal("a button for a link without a checked certificate")
		}
	}
	if d, err := s.refreshSignin(ctx, l); err != nil || d.OK || d.Note != signinNoteInsecure {
		t.Fatalf("details of an insecure link: %v %+v", err, d)
	}
	if r1, _ := get(ezURL + signinStart + "?link=" + strconv.FormatInt(l.ID, 10)); r1.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r1.Header.Get("Location"), "/login") {
		t.Fatalf("start at an insecure link: %d %s", r1.StatusCode, r1.Header.Get("Location"))
	}
	l.Pin = certPinOf(hz.srv.Certificate())
	if err := st.SaveHostZitLink(ctx, l); err != nil {
		t.Fatal(err)
	}

	// 15. HostZit may only send customers back to this panel's own host
	// name and port
	for _, bad := range []string{"https://evil.example.com" + ezURL[len("https://example.com"):] + signinCallback, "https://example.com:1" + signinCallback} {
		hz.mu.Lock()
		hz.redirect = bad
		hz.mu.Unlock()
		if d, err := s.refreshSignin(ctx, l); err != nil || d.OK || d.Note != signinNoteHost {
			t.Fatalf("redirect %s: %v %+v", bad, err, d)
		}
	}
	hz.mu.Lock()
	hz.redirect = ezURL + signinCallback
	hz.mu.Unlock()
	if d, err := s.refreshSignin(ctx, l); err != nil || !d.OK {
		t.Fatalf("own redirect again: %v %+v", err, d)
	}
}

// signinPanelAt makes the panel's public address https://example.com:<port
// of ez>: the mail host name and the listen address PublicPanelURL uses.
func signinPanelAt(t *testing.T, s *Server, st *store.Store, ez *httptest.Server) string {
	t.Helper()
	m := defaultMail()
	m.Hostname = "example.com"
	if err := st.SetSetting(context.Background(), settingMail, m); err != nil {
		t.Fatal(err)
	}
	s.RunningMgmt = ez.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(s.RunningMgmt)
	return "https://example.com:" + port
}

// dialExampleLocal finds example.com on 127.0.0.1 (the test certificate of
// httptest names both).
func dialExampleLocal(ctx context.Context, network, addr string) (net.Conn, error) {
	if h, p, err := net.SplitHostPort(addr); err == nil && h == "example.com" {
		addr = net.JoinHostPort("127.0.0.1", p)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// certPinOf is the pin of a certificate as a pairing code carries it.
func certPinOf(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// resetSigninLimits forgets the starts and returns counted per address.
func resetSigninLimits(s *Server) {
	s.apiRate.mu.Lock()
	defer s.apiRate.mu.Unlock()
	for k := range s.apiRate.hits {
		if strings.HasPrefix(k, "hzsignin-") {
			delete(s.apiRate.hits, k)
		}
	}
}

// lastAudit is the detail of the newest audit entry of an action.
func lastAudit(t *testing.T, st *store.Store, action string) string {
	t.Helper()
	list, err := st.AuditEntries(context.Background(), store.AuditFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if e.Action == action {
			return e.Detail
		}
	}
	return ""
}

// sessionCookieOf is the value of the browser's EmailZit session cookie.
func sessionCookieOf(t *testing.T, b *signinBrowser, base string) string {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	ck := b.cookies[siteOfURL(mustParse(t, base))]["__Host-ezsession"]
	if ck == nil {
		t.Fatal("no session cookie")
	}
	return ck.Value
}

// panelAs opens a page of the panel with a session (the plain-HTTP cookie
// name, as on the dev listener) and returns the status and the page.
func panelAs(t *testing.T, s *Server, tok, method, path string, form url.Values) (int, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, path, body)
	r.RemoteAddr = "127.0.0.1:1234"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://example.com")
	}
	r.AddCookie(&http.Cookie{Name: "ezsession", Value: tok})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// The pieces of the review fixes on their own: single-use states, the
// panel's own host and the certificate check of a link.
func TestSigninPieces(t *testing.T) {
	st := &signinStateStore{m: map[string]time.Time{}}
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if !st.put("a", now) || !st.take("a", now.Add(time.Minute)) || st.take("a", now.Add(time.Minute)) {
		t.Fatal("a state works once")
	}
	if !st.put("b", now) || st.take("b", now.Add(signinStateTTL+time.Second)) {
		t.Fatal("a state runs out")
	}
	st.put("c", now)
	st.put("d", now.Add(signinStateTTL+time.Minute)) // sweeps c
	if _, ok := st.m["c"]; ok {
		t.Fatal("old states are not swept")
	}

	pin := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	for _, c := range []struct {
		insecure bool
		pin      string
		want     bool
	}{{false, "", true}, {false, pin, true}, {true, pin, true}, {true, "", false}, {true, "bm9wZQ==", false}} {
		if got := signinCertChecked(&store.HostZitLink{Insecure: c.insecure, Pin: c.pin}); got != c.want {
			t.Errorf("insecure %v pin %q: %v", c.insecure, c.pin, got)
		}
	}

	s, stt := testServer(t)
	m := defaultMail()
	m.Hostname = "mail.example.com"
	if err := stt.SetSetting(context.Background(), settingMail, m); err != nil {
		t.Fatal(err)
	}
	s.RunningMgmt = "0.0.0.0:8444"
	for host, want := range map[string]bool{"mail.example.com:8444": true, "MAIL.example.com:8444": true, "mail.example.com.:8444": true,
		"mail.example.com": false, "mail.example.com:8443": false, "evil.example.com:8444": false, "example.com:8444": false, "": false} {
		if got := s.ownPanelHost(context.Background(), host); got != want {
			t.Errorf("own host %q: %v", host, got)
		}
	}
}

// open2 opens a page and returns its text.
func (b *signinBrowser) open2(from, target string) string {
	_, p, _ := b.open(from, target)
	return p
}

// signedInAs is the username the browser's EmailZit session belongs to
// ("" = none): its session cookie, looked up in the store.
func signedInAs(t *testing.T, st *store.Store, b *signinBrowser, base string) string {
	t.Helper()
	b.mu.Lock()
	ck := b.cookies[siteOfURL(mustParse(t, base))]["__Host-ezsession"]
	b.mu.Unlock()
	if ck == nil {
		return ""
	}
	x, err := st.SessionByToken(context.Background(), ck.Value, 0)
	if err != nil || x.Stage != store.StageFull {
		return ""
	}
	u, err := st.UserByID(context.Background(), x.UserID)
	if err != nil {
		return ""
	}
	return u.Username
}

// staffPage is a page of the panel as an administrator.
func staffPage(t *testing.T, s *Server, st *store.Store, path string) string {
	t.Helper()
	ctx := context.Background()
	u, err := st.CreateUser(ctx, store.NewUser{Username: "signinadmin", Role: store.RoleAdmin, Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.AddCookie(&http.Cookie{Name: "ezsession", Value: tok})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("%s: %d", path, w.Code)
	}
	return w.Body.String()
}

func auditHas(t *testing.T, st *store.Store, action, detail string) bool {
	t.Helper()
	list, err := st.AuditEntries(context.Background(), store.AuditFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		if e.Action == action && strings.Contains(e.Detail, detail) {
			return true
		}
	}
	return false
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
