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
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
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
		c: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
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
	hz := newFakeHostZit(t)
	hz.redirect = ez.URL + signinCallback
	pool := x509.NewCertPool()
	pool.AddCert(ez.Certificate())
	pool.AddCert(hz.srv.Certificate())
	emailzit := siteOfURL(mustParse(t, ez.URL))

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
	l := &store.HostZitLink{URL: hz.srv.URL, ServerName: "h1.test", Token: st.SealSecret("hostzit.token", hz.token), Insecure: true, ScopeAll: true, TokenID: ezt.ID}
	if err := st.SaveHostZitLink(ctx, l); err != nil {
		t.Fatal(err)
	}
	// a link typed in by hand: never a button
	if err := st.SaveHostZitLink(ctx, &store.HostZitLink{URL: "https://hand.test:8442", Token: st.SealSecret("hostzit.token", "hzt_x"), ScopeAll: true}); err != nil {
		t.Fatal(err)
	}

	// 1. the button: shown once HostZit said it offers the sign-in
	br := newSigninBrowser(t, pool)
	if _, page, _ := br.open(emailzit, ez.URL+"/login"); strings.Contains(page, "/login/hostzit") {
		t.Fatal("a button before HostZit was asked")
	}
	if d, err := s.refreshSignin(ctx, l); err != nil || !d.OK || d.ClientID != hz.clientID {
		t.Fatalf("details: %v %+v", err, d)
	}
	hand, _ := st.HostZitLinkByURL(ctx, "https://hand.test:8442")
	if d, _ := s.refreshSignin(ctx, hand); d.OK || d.Note != signinNoteHand {
		t.Fatalf("hand link: %+v", d)
	}
	_, page, _ := br.open(emailzit, ez.URL+"/login")
	btn := regexp.MustCompile(`href="(/login/hostzit\?link=\d+&amp;next=[^"]*)"`).FindStringSubmatch(page)
	if btn == nil || strings.Count(page, "/login/hostzit?") != 1 || !strings.Contains(page, "Sign in with HostZit") {
		t.Fatalf("button: %q", page)
	}
	start := ez.URL + html.UnescapeString(btn[1])
	if !strings.Contains(br.open2(emailzit, ez.URL+"/mail/login"), "Sign in") {
		t.Fatal("webmail sign-in page")
	}

	// 2. the whole path: start → HostZit (another site) → callback →
	// bounce → the panel, signed in as the customer; the login is made
	hz.subject = id1
	if logins, _ := st.CustomerUsers(ctx, id1); len(logins) != 0 {
		t.Fatal("the customer has a login already")
	}
	code, page, at := br.open(emailzit, start)
	if code != 200 || at.Path != "/" || at.Host != mustParse(t, ez.URL).Host {
		t.Fatalf("signed in to: %d %s", code, at)
	}
	logins, _ := st.CustomerUsers(ctx, id1)
	if len(logins) != 1 || logins[0].Username != "shopper" || logins[0].CustomerID != id1 {
		t.Fatalf("login made: %+v", logins)
	}
	who := signedInAs(t, st, br, ez.URL)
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
	_, _, at = fresh.open(siteOfURL(mustParse(t, hz.srv.URL)), ez.URL+signinCallback+"?code=code-x&state=whatever")
	if at.Path != "/login" || signedInAs(t, st, fresh, ez.URL) != "" {
		t.Fatalf("callback without a started sign-in: %s", at)
	}
	hz.mu.Lock()
	if hz.exchanges != before {
		t.Fatal("a callback without state reached HostZit's token call")
	}
	hz.mu.Unlock()

	// refusals end on the sign-in page with no session
	refused := func(name string) {
		t.Helper()
		b := newSigninBrowser(t, pool)
		_, _, at := b.open(emailzit, start)
		if at.Path != "/login" || signedInAs(t, st, b, ez.URL) != "" {
			t.Fatalf("%s: signed in or wrong page %s", name, at)
		}
	}

	// 4. an e-mail address equal to a staff account never reaches staff:
	// HostZit vouching for a customer EmailZit does not have (whose address
	// and username are the staff account's) gets nothing
	hz.subject = ghost
	refused("unknown customer with a staff address")
	if u, _ := st.UserByID(ctx, boss.ID); u.LastLoginAt != nil {
		t.Fatal("the staff account was signed in")
	}
	hz.subject = id1

	// 5. the assertion must be right
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) { e["nonce"] = "another"; return c, e }
	refused("wrong nonce")
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		c.Audience = jwt.Audience{"ez99999999"}
		return c, e
	}
	refused("another audience")
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		e["link"] = "ez99999999"
		return c, e
	}
	refused("another link")
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		c.Expiry = jwt.NewNumericDate(time.Now().Add(-2 * time.Minute))
		return c, e
	}
	refused("expired")
	hz.tamper = func(c jwt.Claims, e map[string]any) (jwt.Claims, map[string]any) {
		e["customer_id"] = ghost
		return c, e
	}
	refused("two customers")
	hz.tamper = nil
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hz.signWith = other
	refused("another key")
	hz.signWith, hz.typ = nil, "JWT"
	refused("another type")
	hz.typ = ""

	// 6. HostZit's own refusal
	hz.refuse = "not_served"
	refused("HostZit refused")
	hz.refuse = ""

	// 7. a link that does not serve the customer: refused
	if err := st.SetLinkScope(ctx, l.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	refused("link does not serve the customer")
	if err := st.SetLinkScope(ctx, l.ID, true, nil); err != nil {
		t.Fatal(err)
	}

	// 8. an inactive customer: refused
	if err := st.SetCustomerStatus(ctx, id1, store.CustomerSuspended, "billing"); err != nil {
		t.Fatal(err)
	}
	refused("suspended customer")
	if err := st.SetCustomerStatus(ctx, id1, store.CustomerActive, ""); err != nil {
		t.Fatal(err)
	}

	// 9. a login staff switched off stays off, and no second one is made
	if err := st.SetCustomerUserDisabled(ctx, id1, logins[0].ID, true); err != nil {
		t.Fatal(err)
	}
	refused("login switched off")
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
	b := newSigninBrowser(t, pool)
	if _, _, at := b.open(emailzit, start); at.Path != "/" || signedInAs(t, st, b, ez.URL) != "shopper" {
		t.Fatalf("after the refusals: %s", at)
	}
	// the HostZit page says the link offers it, and why the hand link does not
	page = staffPage(t, s, st, "/settings/hostzit")
	if !strings.Contains(page, "Offered to its customers") || !strings.Contains(page, "pair again to offer Sign in with HostZit") {
		t.Fatal("Settings → HostZit does not show the sign-in state")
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
