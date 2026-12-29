package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// A verifier and its challenge (RFC 7636, S256).
const connectVerifier = "a-verifier-of-at-least-fortythree-characters-long-0123456789"

func connectChallenge() string {
	sum := sha256.Sum256([]byte(connectVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// connectQuery is what FullZit puts in the address.
func connectQuery(redirect string) url.Values {
	return url.Values{
		"client":         {"fullzit"},
		"v":              {"1"},
		"name":           {"Office"},
		"redirect_uri":   {redirect},
		"state":          {strings.Repeat("s", 40)},
		"code_challenge": {connectChallenge()},
		"access":         {"read_act"},
	}
}

// TestConnectParamsRefused: everything wrong is refused HERE and never
// redirected anywhere, because a redirect would do what the link asked.
func TestConnectParamsRefused(t *testing.T) {
	good := "https://fullzit.example.com/connect/callback"
	for _, c := range []struct {
		what string
		fix  func(url.Values)
	}{
		{"another product", func(q url.Values) { q.Set("client", "something") }},
		{"another version", func(q url.Values) { q.Set("v", "2") }},
		{"http", func(q url.Values) { q.Set("redirect_uri", "http://fullzit.example.com/connect/callback") }},
		{"another path", func(q url.Values) { q.Set("redirect_uri", "https://fullzit.example.com/evil") }},
		{"a query in the redirect", func(q url.Values) { q.Set("redirect_uri", good+"?x=1") }},
		{"a fragment", func(q url.Values) { q.Set("redirect_uri", good+"#x") }},
		{"user info", func(q url.Values) { q.Set("redirect_uri", "https://a:b@fullzit.example.com/connect/callback") }},
		{"a redirect that is too long", func(q url.Values) {
			q.Set("redirect_uri", "https://"+strings.Repeat("a", 300)+".test/connect/callback")
		}},
		{"a short state", func(q url.Values) { q.Set("state", "short") }},
		{"no challenge", func(q url.Values) { q.Set("code_challenge", "") }},
		{"a challenge of the wrong length", func(q url.Values) { q.Set("code_challenge", "abc") }},
		{"rights we do not know", func(q url.Values) { q.Set("access", "everything") }},
		{"a public key (another product)", func(q url.Values) { q.Set("public_key", "AAAA") }},
		{"something unknown", func(q url.Values) { q.Set("surprise", "1") }},
		{"the same thing twice", func(q url.Values) { q["state"] = []string{strings.Repeat("s", 40), strings.Repeat("t", 40)} }},
	} {
		q := connectQuery(good)
		c.fix(q)
		if _, _, err := checkConnectRequest(q); err == nil {
			t.Errorf("%s was accepted", c.what)
		}
	}
	// and the sound one goes through, with the origin read out of it
	req, name, err := checkConnectRequest(connectQuery(good))
	if err != nil {
		t.Fatalf("a sound request: %v", err)
	}
	if req.Origin != "https://fullzit.example.com" || name != "FullZit" {
		t.Errorf("origin %q, name %q", req.Origin, name)
	}
}

// TestConnectPageNeedsBounceAndSession: the first request from the other
// console gets a fixed page with nothing of the request on it, and the
// page itself is an administrator's.
func TestConnectPageNeedsBounceAndSession(t *testing.T) {
	s, _ := testServer(t)
	h := s.Handler()
	q := connectQuery("https://fullzit.example.com/connect/callback")
	// first request: the strict-cookie page
	code, body := getPage(t, h, connectPath+"?"+q.Encode())
	if code != http.StatusOK {
		t.Fatalf("the first request: %d", code)
	}
	// Nothing of the request is RENDERED on it: no Allow form, and the
	// console's claimed name appears nowhere but inside the link that
	// opens the same address again.
	if strings.Contains(body, `action="/connect"`) {
		t.Error("the strict-cookie page already asks for a decision")
	}
	for _, line := range strings.Split(body, "\n") {
		// The address it opens again carries the request, in the link and
		// in the meta refresh that connect-v1.md 2.2 asks for; nothing of
		// it is RENDERED anywhere else.
		if strings.Contains(line, "Office") && !strings.Contains(line, "href=") && !strings.Contains(line, "http-equiv=\"refresh\"") {
			t.Errorf("the strict-cookie page shows text of the request: %q", line)
		}
	}
	if !strings.Contains(body, `http-equiv="refresh"`) {
		t.Error("the strict-cookie page has no meta refresh (connect-v1.md 2.2)")
	}
	if !strings.Contains(body, "b=1") {
		t.Error("the strict-cookie page does not open the page again")
	}
	// with the marker and no session: the sign-in, not the page
	q.Set("b", "1")
	code, body = getPage(t, h, connectPath+"?"+q.Encode())
	if code != http.StatusSeeOther && !strings.Contains(body, "login") {
		t.Errorf("without a session: %d", code)
	}
	// anything wrong is answered here, not redirected
	bad := connectQuery("https://fullzit.example.com/evil")
	bad.Set("b", "1")
	code, _ = getPage(t, h, connectPath+"?"+bad.Encode())
	if code != http.StatusBadRequest {
		t.Errorf("a bad redirect address: %d, want 400", code)
	}
}

// TestConnectExchange: the code works once, only with the right verifier
// and redirect address, and hands out the tokens of section 6 and nothing
// more.
func TestConnectExchange(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	admin := makeAdmin(t, st, "connectadmin")
	redirect := "https://fullzit.example.com/connect/callback"
	code, err := st.CreateConnectCode(ctx, store.ConnectCode{Client: "fullzit", Name: "Office",
		Origin: "https://fullzit.example.com", RedirectURI: redirect, Challenge: connectChallenge(),
		Access: store.ConnectReadAct, Address: "127.0.0.1", ApproverID: admin})
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) (int, map[string]any) {
		r := httptest.NewRequest("POST", "/api/v1/connect/token", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "127.0.0.1:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var m map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		return w.Code, m
	}
	// a wrong verifier: one and the same 400, and the code is spent
	st2, _ := post(`{"code":"` + code + `","code_verifier":"` + strings.Repeat("x", 50) + `","redirect_uri":"` + redirect + `"}`)
	if st2 != http.StatusBadRequest {
		t.Fatalf("a wrong verifier: %d", st2)
	}
	if c, _ := post(`{"code":"` + code + `","code_verifier":"` + connectVerifier + `","redirect_uri":"` + redirect + `"}`); c != http.StatusBadRequest {
		t.Errorf("the right verifier after a wrong one: %d, want 400", c)
	}
	// a fresh code, exchanged properly
	code, err = st.CreateConnectCode(ctx, store.ConnectCode{Client: "fullzit", Name: "Office",
		Origin: "https://fullzit.example.com", RedirectURI: redirect, Challenge: connectChallenge(),
		Access: store.ConnectReadAct, Address: "127.0.0.1", ApproverID: admin})
	if err != nil {
		t.Fatal(err)
	}
	stc, body := post(`{"code":"` + code + `","code_verifier":"` + connectVerifier + `","redirect_uri":"` + redirect + `"}`)
	if stc != http.StatusOK {
		t.Fatalf("the exchange: %d %v", stc, body)
	}
	readTok, _ := body["read_token"].(string)
	actTok, _ := body["action_token"].(string)
	if readTok == "" || actTok == "" {
		t.Fatalf("no tokens: %v", body)
	}
	if body["instance_id"] == nil || body["expires_at"] == nil {
		t.Errorf("the answer lacks instance_id or expires_at: %v", body)
	}
	if body["service"] != nil {
		t.Errorf("EmailZit has no service user: %v", body["service"])
	}
	// (what a second use of the same code does is its own test:
	// TestConnectCodeReplayEndsConnection - it tears the connection down,
	// so it cannot stand in the middle of this one.)
	// the action token may exactly the calls of section 6
	rec, err := st.APITokenBySecret(ctx, actTok, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{store.ScopeCustomersSuspend: true, store.ScopeMailboxesWrite: true,
		store.ScopeMailboxesOffboard: true, store.ScopeAuditRead: true}
	for _, sc := range rec.Scopes {
		if !want[sc] {
			t.Errorf("the action token also has %s", sc)
		}
		delete(want, sc)
	}
	if len(want) != 0 {
		t.Errorf("the action token lacks %v", want)
	}
	if rec.Has(store.ScopeCustomersWrite) {
		t.Error("the action token has the whole customers:write role")
	}
	// it is limited to the address of the exchange and has an end date
	if len(rec.AllowedIPs) != 1 || rec.AllowedIPs[0] != "127.0.0.1" {
		t.Errorf("the address list: %v", rec.AllowedIPs)
	}
	if rec.ExpiresAt == nil {
		t.Error("the token has no end date")
	}
	if rec.ApproverID != admin {
		t.Errorf("the token does not belong to its approver: %d", rec.ApproverID)
	}
	// connecting again keeps the token records
	code, err = st.CreateConnectCode(ctx, store.ConnectCode{Client: "fullzit", Name: "Office",
		Origin: "https://fullzit.example.com", RedirectURI: redirect, Challenge: connectChallenge(),
		Access: store.ConnectReadAct, Address: "127.0.0.1", ApproverID: admin})
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := post(`{"code":"` + code + `","code_verifier":"` + connectVerifier + `","redirect_uri":"` + redirect + `"}`); c != http.StatusOK {
		t.Fatalf("connecting again: %d", c)
	}
	again, err := st.ConnectClientByOrigin(ctx, "https://fullzit.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if again.ActTokenID != rec.ID {
		t.Error("connecting again made a second token instead of renewing the one that exists")
	}
	// and the old secret stopped working
	if _, err := st.APITokenBySecret(ctx, actTok, "127.0.0.1"); err == nil {
		t.Error("the old secret still works after a renewal")
	}
}

// TestConnectTokenDiesWithApprover: the tokens of a connection end when
// the account that allowed it is disabled or is no longer an
// administrator.
func TestConnectTokenDiesWithApprover(t *testing.T) {
	ctx := context.Background()
	_, st := testServer(t)
	// a second administrator, so the one that leaves may be disabled
	makeAdmin(t, st, "staying")
	admin := makeAdmin(t, st, "leaving")
	tok, _, err := st.CreateAPITokenFull(ctx, store.NewAPIToken{Name: "FullZit test", By: "connect",
		Scopes: []string{store.ScopeRead}, Days: 365, ApproverID: admin})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.APITokenBySecret(ctx, tok, "127.0.0.1"); err != nil {
		t.Fatalf("the fresh token: %v", err)
	}
	if err := st.UpdateUser(ctx, admin, "leaving", store.RoleAdmin, true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.APITokenBySecret(ctx, tok, "127.0.0.1"); err == nil {
		t.Error("the token of a disabled administrator still works")
	}
}

// makeAdmin makes an administrator and returns its id.
func makeAdmin(t *testing.T, st *store.Store, name string) int64 {
	t.Helper()
	u, err := st.CreateUser(context.Background(), store.NewUser{Username: name, DisplayName: name,
		Password: "a-long-lab-password-1", Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// TestConnectCodeReplayEndsConnection: a code presented a second time
// within its two minutes tears the connection down. A code that leaked
// must not quietly leave a working token behind.
func TestConnectCodeReplayEndsConnection(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	admin := makeAdmin(t, st, "replayadmin")
	redirect := "https://replay.example.com/connect/callback"
	origin := "https://replay.example.com"
	newCode := func() string {
		t.Helper()
		c, err := st.CreateConnectCode(ctx, store.ConnectCode{Client: "fullzit", Name: "R", Origin: origin,
			RedirectURI: redirect, Challenge: connectChallenge(), Access: store.ConnectReadAct,
			Address: "127.0.0.1", ApproverID: admin})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	post := func(code string) int {
		r := httptest.NewRequest("POST", "/api/v1/connect/token",
			strings.NewReader(`{"code":"`+code+`","code_verifier":"`+connectVerifier+`","redirect_uri":"`+redirect+`"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "127.0.0.1:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	code := newCode()
	if c := post(code); c != http.StatusOK {
		t.Fatalf("the exchange: %d", c)
	}
	rec, err := st.ConnectClientByOrigin(ctx, origin)
	if err != nil {
		t.Fatal(err)
	}
	tokenID := rec.ReadTokenID
	// the same code again, still inside its two minutes
	if c := post(code); c != http.StatusBadRequest {
		t.Fatalf("the replay: %d, want 400", c)
	}
	if _, err := st.ConnectClientByOrigin(ctx, origin); err == nil {
		t.Error("the connection survived a replayed code")
	}
	var n int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE id=$1`, tokenID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Error("the token of the replayed connection still exists")
	}
}

// TestConnectRequestBelongsToItsAdmin: a stored request can only be
// approved by the administrator the page was shown to, and one
// administrator can never have more than a handful waiting.
func TestConnectRequestBelongsToItsAdmin(t *testing.T) {
	ctx := context.Background()
	_, st := testServer(t)
	a := makeAdmin(t, st, "adminone")
	b := makeAdmin(t, st, "admintwo")
	req := &store.ConnectRequest{ApproverID: a, Client: "fullzit", Origin: "https://x.example.com",
		RedirectURI: "https://x.example.com/connect/callback", State: strings.Repeat("s", 40),
		Challenge: connectChallenge(), Access: store.ConnectRead}
	if err := st.SaveConnectRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConnectRequestByID(ctx, req.ID, a); err != nil {
		t.Errorf("its own administrator: %v", err)
	}
	if _, err := st.ConnectRequestByID(ctx, req.ID, b); err == nil {
		t.Error("another administrator could read the request")
	}
	// opening many links leaves only the newest few
	for i := 0; i < store.ConnectRequestsPerAdmin+5; i++ {
		r := *req
		r.ID = ""
		if err := st.SaveConnectRequest(ctx, &r); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM connect_requests WHERE approver_id=$1`, a).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n > store.ConnectRequestsPerAdmin {
		t.Errorf("%d requests wait for one administrator, at most %d allowed", n, store.ConnectRequestsPerAdmin)
	}
}

// TestConnectFirstConnectionThroughThePage walks the whole first
// connection the way a browser does: the console's link, the Allow page,
// the host the administrator types, and the exchange the console makes
// from an address nobody has seen before.
//
// It exists because every other test here made the code with
// CreateConnectCode and handed it an address of "127.0.0.1", which is
// both a usable host string and the caller's IP in a test - so the page
// could write a HOST into the field the exchange compares with an IP and
// nothing noticed. On a real server that made every first connection fail
// (found in the lab on 2026-12-22).
func TestConnectFirstConnectionThroughThePage(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	s.DevNo2FA = true // the test signs in with the password only
	const pw = "correct horse battery staple"
	if _, err := st.CreateUser(ctx, store.NewUser{Username: "conn", Password: pw, Role: store.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if loc := post(t, cl, srv.URL, "/login", url.Values{"username": {"conn"}, "password": {pw}}); loc != "/" {
		t.Fatalf("the sign-in went to %q", loc)
	}
	redirect := "https://fullzit.example.com/connect/callback"
	q := connectQuery(redirect)
	q.Set("b", "1")
	body := connectAllowPage(t, cl, srv.URL, q)
	m := regexp.MustCompile(`name="req" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("the Allow page carries no request id")
	}
	// The address field is EMPTY for a console nobody knows: the whole
	// point is that the administrator types it.
	if regexp.MustCompile(`name="address" value="[^"]+"`).MatchString(string(body)) {
		t.Error("the address of a console nobody knows is offered for approval")
	}
	// The administrator types the host, as a person would.
	loc := post(t, cl, srv.URL, connectPath, url.Values{"req": {m[1]}, "decision": {"allow"},
		"address": {"fullzit.example.com"}, "password": {pw}})
	if !strings.HasPrefix(loc, redirect+"?") {
		t.Fatalf("Allow went to %q, want the console's callback", loc)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatal("no code came back")
	}
	// The console exchanges it from its own address, which this panel has
	// never seen (a private one: the panel only answers private networks):
	// a first connection is tied to no address yet.
	r := httptest.NewRequest("POST", "/api/v1/connect/token", strings.NewReader(
		`{"code":"`+code+`","code_verifier":"`+connectVerifier+`","redirect_uri":"`+redirect+`"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "192.168.50.9:5555"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("the exchange of a first connection: %d, want 200 (%s)", w.Code, w.Body.String())
	}
	// From now on the connection has an address, and a code of it is of
	// no use from anywhere else.
	c, err := st.ConnectClientByOrigin(ctx, "https://fullzit.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if c.Address != "192.168.50.9" {
		t.Errorf("the connection is tied to %q, want the address it exchanged from", c.Address)
	}
}

// TestConnectCancelNeedsNothingTyped: Cancel must not be held back by the
// fields of the form. The address and the code carry `required`, so
// without formnovalidate the browser refuses to send a cancel until an
// address is typed - the safe answer to a stranger's link would be the
// harder one (seen in Chrome on 2026-12-22).
func TestConnectCancelNeedsNothingTyped(t *testing.T) {
	if !strings.Contains(connectTemplate(t), `value="cancel" formnovalidate`) {
		t.Error("the Cancel button does not skip the checks of the form")
	}
}

func connectTemplate(t *testing.T) string {
	t.Helper()
	b, err := templateFS.ReadFile("templates/connect.html")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestConnectPageIsAdminsOnly: an operator or a viewer gets 403 on the
// page and on the decision, signed out it is the sign-in and afterwards
// the page again.
func TestConnectPageIsAdminsOnly(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	s.DevNo2FA = true
	const pw = "correct horse battery staple"
	for _, r := range []string{store.RoleOperator, store.RoleViewer} {
		if _, err := st.CreateUser(ctx, store.NewUser{Username: "u" + r, Password: pw, Role: r}); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	q := connectQuery("https://fullzit.example.com/connect/callback")
	q.Set("b", "1")
	for _, role := range []string{store.RoleOperator, store.RoleViewer} {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if loc := post(t, cl, srv.URL, "/login", url.Values{"username": {"u" + role}, "password": {pw}}); loc != "/" {
			t.Fatalf("%s signed in to %q", role, loc)
		}
		resp, err := cl.Get(srv.URL + connectPath + "?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("the page for %s: %d, want 403", role, resp.StatusCode)
		}
		if loc := post(t, cl, srv.URL, connectPath, url.Values{"req": {"x"}, "decision": {"allow"}}); loc != "" {
			t.Errorf("%s was sent somewhere by the decision: %q", role, loc)
		}
	}
	// signed out: the sign-in, and it comes back to this page
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get(srv.URL + connectPath + "?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/login?next=") {
		t.Fatalf("signed out: %d %q", resp.StatusCode, loc)
	}
	if next, _ := url.QueryUnescape(strings.TrimPrefix(loc, "/login?next=")); !strings.HasPrefix(next, connectPath) {
		t.Errorf("the sign-in does not come back to the page: %q", next)
	}
}

// connectPostPage posts a form like the browser does and returns the
// status, the page and where it was sent.
func connectPostPage(t *testing.T, c *http.Client, base, path string, form url.Values) (int, string, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", base)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header.Get("Location")
}

// connectSignedIn starts a server with an administrator signed in by
// password.
func connectSignedIn(t *testing.T) (*Server, *store.Store, *httptest.Server, *http.Client, int64) {
	t.Helper()
	s, st := testServer(t)
	s.DevNo2FA = true
	u, err := st.CreateUser(context.Background(), store.NewUser{Username: "conn", Password: connectPW, Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if loc := post(t, cl, srv.URL, "/login", url.Values{"username": {"conn"}, "password": {connectPW}}); loc != "/" {
		t.Fatalf("the sign-in went to %q", loc)
	}
	return s, st, srv, cl, u.ID
}

const connectPW = "correct horse battery staple"

// connectPage opens the Allow page and returns it with its request id
// ("" when it has no form).
// connectAllowPage opens the page the way a browser does: the checked
// request is saved and the browser is sent to the clean address, which
// carries nothing but the id. It insists on exactly that, because the
// whole point of not printing the address of an unknown console is lost
// if the administrator can read it out of the address bar (0.20, F3).
func connectAllowPage(t *testing.T, cl *http.Client, base string, q url.Values) string {
	t.Helper()
	resp, err := cl.Get(base + connectPath + "?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the checked request was not saved and sent on: %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if strings.Contains(loc, "redirect_uri") || strings.Contains(loc, "://") {
		t.Fatalf("the clean address still carries what the console sent: %q", loc)
	}
	resp, err = cl.Get(base + loc)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the Allow page: %d", resp.StatusCode)
	}
	return string(b)
}

func connectPage(t *testing.T, cl *http.Client, base, redirect string) (string, string) {
	t.Helper()
	q := connectQuery(redirect)
	q.Set("b", "1")
	b := connectAllowPage(t, cl, base, q)
	id := ""
	if m := regexp.MustCompile(`name="req" value="([^"]+)"`).FindStringSubmatch(string(b)); m != nil {
		id = m[1]
	}
	return string(b), id
}

// TestConnectWrongAddressKeepsTheForm: the typed address is compared with
// host and port, the hint says the port belongs to it, and a wrong address
// or a wrong password shows the form again with the error and what was
// typed (0.17 lost the form after a wrong address). The wrong password
// still counts toward the sign-in block, and the same request can then be
// allowed.
func TestConnectWrongAddressKeepsTheForm(t *testing.T) {
	s, _, srv, cl, _ := connectSignedIn(t)
	const redirect = "https://fz.example.com:8443/connect/callback"
	page, id := connectPage(t, cl, srv.URL, redirect)
	if id == "" || !strings.Contains(page, "A port other than 443 is part of the address, for example console.example.com:8443.") {
		t.Fatalf("the page has no form or no word about the port:\n%s", page)
	}
	if strings.Contains(page, "Office") {
		t.Error("the name the console sent is shown for a console nobody knows")
	}
	form := func(body, typed string) bool {
		return strings.Contains(body, `action="/connect"`) && strings.Contains(body, `name="req" value="`+id+`"`) &&
			strings.Contains(body, `name="address" value="`+typed+`"`) && strings.Contains(body, `name="password"`)
	}
	for _, typed := range []string{"fz.example.com", "https://fz.example.com", "fz.example.com:443", "fz.example.com:9443", "fz.example.com:8443.evil.example"} {
		st, body, loc := connectPostPage(t, cl, srv.URL, connectPath, url.Values{"req": {id}, "decision": {"allow"}, "address": {typed}, "password": {connectPW}})
		if st != http.StatusBadRequest || loc != "" || !form(body, typed) || !strings.Contains(body, "That is not the address the console wants to be sent back to.") {
			t.Fatalf("typed %q: %d %q, form shown again: %v", typed, st, loc, form(body, typed))
		}
	}
	s.guard.mu.Lock()
	before := len(s.guard.users["conn"])
	s.guard.mu.Unlock()
	st, body, loc := connectPostPage(t, cl, srv.URL, connectPath, url.Values{"req": {id}, "decision": {"allow"}, "address": {"fz.example.com:8443"}, "password": {"wrong password 1234"}})
	if st != http.StatusUnauthorized || loc != "" || !form(body, "fz.example.com:8443") || !strings.Contains(body, "The password is wrong.") {
		t.Fatalf("a wrong password: %d %q:\n%s", st, loc, body)
	}
	s.guard.mu.Lock()
	after := len(s.guard.users["conn"])
	s.guard.mu.Unlock()
	if after != before+1 {
		t.Errorf("the wrong password was not counted: %d → %d", before, after)
	}
	_, _, loc = connectPostPage(t, cl, srv.URL, connectPath, url.Values{"req": {id}, "decision": {"allow"}, "address": {"https://FZ.example.com:8443/"}, "password": {connectPW}})
	if !strings.HasPrefix(loc, redirect+"?code=") {
		t.Fatalf("Allow with the port went to %q", loc)
	}
}

// TestConnectNotFromItsOwnSignIn: an unknown console cannot be allowed
// from a session its own company sign-in made (issuer origin = redirect
// origin): no form on the page, 403 on a post. A known console can, and
// so can another provider, another port or a password session. The name
// the console sent is shown only for a known console.
func TestConnectNotFromItsOwnSignIn(t *testing.T) {
	ctx := context.Background()
	_, st, srv, cl, uid := connectSignedIn(t)
	const known = "https://fullzit.example.com/connect/callback"
	const redirect = "https://fz2.example.com/connect/callback"
	if err := st.SaveConnectClient(ctx, &store.ConnectClient{Client: "fullzit", Name: "Office", Origin: "https://fullzit.example.com",
		RedirectURI: known, Address: "127.0.0.1", Access: store.ConnectRead, ApproverID: uid}); err != nil {
		t.Fatal(err)
	}
	if page, _ := connectPage(t, cl, srv.URL, known); !strings.Contains(page, "It calls itself Office (FullZit)") {
		t.Error("the name is not shown for a known console")
	}
	_, id := connectPage(t, cl, srv.URL, redirect) // opened before: a crafted post later
	xs, err := st.UserSessions(ctx, uid)
	if err != nil || len(xs) == 0 {
		t.Fatal(xs, err)
	}
	for i := range xs {
		if err := st.SetSessionVia(ctx, &xs[i], store.ViaCompany); err != nil {
			t.Fatal(err)
		}
	}
	issuer := func(iss string) {
		t.Helper()
		if err := st.SetSetting(ctx, settingOIDC, OIDCSettings{Issuer: iss, ClientID: "emailzit"}); err != nil {
			t.Fatal(err)
		}
	}
	const refusal = "a console may not approve itself"
	refused := func(iss, redirect string) bool {
		t.Helper()
		issuer(iss)
		page, pid := connectPage(t, cl, srv.URL, redirect)
		if strings.Contains(page, refusal) != (pid == "") {
			t.Fatalf("issuer %q: the sentence and the form disagree:\n%s", iss, page)
		}
		return pid == ""
	}
	for _, iss := range []string{"https://fz2.example.com", "https://FZ2.example.com/realms/main", "https://fz2.example.com:443/oidc", ""} {
		if !refused(iss, redirect) {
			t.Fatalf("issuer %q: Allow offered from the console's own sign-in", iss)
		}
	}
	code, body, loc := connectPostPage(t, cl, srv.URL, connectPath, url.Values{"req": {id}, "decision": {"allow"}, "address": {"fz2.example.com"}, "password": {connectPW}})
	if code != http.StatusForbidden || loc != "" || !strings.Contains(body, refusal) || strings.Contains(body, `name="password"`) {
		t.Fatalf("a post from the console's own sign-in: %d %q", code, loc)
	}
	var n int
	if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='connect.refused' AND detail LIKE '%company sign-in of that console%'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the refusal is not in the audit log: %d %v", n, err)
	}
	// a known console may be renewed from it
	if refused("https://fullzit.example.com", known) {
		t.Error("a known console was refused")
	}
	for _, iss := range []string{"https://login.example.com", "https://fz2.example.com:8443", "http://fz2.example.com"} {
		if refused(iss, redirect) {
			t.Fatalf("issuer %q: refused although it is another origin", iss)
		}
	}
	issuer("https://login.example.com")
	if _, _, loc := connectPostPage(t, cl, srv.URL, connectPath, url.Values{"req": {id}, "decision": {"allow"}, "address": {"fz2.example.com"}, "password": {connectPW}}); !strings.HasPrefix(loc, redirect+"?code=") {
		t.Fatalf("Allow with another provider went to %q", loc)
	}
	// a password session of the same administrator may allow it
	issuer("https://fz2.example.com")
	jar, _ := cookiejar.New(nil)
	pw := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if loc := post(t, pw, srv.URL, "/login", url.Values{"username": {"conn"}, "password": {connectPW}}); loc != "/" {
		t.Fatalf("the sign-in went to %q", loc)
	}
	_, pid := connectPage(t, pw, srv.URL, redirect)
	if pid == "" {
		t.Fatal("a password session gets no form")
	}
	if _, _, loc := connectPostPage(t, pw, srv.URL, connectPath, url.Values{"req": {pid}, "decision": {"allow"}, "address": {"fz2.example.com"}, "password": {connectPW}}); !strings.HasPrefix(loc, redirect+"?code=") {
		t.Fatalf("Allow from a password session went to %q", loc)
	}
}

// TestConnectCompanySessionMarked: the company sign-in marks its session,
// and the mark survives the second factor (a new session token).
func TestConnectCompanySessionMarked(t *testing.T) {
	ctx := context.Background()
	_, st := testServer(t)
	uid := makeAdmin(t, st, "marked")
	tok, x, err := st.CreateSession(ctx, uid, store.StageMFA, store.MFATimeout, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSessionVia(ctx, x, store.ViaCompany); err != nil {
		t.Fatal(err)
	}
	y, err := st.SessionByToken(ctx, tok, 0)
	if err != nil || y.Via != store.ViaCompany {
		t.Fatalf("the mark is not stored: %v %v", y, err)
	}
	full, err := st.PromoteSession(ctx, y, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if z, err := st.SessionByToken(ctx, full, 0); err != nil || z.Via != store.ViaCompany || z.Stage != store.StageFull {
		t.Fatalf("the promoted session lost the mark: %v %v", z, err)
	}
	// the real callback marks both ways in: the provider's second factor
	// trusted (a full session at once) and EmailZit's own second factor
	// following (the waiting session, whose mark PromoteSession keeps)
	s2, st2 := testServer(t)
	f := newFakeIdP(t)
	boss, err := st2.CreateUser(ctx, store.NewUser{Username: "boss@corp.test", Password: connectPW, Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.SetSetting(ctx, settingOIDC, OIDCSettings{Issuer: f.srv.URL, ClientID: "emailzit", ClientSecret: st2.SealSecret("oidc.secret", "s"), TrustMFA: true}); err != nil {
		t.Fatal(err)
	}
	panel := httptest.NewServer(s2.Handler())
	defer panel.Close()
	for _, amr := range [][]string{{"pwd", "mfa"}, {"pwd"}} {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Get(panel.URL + "/login/oidc?next=/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		lu, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.nonce, f.email, f.amr = lu.Query().Get("nonce"), "boss@corp.test", amr
		f.mu.Unlock()
		if _, err := st2.Pool().Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, boss.ID); err != nil {
			t.Fatal(err)
		}
		resp, err = c.Get(panel.URL + "/login/oidc/callback?state=" + url.QueryEscape(lu.Query().Get("state")) + "&code=abc")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		var stage, via string
		if err := st2.Pool().QueryRow(ctx, `SELECT stage, via FROM sessions WHERE user_id=$1`, boss.ID).Scan(&stage, &via); err != nil {
			t.Fatalf("amr %v: no session after the company sign-in: %v", amr, err)
		}
		if via != store.ViaCompany {
			t.Errorf("amr %v: the %s session is marked %q, want %q", amr, stage, via, store.ViaCompany)
		}
	}
}

// TestConnectAnUnknownConsoleKeepsItsAddressOffThePage: the Allow page of
// a console this panel has never seen must not print the address the link
// claims. Until 0.19 it stood in bold right above the field whose own
// hint says to type the address "as YOU know it, not as the link claims",
// so it could simply be copied down and the one check that catches a link
// somebody was sent was worth nothing. A known console still shows its
// address: there the panel, not the link, is the source.
func TestConnectAnUnknownConsoleKeepsItsAddressOffThePage(t *testing.T) {
	ctx := context.Background()
	_, st, srv, cl, uid := connectSignedIn(t)
	const stranger = "https://stranger.example.com/connect/callback"
	page, id := connectPage(t, cl, srv.URL, stranger)
	if id == "" {
		t.Fatal("no form on the page of an unknown console")
	}
	if strings.Contains(page, "stranger.example.com") {
		t.Error("the page of an unknown console prints the address the link claims")
	}
	if !strings.Contains(page, "never seen it before") {
		t.Error("the page does not say that the console is unknown")
	}
	// A known console: the address comes from this panel's own record, so
	// it is shown and filled in.
	const known = "https://fullzit.example.com/connect/callback"
	if err := st.SaveConnectClient(ctx, &store.ConnectClient{Client: "fullzit", Name: "Office",
		Origin: "https://fullzit.example.com", RedirectURI: known, Address: "127.0.0.1",
		Access: store.ConnectRead, ApproverID: uid}); err != nil {
		t.Fatal(err)
	}
	if page, _ = connectPage(t, cl, srv.URL, known); !strings.Contains(page, "fullzit.example.com") {
		t.Error("the address of a console this panel knows is not shown")
	}
}

// TestConnectASavedRequestIsOnlyItsOwnAdministrators: the clean address
// carries an id, so the id must give nothing away - another administrator
// and a made-up id get the same answer.
func TestConnectASavedRequestIsOnlyItsOwnAdministrators(t *testing.T) {
	ctx := context.Background()
	_, st, srv, cl, _ := connectSignedIn(t)
	_, id := connectPage(t, cl, srv.URL, "https://stranger.example.com/connect/callback")
	if id == "" {
		t.Fatal("no request id")
	}
	if _, err := st.CreateUser(ctx, store.NewUser{Username: "other", Password: connectPW, Role: store.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	other := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if loc := post(t, other, srv.URL, "/login", url.Values{"username": {"other"}, "password": {connectPW}}); loc != "/" {
		t.Fatalf("the second administrator signed in to %q", loc)
	}
	for _, try := range []string{id, "made-up"} {
		resp, err := other.Get(srv.URL + connectPath + "?req=" + url.QueryEscape(try))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || strings.Contains(string(b), "stranger.example.com") {
			t.Errorf("req=%s for another administrator: %d", try, resp.StatusCode)
		}
	}
}
