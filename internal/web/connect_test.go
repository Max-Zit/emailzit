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
		if strings.Contains(line, "Office") && !strings.Contains(line, "href=") {
			t.Errorf("the strict-cookie page shows text of the request: %q", line)
		}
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
	resp, err := cl.Get(srv.URL + connectPath + "?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the Allow page: %d", resp.StatusCode)
	}
	m := regexp.MustCompile(`name="req" value="([^"]+)"`).FindStringSubmatch(string(body))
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
