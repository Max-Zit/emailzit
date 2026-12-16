package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/netacl"
	"github.com/max-zit/emailzit/internal/store"
)

// pairWith pairs this EmailZit with a HostZit and returns its answer.
func pairWith(t *testing.T, s *Server, url, name, addr string) (token string, relayUser, relayPass string) {
	t.Helper()
	return pairWithScope(t, s, url, name, addr, true, nil)
}

// pairWithScope pairs with the scope the administrator chose for the code.
func pairWithScope(t *testing.T, s *Server, url, name, addr string, all bool, customers []string) (token string, relayUser, relayPass string) {
	t.Helper()
	code, _, err := s.NewPairingCode(context.Background(), "admin", all, customers)
	if err != nil {
		t.Fatal(err)
	}
	return pairAnswer(t, askPairing(t, s, code, url, name, addr), url)
}

// repairWith pairs the link id again with a code made by "Pair again".
func repairWith(t *testing.T, s *Server, id int64, url, name, addr string) (token string, relayUser, relayPass string) {
	t.Helper()
	code, _, err := s.NewRepairCode(context.Background(), "admin", id)
	if err != nil {
		t.Fatal(err)
	}
	return pairAnswer(t, askPairing(t, s, code, url, name, addr), url)
}

// askPairing sends the pairing request of a HostZit with the code.
func askPairing(t *testing.T, s *Server, code, url, name, addr string) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, pairingPrefix))
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	payload := `{"hostzit_url":"` + url + `","server_name":"` + name + `","addresses":["` + addr + `"],"pin":"pin-of-` + name + `"}`
	r := httptest.NewRequest(http.MethodPost, "/api/v1/link/hostzit", strings.NewReader(payload))
	r.Header.Set("Authorization", "Pairing "+body.Secret)
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = addr + ":50000"
	local := &net.TCPAddr{IP: net.ParseIP("213.136.66.211"), Port: 8444}
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(local)))
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// pairAnswer reads a successful pairing answer.
func pairAnswer(t *testing.T, w *httptest.ResponseRecorder, url string) (token string, relayUser, relayPass string) {
	t.Helper()
	if w.Code != http.StatusCreated {
		t.Fatalf("pairing with %s answered %d: %s", url, w.Code, w.Body.String())
	}
	var out struct {
		Token string `json:"api_token"`
		Relay struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"relay"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Token, out.Relay.Username, out.Relay.Password
}

// linkServer is an EmailZit that takes mail and answers every address, so
// two HostZit servers can pair with it.
func linkServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	s, st := testServer(t)
	s.Mail = &stubMail{}
	if err := st.SetSetting(context.Background(), settingMail, MailSettings{Hostname: "mail.example.net", MaxMessageMB: 25}); err != nil {
		t.Fatal(err)
	}
	all, err := netacl.Parse([]string{"0.0.0.0/0", "::/0"})
	if err != nil {
		t.Fatal(err)
	}
	s.MgmtACL.Set(all)
	return s, st
}

// Two HostZit servers on one EmailZit (INTEGRATION.md E7–E9): the second
// pairing adds a link instead of replacing the first, both keep their own
// token and relay login, pairing again with the same address replaces only
// that link, and an unlink ends only the link of the token it carries.
func TestTwoHostZitLinks(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)

	tokenA, userA, passA := pairWith(t, s, "https://h1.example.net:8442", "h1", "144.91.79.144")
	tokenB, userB, passB := pairWith(t, s, "https://h2.example.net:8442", "h2", "203.0.113.7")
	if userA == userB {
		t.Fatalf("both links got the relay login %q", userA)
	}
	links, err := st.HostZitLinks(ctx)
	if err != nil || len(links) != 2 {
		t.Fatalf("the links are %+v (%v)", links, err)
	}
	// the first link is untouched by the second pairing
	if _, _, err := st.CheckRelayLogin(ctx, userA, passA); err != nil {
		t.Errorf("the relay login of the first link stopped working: %v", err)
	}
	if _, err := st.APITokenBySecret(ctx, tokenA, "144.91.79.144"); err != nil {
		t.Errorf("the token of the first link stopped working: %v", err)
	}
	if _, _, err := st.CheckRelayLogin(ctx, userB, passB); err != nil {
		t.Errorf("the relay login of the second link does not work: %v", err)
	}

	// pairing the FIRST link again ("Pair again") replaces only that link
	first, err := st.HostZitLinkByURL(ctx, "https://h1.example.net:8442")
	if err != nil {
		t.Fatal(err)
	}
	tokenA2, userA2, passA2 := repairWith(t, s, first.ID, "https://h1.example.net:8442", "h1", "144.91.79.144")
	if links, err := st.HostZitLinks(ctx); err != nil || len(links) != 2 {
		t.Fatalf("after pairing again the links are %+v (%v)", links, err)
	}
	if _, err := st.APITokenBySecret(ctx, tokenA, "144.91.79.144"); err == nil {
		t.Error("the old token of that link still works")
	}
	if _, _, err := st.CheckRelayLogin(ctx, userA, passA); err == nil {
		t.Error("the old relay login of that link still works")
	}
	if _, _, err := st.CheckRelayLogin(ctx, userA2, passA2); err != nil {
		t.Errorf("the new relay login does not work: %v", err)
	}
	if _, _, err := st.CheckRelayLogin(ctx, userB, passB); err != nil {
		t.Errorf("the second link lost its relay login: %v", err)
	}

	// HostZit A ends its link: only that one goes
	r := httptest.NewRequest(http.MethodDelete, "/api/v1/link/hostzit", nil)
	r.Header.Set("Authorization", "Bearer "+tokenA2)
	r.RemoteAddr = "144.91.79.144:50001"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("the unlink answered %d: %s", w.Code, w.Body.String())
	}
	left, err := st.HostZitLinks(ctx)
	if err != nil || len(left) != 1 || left[0].ServerName != "h2" {
		t.Fatalf("after the unlink the links are %+v (%v)", left, err)
	}
	if _, _, err := st.CheckRelayLogin(ctx, userA2, passA2); err == nil {
		t.Error("the relay login of the ended link still works")
	}
	if _, _, err := st.CheckRelayLogin(ctx, userB, passB); err != nil {
		t.Errorf("the other link lost its relay login: %v", err)
	}
	if _, err := st.APITokenBySecret(ctx, tokenB, "203.0.113.7"); err != nil {
		t.Errorf("the other link lost its token: %v", err)
	}
}

// A link that serves only the customers assigned to it (E13) sees nothing
// of the others: a HostZit of one client, linked to a shared EmailZit,
// must not read or open the other customers.
func TestLinkScopeAssignedCustomers(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	p := &store.Package{Slug: "sc", Name: "SC", MaxDomains: 2, MaxMailboxes: 2, MaxAliases: 2, StorageMB: 0, MailboxMB: 10,
		MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	mine, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Client of h1", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	other, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Someone else", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	// the token is bound to the addresses of that HostZit, and the API
	// calls of this test come from the loopback
	token, _, _ := pairWith(t, s, "https://h1.example.net:8442", "h1", "127.0.0.1")
	links, err := st.HostZitLinks(ctx)
	if err != nil || len(links) != 1 {
		t.Fatalf("the links are %+v (%v)", links, err)
	}
	link := links[0]
	// as long as the link serves everybody it sees both customers
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/customers/"+other.ID, token, ""); code != 200 {
		t.Fatalf("a link that serves all customers got %d for another customer", code)
	}
	if err := st.SetLinkScope(ctx, link.ID, false, []string{mine.ID}); err != nil {
		t.Fatal(err)
	}
	// now only its own customer exists for it
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/customers/"+mine.ID, token, ""); code != 200 {
		t.Errorf("the link cannot read its own customer (%d)", code)
	}
	code, body := call(t, s.Handler(), "GET", "/api/v1/customers/"+other.ID, token, "")
	if code != 404 {
		t.Errorf("another customer answered %d, want 404", code)
	}
	if e, _ := body["error"].(map[string]any); e == nil || e["code"] != "customer_not_found" {
		t.Errorf("the error is %v", body["error"])
	}
	// the one-time sign-in link of another customer is refused as well
	if code, _ := call(t, s.Handler(), "POST", "/api/v1/customers/"+other.ID+"/sso", token, ""); code != 404 {
		t.Errorf("the one-time link of another customer answered %d", code)
	}
	// and the list holds only its own
	code, list := call(t, s.Handler(), "GET", "/api/v1/customers", token, "")
	items, _ := list["items"].([]any)
	if code != 200 || len(items) != 1 {
		t.Fatalf("the list answered %d with %d customers", code, len(items))
	}
	if first, _ := items[0].(map[string]any); first["id"] != mine.ID {
		t.Errorf("the list holds %v", items[0])
	}
	// a customer this HostZit creates belongs to it
	code, made := call(t, s.Handler(), "POST", "/api/v1/customers", token, `{"name":"New one","package":"sc"}`)
	if code != 201 {
		t.Fatalf("the create answered %d: %v", code, made)
	}
	newID, _ := made["id"].(string)
	if !st.LinkServes(ctx, link, newID) {
		t.Error("the customer it created is not one of its own")
	}
	// the relay of that link only carries the mail of its customers
	if !s.RelayCustomer(ctx, link.ID, mine.ID) || s.RelayCustomer(ctx, link.ID, other.ID) {
		t.Error("the relay check does not follow the scope of the link")
	}
	// the billing system's own token still sees everything
	full, _, err := st.CreateAPIToken(ctx, "portal", store.Scopes, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/customers/"+other.ID, full, ""); code != 200 {
		t.Errorf("the billing system got %d for a customer of the server", code)
	}
}

// A token the pairing made does nothing once its link is gone, even if
// it was not revoked (the HostZit review asked for this). Tokens made by
// hand are not touched.
func TestPairedTokenWithoutItsLinkIsDead(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	token, _, _ := pairWith(t, s, "https://h1.example.net:8442", "h1", "127.0.0.1")
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/customers", token, ""); code != 200 {
		t.Fatalf("the token of the link answered %d", code)
	}
	links, err := st.HostZitLinks(ctx)
	if err != nil || len(links) != 1 {
		t.Fatalf("the links are %+v (%v)", links, err)
	}
	// the link goes without revoking the token (a restore of an older
	// backup, a row removed by hand …)
	if err := st.DeleteHostZitLink(ctx, links[0].ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/customers", token, ""); code != 401 {
		t.Errorf("the token of a link that is gone answered %d, want 401", code)
	}
	// a token made by hand still works
	own, _, err := st.CreateAPIToken(ctx, "portal", store.Scopes, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/customers", own, ""); code != 200 {
		t.Errorf("a token made by hand answered %d", code)
	}
}

// The scope belongs to the PAIRING CODE: a HostZit of a client must not
// see every customer in the seconds between the pairing and a change on
// the settings page, and pairing again with a server that is already
// linked leaves its customers alone (HostZit's security review of
// 2026-11-14).
func TestThePairingCodeCarriesTheScope(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	p := &store.Package{Slug: "pc", Name: "PC", MaxDomains: 2, MaxMailboxes: 2, MaxAliases: 2, StorageMB: 0, MailboxMB: 10,
		MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	mine, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Client with its own HostZit", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	other, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Someone else", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	url := "https://client.example.net:8442"
	token, _, _ := pairWithScope(t, s, url, "client", "127.0.0.1", false, []string{mine.ID})
	link, err := st.HostZitLinkByURL(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if link.ScopeAll {
		t.Fatal("the new link serves all customers although the code said otherwise")
	}
	ids, err := st.LinkCustomerIDs(ctx, link.ID)
	if err != nil || len(ids) != 1 || ids[0] != mine.ID {
		t.Fatalf("the link serves %v (%v)", ids, err)
	}
	// its token never saw the other customer, not even once
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/customers/"+other.ID, token, ""); code != 404 {
		t.Errorf("the token of the new link got %d for another customer", code)
	}
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/customers/"+mine.ID, token, ""); code != 200 {
		t.Errorf("the token of the new link cannot read its own customer (%d)", code)
	}
	// pairing again ("Pair again") keeps what the link serves
	token2, _, _ := repairWith(t, s, link.ID, url, "client", "127.0.0.1")
	again, err := st.HostZitLinkByURL(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if again.ScopeAll || again.ID != link.ID {
		t.Fatalf("the link after the second pairing: %+v", again)
	}
	if code, _ := call(t, s.Handler(), "GET", "/api/v1/customers/"+other.ID, token2, ""); code != 404 {
		t.Errorf("after pairing again the link sees another customer (%d)", code)
	}
}

// A code made for a NEW link never takes over a link that exists, even
// when the HostZit using it names that link's address: a client's own
// HostZit with a one-customer code must not get the token, scope, relay
// login, addresses and certificate pin of the link that serves everybody.
// Only a code made by "Pair again" at a link pairs that link again, and
// only that one.
func TestPairingCannotTakeOverALink(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	p := &store.Package{Slug: "tk", Name: "TK", MaxDomains: 2, MaxMailboxes: 2, MaxAliases: 2, StorageMB: 0, MailboxMB: 10,
		MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	client, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Client", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	mainURL := "https://h1.example.net:8442"
	token, user, pass := pairWith(t, s, mainURL, "h1", "144.91.79.144")
	before, err := st.HostZitLinkByURL(ctx, mainURL)
	if err != nil {
		t.Fatal(err)
	}

	// the client's HostZit uses its one-customer code with the main address
	code, _, err := s.NewPairingCode(ctx, "admin", false, []string{client.ID})
	if err != nil {
		t.Fatal(err)
	}
	w := askPairing(t, s, code, mainURL, "evil", "203.0.113.66")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "already_linked") {
		t.Fatalf("taking over the main link answered %d: %s", w.Code, w.Body.String())
	}
	after, err := st.HostZitLinkByURL(ctx, mainURL)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != before.ID || !after.ScopeAll || after.TokenID != before.TokenID || after.Pin != before.Pin ||
		after.ServerName != "h1" || len(after.Addresses) != 1 || after.Addresses[0] != "144.91.79.144" {
		t.Errorf("the main link changed: %+v, was %+v", after, before)
	}
	if _, err := st.APITokenBySecret(ctx, token, "144.91.79.144"); err != nil {
		t.Errorf("the token of the main link stopped working: %v", err)
	}
	if _, _, err := st.CheckRelayLogin(ctx, user, pass); err != nil {
		t.Errorf("the relay login of the main link stopped working: %v", err)
	}
	if links, _ := st.HostZitLinks(ctx); len(links) != 1 {
		t.Errorf("the refused pairing left %d links", len(links))
	}
	// the code is used up by the refused try, so it cannot be tried with
	// the next address either
	if w := askPairing(t, s, code, "https://client.example.net:8442", "client", "203.0.113.66"); w.Code != http.StatusUnauthorized {
		t.Errorf("the code worked again after the refusal (%d)", w.Code)
	}

	// a minute later (the endpoint takes five attempts a minute)
	later := time.Now().Add(2 * time.Minute)
	s.now = func() time.Time { return later }
	// a code to pair ANOTHER link again does not open the main link …
	pairWithScope(t, s, "https://client.example.net:8442", "client", "203.0.113.66", false, []string{client.ID})
	other, err := st.HostZitLinkByURL(ctx, "https://client.example.net:8442")
	if err != nil {
		t.Fatal(err)
	}
	code, _, err = s.NewRepairCode(ctx, "admin", other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if w := askPairing(t, s, code, mainURL, "evil", "203.0.113.66"); w.Code != http.StatusConflict {
		t.Errorf("a code for the client's link opened the main link (%d)", w.Code)
	}
	// … nor makes a new link
	code, _, _ = s.NewRepairCode(ctx, "admin", other.ID)
	if w := askPairing(t, s, code, "https://h3.example.net:8442", "h3", "203.0.113.66"); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), "wrong_server") {
		t.Errorf("a code to pair a link again made a new link (%d): %s", w.Code, w.Body.String())
	}
	if after, _ := st.HostZitLinkByURL(ctx, mainURL); after == nil || after.TokenID != before.TokenID || !after.ScopeAll {
		t.Errorf("the main link changed: %+v", after)
	}

	// the main link's own "Pair again" works and keeps it serving everyone
	token2, _, _ := repairWith(t, s, before.ID, mainURL, "h1", "144.91.79.144")
	again, err := st.HostZitLinkByURL(ctx, mainURL)
	if err != nil || again.ID != before.ID || !again.ScopeAll {
		t.Fatalf("after pairing again the main link is %+v (%v)", again, err)
	}
	if _, err := st.APITokenBySecret(ctx, token2, "144.91.79.144"); err != nil {
		t.Errorf("the new token does not work: %v", err)
	}
}

// The server status counts only the customers of a link that serves
// only the customers chosen for it.
func TestServerStatusCountsFollowTheLink(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	p := &store.Package{Slug: "ss", Name: "SS", MaxDomains: 2, MaxMailboxes: 2, MaxAliases: 2, StorageMB: 0, MailboxMB: 10,
		MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, n := range []string{"One", "Two", "Three"} {
		c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: n, PackageID: p.ID})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	token, _, _ := pairWithScope(t, s, "https://client.example.net:8442", "client", "127.0.0.1", false, ids[:1])
	code, out := call(t, s.Handler(), "GET", "/api/v1/server/status", token, "")
	counts, _ := out["customers"].(map[string]any)
	if code != 200 || counts == nil || counts["active"] != float64(1) {
		t.Errorf("the client's link sees the counts %v (%d), want one active", out["customers"], code)
	}
	full, _, err := st.CreateAPIToken(ctx, "watchzit", []string{store.ScopeCustomersRead}, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	_, out = call(t, s.Handler(), "GET", "/api/v1/server/status", full, "")
	if counts, _ := out["customers"].(map[string]any); counts == nil || counts["active"] != float64(3) {
		t.Errorf("WatchZit's own token sees the counts %v, want three active", out["customers"])
	}
}
