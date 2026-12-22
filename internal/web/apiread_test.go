package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/netacl"
	"github.com/max-zit/emailzit/internal/store"
)

// callFrom is call() from a chosen client address: the trusted API clients
// and the block of an address cannot be tested from loopback, which is
// never blocked.
func callFrom(t *testing.T, h http.Handler, addr, method, path, tok string) (int, map[string]any, http.Header) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(""))
	r.RemoteAddr = addr
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	return w.Code, m, w.Header()
}

// readFixture makes a customer with one domain, three mailboxes and two
// aliases, and a token that may only read.
func readFixture(t *testing.T, s *Server, st *store.Store) (*store.Customer, *store.Domain, string) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	p := &store.Package{Slug: "rd", Name: "RD", MaxDomains: 3, MaxMailboxes: 10, MaxAliases: 10, StorageMB: 1000,
		MailboxMB: 10, MaxMailboxMB: 50, SendPerHour: 10, SendPerDay: 50, CustomerPerHour: 20, RcptPerMsg: 10}
	must(st.SavePackage(ctx, p))
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Read C", PackageID: p.ID})
	must(err)
	d, err := st.CreateDomain(ctx, store.Staff, c.ID, "read.test", true)
	must(err)
	for _, local := range []string{"ana", "bob", "cveta"} {
		_, err := st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d.ID, LocalPart: local, DisplayName: strings.ToUpper(local), Password: "a-long-password-1"})
		must(err)
	}
	// an alias, and a forwarding of the mailbox ana (an alias whose
	// address is the mailbox's own address)
	_, err = st.CreateAlias(ctx, store.Staff, d.ID, "info", []string{"ana@read.test"}, false)
	must(err)
	_, err = st.CreateAlias(ctx, store.Staff, d.ID, "ana", []string{"ana@elsewhere.test"}, false)
	must(err)
	must(st.SaveDomainDNSState(context.Background(), d.ID, store.DomainDNSState{MX: CheckOK, SPF: CheckOK,
		DKIM: CheckMissing, DMARC: CheckDifferent, MTASTS: CheckOK, CheckedAt: s.now()}))
	tok, _, err := st.CreateAPIToken(ctx, "console", []string{store.ScopeRead}, nil, 0, "admin")
	must(err)
	return c, d, tok
}

// TestAPIReadScope: the read scope opens every reading and nothing else.
func TestAPIReadScope(t *testing.T) {
	s, st := testServer(t)
	h := s.Handler()
	c, d, tok := readFixture(t, s, st)

	for _, p := range []string{"/api/v1/packages", "/api/v1/customers", "/api/v1/customers/" + c.ID,
		"/api/v1/customers/" + c.ID + "/usage", "/api/v1/customers/" + c.ID + "/domains",
		"/api/v1/customers/" + c.ID + "/exports", "/api/v1/domains/" + d.ID + "/mailboxes",
		"/api/v1/domains/" + d.ID + "/aliases", "/api/v1/server/status"} {
		if code, _ := call(t, h, "GET", p, tok, ""); code != 200 {
			t.Errorf("GET %s with the read scope: %d", p, code)
		}
	}
	// nothing may be changed, and the exported mail of a customer is not
	// a reading
	for _, w := range []struct{ method, path string }{
		{"POST", "/api/v1/customers"},
		{"PATCH", "/api/v1/customers/" + c.ID},
		{"POST", "/api/v1/customers/" + c.ID + "/suspend"},
		{"POST", "/api/v1/customers/" + c.ID + "/export"},
		{"POST", "/api/v1/customers/" + c.ID + "/sso"},
		{"GET", "/api/v1/customers/" + c.ID + "/exports/anything.tar.gz"},
		// The audit shows who did what, with the names of administrators
		// and of customers, so it has a permission of its own and "read"
		// is not it. In 0.16.0 it was registered with the wrong helper
		// and every read token opened it.
		{"GET", "/api/v1/audit"},
	} {
		if code, _ := call(t, h, w.method, w.path, tok, `{"name":"X","package":"rd"}`); code != 403 {
			t.Errorf("%s %s with the read scope: %d, want 403", w.method, w.path, code)
		}
	}
	// a token without the read scope still needs its own scope
	only, _, err := st.CreateAPIToken(context.Background(), "sso only", []string{store.ScopeSSO}, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, h, "GET", "/api/v1/customers", only, ""); code != 403 {
		t.Errorf("GET customers with sso:create only: %d, want 403", code)
	}
}

// TestAPIZitInfo: the id of the installation and what the token may do.
func TestAPIZitInfo(t *testing.T) {
	s, st := testServer(t)
	h := s.Handler()
	_, _, tok := readFixture(t, s, st)

	code, m := call(t, h, "GET", "/api/v1/zit/info", "", "")
	if code != 200 || m["product"] != "emailzit" || m["api_version"] == nil || m["features"] == nil {
		t.Fatalf("without a token: %d %v", code, m)
	}
	if _, ok := m["instance_id"]; ok {
		t.Error("the instance id is answered without a token")
	}
	code, m = call(t, h, "GET", "/api/v1/zit/info", tok, "")
	if code != 200 {
		t.Fatalf("with a token: %d %v", code, m)
	}
	id, _ := m["instance_id"].(string)
	if !store.ValidID(id) {
		t.Fatalf("instance_id %q is not an id", id)
	}
	ti, _ := m["token"].(map[string]any)
	if ti == nil || ti["name"] != "console" {
		t.Fatalf("token info: %v", m["token"])
	}
	if sc, _ := ti["scopes"].([]any); len(sc) != 1 || sc[0] != store.ScopeRead {
		t.Errorf("scopes: %v", ti["scopes"])
	}
	if ti["expires_at"] != nil {
		t.Errorf("expires_at of a token without a limit: %v", ti["expires_at"])
	}
	// the same id again, and the same one a restored database would carry
	if _, m2 := call(t, h, "GET", "/api/v1/zit/info", tok, ""); m2["instance_id"] != id {
		t.Errorf("the instance id changed: %v", m2["instance_id"])
	}
	again, err := st.InstanceID(context.Background())
	if err != nil || again != id {
		t.Errorf("InstanceID: %q %v, want %q", again, err, id)
	}
	// a token that is sent must be valid
	if code, _, hdr := callFrom(t, h, "127.0.0.1:1234", "GET", "/api/v1/zit/info", "ezt_nonsense"); code != 401 ||
		!strings.Contains(hdr.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Errorf("wrong token on zit/info: %d %q", code, hdr.Get("WWW-Authenticate"))
	}
}

// TestAPIExpiredToken: a token that has run out is told apart from one
// that never existed.
func TestAPIExpiredToken(t *testing.T) {
	s, st := testServer(t)
	h := s.Handler()
	tok, _, err := st.CreateAPIToken(context.Background(), "old", []string{store.ScopeRead}, nil, 1, "admin")
	if err != nil {
		t.Fatal(err)
	}
	// two days later the token has run out
	st.SetClock(func() time.Time { return time.Now().Add(48 * time.Hour) })
	t.Cleanup(func() { st.SetClock(time.Now) })
	code, _, hdr := callFrom(t, h, "127.0.0.1:1234", "GET", "/api/v1/customers", tok)
	if code != 401 || !strings.Contains(hdr.Get("WWW-Authenticate"), `error="expired_token"`) {
		t.Fatalf("expired token: %d %q", code, hdr.Get("WWW-Authenticate"))
	}
}

// TestTrustedAPIClient: a wrong token from a trusted address does not
// block the address, an untrusted one still does, and the panel's sign-in
// is guarded for both.
func TestTrustedAPIClient(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	all, err := netacl.Parse([]string{"0.0.0.0/0", "::/0"})
	if err != nil {
		t.Fatal(err)
	}
	s.MgmtACL.Set(all) // the address check of the panel listener is not what is tested here
	x := DefaultSecurity
	x.TrustedAPIClients = []string{"203.0.113.10"}
	if err := st.SetSetting(ctx, settingSecurity, x); err != nil {
		t.Fatal(err)
	}
	if !s.trustedAPIClient(ctx, "203.0.113.10") || s.trustedAPIClient(ctx, "203.0.113.11") {
		t.Fatal("the trusted address is not recognised")
	}
	// the untrusted address is blocked after MaxAttempts wrong tokens
	for i := 0; i < DefaultSecurity.MaxAttempts; i++ {
		callFrom(t, h, "203.0.113.11:2000", "GET", "/api/v1/customers", "ezt_wrong")
	}
	if code, _, _ := callFrom(t, h, "203.0.113.11:2000", "GET", "/api/v1/customers", "ezt_wrong"); code != 429 {
		t.Errorf("an untrusted address is not blocked: %d", code)
	}
	if until, err := st.BlockedUntil(ctx, "203.0.113.11"); err != nil || until.IsZero() {
		t.Errorf("no block for the untrusted address: %v %v", until, err)
	}
	// the trusted address keeps getting 401 and is never blocked
	for i := 0; i < DefaultSecurity.MaxAttempts+3; i++ {
		if code, _, hdr := callFrom(t, h, "203.0.113.10:2000", "GET", "/api/v1/customers", "ezt_wrong"); code != 401 {
			t.Fatalf("trusted address, try %d: %d %q", i, code, hdr.Get("WWW-Authenticate"))
		}
	}
	if until, err := st.BlockedUntil(ctx, "203.0.113.10"); err != nil || !until.IsZero() {
		t.Errorf("the trusted address was blocked: %v %v", until, err)
	}
	// but the panel's own sign-in from that address is guarded as always
	for i := 0; i < DefaultSecurity.MaxAttempts; i++ {
		s.guard.fail(ctx, "203.0.113.10", "admin", "password")
	}
	if until, err := st.BlockedUntil(ctx, "203.0.113.10"); err != nil || until.IsZero() {
		t.Errorf("the sign-in guard does not block the trusted address: %v %v", until, err)
	}
	// a network instead of single addresses is refused
	bad := DefaultSecurity
	bad.TrustedAPIClients = []string{"203.0.113.0/24"}
	if err := bad.Validate(); err == nil {
		t.Error("a whole network is accepted as a trusted API client")
	}
}

// TestAPIDomainsAndMailboxes: what a console reads about the domains of a
// customer and the mailboxes and aliases of a domain.
func TestAPIDomainsAndMailboxes(t *testing.T) {
	s, st := testServer(t)
	h := s.Handler()
	c, d, tok := readFixture(t, s, st)

	code, m := call(t, h, "GET", "/api/v1/customers/"+c.ID+"/domains", tok, "")
	if code != 200 {
		t.Fatalf("domains: %d %v", code, m)
	}
	items, _ := m["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("domains: %v", m["items"])
	}
	dom, _ := items[0].(map[string]any)
	if dom["name"] != "read.test" || dom["id"] != d.ID || dom["mailboxes_count"] != float64(3) || dom["aliases_count"] != float64(4) {
		t.Errorf("domain: %v", dom)
	}
	dns, _ := dom["dns"].(map[string]any)
	if dns["mx"] != "ok" || dns["dkim"] != "missing" || dns["dmarc"] != "wrong" || dns["tlsrpt"] != "unknown" {
		t.Errorf("dns: %v", dns)
	}
	if dom["dns_checked_at"] == nil {
		t.Error("dns_checked_at is missing")
	}

	// mailboxes, two pages
	code, m = call(t, h, "GET", "/api/v1/domains/"+d.ID+"/mailboxes?limit=2", tok, "")
	if code != 200 {
		t.Fatalf("mailboxes: %d %v", code, m)
	}
	items, _ = m["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("first page: %v", m["items"])
	}
	first, _ := items[0].(map[string]any)
	if first["address"] != "ana@read.test" || first["status"] != "active" || first["quota_bytes"] != float64(10<<20) {
		t.Errorf("mailbox: %v", first)
	}
	if fwd, _ := first["forward_to"].([]any); len(fwd) != 1 || fwd[0] != "ana@elsewhere.test" {
		t.Errorf("forward_to: %v", first["forward_to"])
	}
	if _, ok := first["password"]; ok {
		t.Error("a password is part of the answer")
	}
	cursor, _ := m["next_cursor"].(string)
	if cursor != "bob@read.test" {
		t.Fatalf("next_cursor: %v", m["next_cursor"])
	}
	code, m = call(t, h, "GET", "/api/v1/domains/"+d.ID+"/mailboxes?limit=2&cursor="+cursor, tok, "")
	items, _ = m["items"].([]any)
	if code != 200 || len(items) != 1 {
		t.Fatalf("second page: %d %v", code, m["items"])
	}
	if last, _ := items[0].(map[string]any); last["address"] != "cveta@read.test" {
		t.Errorf("second page: %v", items[0])
	}
	if _, ok := m["next_cursor"]; ok {
		t.Errorf("a cursor after the last page: %v", m["next_cursor"])
	}

	// aliases
	code, m = call(t, h, "GET", "/api/v1/domains/"+d.ID+"/aliases", tok, "")
	items, _ = m["items"].([]any)
	// postmaster and abuse are made with the domain, so four in all
	if code != 200 || len(items) != 4 {
		t.Fatalf("aliases: %d %v", code, m["items"])
	}
	if a, _ := items[2].(map[string]any); a["address"] != "info@read.test" {
		t.Errorf("alias: %v", items[2])
	}

	// a domain that does not exist answers like one of somebody else
	if code, _ := call(t, h, "GET", "/api/v1/domains/"+store.NewID()+"/mailboxes", tok, ""); code != 404 {
		t.Errorf("unknown domain: %d", code)
	}
}

// TestAPIServerStatusExtras: the update check and the nightly backup are
// part of the status.
func TestAPIServerStatusExtras(t *testing.T) {
	s, st := testServer(t)
	h := s.Handler()
	_, _, tok := readFixture(t, s, st)

	code, m := call(t, h, "GET", "/api/v1/server/status", tok, "")
	if code != 200 {
		t.Fatalf("status: %d %v", code, m)
	}
	up, _ := m["update"].(map[string]any)
	if up == nil || up["available"] != false || up["channel"] != "latest" {
		t.Errorf("update: %v", m["update"])
	}
	bk, _ := m["backup"].(map[string]any)
	if bk == nil || bk["status"] != "off" {
		t.Errorf("backup of a server that has none: %v", m["backup"])
	}
	// a backup that ran
	b := s.backupSettings(context.Background())
	b.Enabled, b.LastRun, b.LastOK = true, s.now().Add(-2*time.Hour), true
	b.Mail.Enabled, b.Mail.LastRun, b.Mail.LastCustomers = true, s.now().Add(-2*time.Hour), 4
	if err := st.SetSetting(context.Background(), settingBackup, b); err != nil {
		t.Fatal(err)
	}
	_, m = call(t, h, "GET", "/api/v1/server/status", tok, "")
	bk, _ = m["backup"].(map[string]any)
	if bk["status"] != "ok" || bk["last_ok_at"] == nil {
		t.Errorf("backup: %v", bk)
	}
	mail, _ := bk["mail"].(map[string]any)
	if mail["status"] != "ok" || mail["customers"] != float64(4) {
		t.Errorf("mail backup: %v", bk["mail"])
	}
	if updateChannel("https://example.test/testing") != "testing" || updateChannel("file:///tmp/x") != "custom" {
		t.Error("the update channel is named wrongly")
	}
}
