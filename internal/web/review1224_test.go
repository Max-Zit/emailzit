package web

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/submit"
)

// The findings of the HostZit routine's review of 2026-12-24 (E-R1 to
// E-R11), each walked through the path the server really takes.

// reviewPackage makes a package for the customers of these tests.
func reviewPackage(t *testing.T, st *store.Store) *store.Package {
	t.Helper()
	p := &store.Package{Slug: "rv", Name: "RV", MaxDomains: 5, MaxMailboxes: 5, MaxAliases: 5, StorageMB: 100, MailboxMB: 10,
		MaxMailboxMB: 50, SendPerHour: 10, SendPerDay: 10, CustomerPerHour: 10, RcptPerMsg: 5}
	if err := st.SavePackage(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	return p
}

// E-R1: HostZit naming a customer this EmailZit knows is no proof of the
// domain. A website domain of a known customer needs the _emailzit record
// in the public DNS like any other; a mail domain here that may not send
// (unverified, switched off) is refused whatever HostZit says; only a
// customer an administrator assigned to a link of one client is taken on
// that link's word.
func TestRelayNeedsAProofEvenForAKnownCustomer(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	now := time.Now()
	s.SetClock(func() time.Time { return now })
	p := reviewPackage(t, st)
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Known", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	unverified, err := st.CreateDomain(ctx, store.Staff, c.ID, "unverified.test", false)
	if err != nil {
		t.Fatal(err)
	}
	off, err := st.CreateDomain(ctx, store.Staff, c.ID, "off.test", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetDomainDisabled(ctx, off.ID, true); err != nil {
		t.Fatal(err)
	}
	_ = unverified
	var mu sync.Mutex
	published := map[string]string{}
	hz := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if name, ok := strings.CutPrefix(r.URL.Path, "/api/v1/dns/zones/"); ok {
			name = strings.TrimSuffix(name, "/owned/emailzit")
			var in struct {
				Records []hzRecord `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if name == "realsite.test" { // the only zone delegated to this HostZit
				for _, rec := range in.Records {
					published[rec.Name+"."+name] = rec.Content
				}
			}
			_, _ = io.WriteString(w, `{"zone":"`+name+`"}`)
			return
		}
		// HostZit names the known customer for every domain
		domain := strings.TrimPrefix(r.URL.Path, "/api/v1/domains/")
		_, _ = io.WriteString(w, `{"domain":"`+domain+`","customer_id":"`+c.ID+`","status":"active"}`)
	}))
	defer hz.Close()
	s.PublicTXT = func(_ context.Context, _, name string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		if v, ok := published[name]; ok {
			return []string{v}, nil
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	link := &store.HostZitLink{URL: hz.URL, Token: st.SealSecret("hostzit.token", "hzt_a"), Insecure: true, ScopeAll: true}
	if err := st.SaveHostZitLink(ctx, link); err != nil {
		t.Fatal(err)
	}

	// a stranger's domain that the customer's hosting account named: it
	// waits for the record, and is refused once the grace is over
	if cust, ok, wait := s.HostedDomain(ctx, link.ID, "bank.test"); ok || cust != "" || wait != submit.WaitingForDNS {
		t.Fatalf("a website domain of a known customer was taken on HostZit's word: %q %v %v", cust, ok, wait)
	}
	now = now.Add(relayProofGrace + time.Minute)
	s.ForgetHostedDomains()
	if _, ok, wait := s.HostedDomain(ctx, link.ID, "bank.test"); ok || wait != submit.NotWaiting {
		t.Fatalf("bank.test after the grace: %v %v", ok, wait)
	}
	// the domain whose zone this HostZit really holds is proven, and its
	// mail counts for the customer
	if cust, ok, wait := s.HostedDomain(ctx, link.ID, "realsite.test"); !ok || cust != c.ID || wait != submit.NotWaiting {
		t.Fatalf("realsite.test: %q %v %v", cust, ok, wait)
	}
	// mail domains here that may not send are refused, not proven
	for _, d := range []string{"unverified.test", "off.test"} {
		if _, ok, wait := s.HostedDomain(ctx, link.ID, d); ok || wait != submit.NotWaiting {
			t.Errorf("%s: %v %v", d, ok, wait)
		}
	}

	// an administrator assigned the customer to a link of one client: its
	// HostZit's word is enough
	hz2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		domain := strings.TrimPrefix(r.URL.Path, "/api/v1/domains/")
		if strings.HasPrefix(r.URL.Path, "/api/v1/dns/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"domain":"`+domain+`","customer_id":"`+c.ID+`"}`)
	}))
	defer hz2.Close()
	own := &store.HostZitLink{URL: hz2.URL, Token: st.SealSecret("hostzit.token", "hzt_b"), Insecure: true}
	if err := st.SaveHostZitLink(ctx, own); err != nil {
		t.Fatal(err)
	}
	if err := st.SetLinkScope(ctx, own.ID, false, []string{c.ID}); err != nil {
		t.Fatal(err)
	}
	if cust, ok, wait := s.HostedDomain(ctx, own.ID, "clientsite.test"); !ok || cust != c.ID || wait != submit.NotWaiting {
		t.Fatalf("an assigned customer's website on its own link: %q %v %v", cust, ok, wait)
	}
	// ...but even there a mail domain here that may not send stays refused
	if _, ok, _ := s.HostedDomain(ctx, own.ID, "off.test"); ok {
		t.Error("a switched-off mail domain went out over an assigned link")
	}
}

// E-R2: the cursor of the customer list names only customers the link
// may see.
func TestCustomerListCursorStaysInsideTheLink(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	p := reviewPackage(t, st)
	var mine []string
	for _, n := range []string{"A mine", "B other", "C other", "D mine", "E other"} {
		c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: n, PackageID: p.ID})
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(n, "mine") {
			mine = append(mine, c.ID)
		}
	}
	_, _, _ = pairWith(t, s, "https://main.example.net:8442", "main", "198.51.100.1") // the first link: all customers
	tok, _, _ := pairWithScope(t, s, "https://client.example.net:8442", "client", "203.0.113.7", false, mine)
	h := s.Handler()
	var seen []string
	cursor := ""
	for i := 0; i < 10; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/customers?limit=1&cursor="+url.QueryEscape(cursor), nil)
		r.RemoteAddr = "203.0.113.7:5000"
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("list: %d %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "other") {
			t.Fatalf("an assigned link learned of another customer: %s", w.Body.String())
		}
		var out struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
			Next string `json:"next_cursor"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		for _, it := range out.Items {
			seen = append(seen, it.ID)
		}
		if out.Next == "" {
			break
		}
		cursor = out.Next
	}
	if len(seen) != 2 {
		t.Fatalf("the link saw %v, want its two customers", seen)
	}
}

// E-R3: a name the authority refuses is held back for a week; it does not
// cost a new certificate every hour. "Fetch now" tries it at once, and
// names that were added are worth a new certificate at most once a day.
func TestACMERefusedNameIsNotOrderedEveryHour(t *testing.T) {
	s, ca, installed := acmeTestServer(t)
	ctx := context.Background()
	st := s.store
	p := reviewPackage(t, st)
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Shop", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateDomain(ctx, store.Staff, c.ID, "shop.x.test", true); err != nil {
		t.Fatal(err)
	}
	ca.Refuse["autoconfig.shop.x.test"] = true
	now := time.Now()
	s.SetClock(func() time.Time { return now })
	_ = st.SetSetting(ctx, settingACME, ACMESettings{On: true, Agreed: true, Directory: ca.URL("/dir")})
	if ok, err := s.acmeOnce(ctx, false); !ok || err != nil {
		t.Fatalf("first round: %v %v", ok, err)
	}
	first := ca.Orders // the order, and the one without the refused name
	if got := (*installed)[0].DNSNames; len(got) != 4 {
		t.Fatalf("the certificate holds %v", got)
	}
	// the next hours: nothing is ordered
	for i := 0; i < 5; i++ {
		now = now.Add(time.Hour)
		if _, err := s.acmeOnce(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	if ca.Orders != first || len(*installed) != 1 {
		t.Fatalf("a refused name made %d more orders and %d certificates", ca.Orders-first, len(*installed)-1)
	}
	a := s.acmeSettings(ctx)
	shown := false
	for _, sk := range a.Skipped {
		shown = shown || (sk.Name == "autoconfig.shop.x.test" && sk.Reason == acmeRefusedText)
	}
	if !shown {
		t.Fatalf("the page does not say why the name is left out: %+v", a.Skipped)
	}
	// a week later the name is tried once more (and held again)
	now = now.Add(acmeRefusedHold)
	if _, err := s.acmeOnce(ctx, false); err != nil {
		t.Fatal(err)
	}
	if ca.Orders == first {
		t.Fatal("the refused name was never tried again")
	}
	after := ca.Orders
	now = now.Add(time.Hour)
	_, _ = s.acmeOnce(ctx, false)
	if ca.Orders != after {
		t.Fatal("ordered again an hour after the second refusal")
	}
	// "Fetch now" tries it at once; the authority takes it this time
	delete(ca.Refuse, "autoconfig.shop.x.test")
	now = now.Add(10 * time.Minute)
	if ok, err := s.acmeOnce(ctx, true); !ok || err != nil {
		t.Fatalf("fetch now: %v %v", ok, err)
	}
	if got := (*installed)[len(*installed)-1].DNSNames; len(got) != 5 {
		t.Fatalf("after Fetch now the certificate holds %v", got)
	}
	if a := s.acmeSettings(ctx); len(a.Refused) != 0 {
		t.Fatalf("Fetch now kept the refusals: %+v", a.Refused)
	}
	// a domain added an hour after a certificate: it waits for the day
	if _, err := st.CreateDomain(ctx, store.Staff, c.ID, "new.x.test", true); err != nil {
		t.Fatal(err)
	}
	certs := len(*installed)
	now = now.Add(time.Hour)
	_, _ = s.acmeOnce(ctx, false)
	if len(*installed) != certs {
		t.Fatal("an added name got a certificate within the day")
	}
	now = now.Add(acmeAddedEvery)
	if ok, err := s.acmeOnce(ctx, false); !ok || err != nil {
		t.Fatalf("the added name never got its certificate: %v %v", ok, err)
	}
}

// E-R4: hosting user IDs only from a HostZit on this server. Its address
// proves it (loopback, an address of this machine); the public address
// the mail host name resolves to does not (a linked HostZit elsewhere may
// hold that zone, or share the NAT address), so behind 1:1 NAT the call
// carries the proof of HostZit's local socket.
func TestWebUIDsOnlyFromThisServer(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	p := reviewPackage(t, st)
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Web", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	// the mail host name resolves to the NAT address: no longer a proof
	s.acme.Mine = func() []netip.Addr { return nil }
	s.acme.Lookup = func(_ context.Context, n string) ([]netip.Addr, error) {
		if n == "mail.example.net" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.20")}, nil
		}
		return nil, errors.New("no such host")
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	var fetched atomic.Int32
	s.localKey.fetcher = func(context.Context) ([]byte, error) {
		fetched.Add(1)
		return key, nil
	}
	remote, _, _ := pairWith(t, s, "https://far.example.net:8442", "far", "203.0.113.7")
	local, _, _ := pairWith(t, s, "https://213.136.66.211:8442", "here", "213.136.66.211")
	h := s.Handler()
	path := "/api/v1/customers/" + c.ID + "/web-uids"
	body := `{"uids":[1000077]}`
	put := func(tok, from string, hdr map[string]string) int {
		r := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
		r.RemoteAddr = from + ":40000"
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		la := &net.TCPAddr{IP: net.ParseIP("213.136.66.211"), Port: 8444}
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(la)))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	proof := func(k []byte, at time.Time, b string) map[string]string {
		ts := strconv.FormatInt(at.Unix(), 10)
		return map[string]string{localProofTimeHeader: ts, localProofHeader: localProofMAC(k, http.MethodPut, path, ts, []byte(b))}
	}
	if code := put(remote, "203.0.113.7", nil); code != http.StatusForbidden {
		t.Fatalf("a HostZit on another server set web uids: %d", code)
	}
	if u, _ := st.WebUIDs(ctx, c.ID); len(u) != 0 {
		t.Fatalf("the uids of another server were kept: %v", u)
	}
	if code := put(local, "213.136.66.211", nil); code != http.StatusOK {
		t.Fatalf("the HostZit on this server was refused: %d", code)
	}
	if u, _ := st.WebUIDs(ctx, c.ID); len(u) != 1 || u[0] != 1000077 {
		t.Fatalf("uids %v", u)
	}
	// behind 1:1 NAT a HostZit on this server calls the public name and
	// comes back through the router with the public address: the address
	// of the mail host name alone is refused now ...
	nat, _, _ := pairWith(t, s, "https://198.51.100.20:8442", "nat", "198.51.100.20")
	if code := put(nat, "198.51.100.20", nil); code != http.StatusForbidden {
		t.Fatalf("the mail host name's address passed without a proof: %d", code)
	}
	// ... and the proof of the local socket lets it through
	if code := put(nat, "198.51.100.20", proof(key, time.Now(), body)); code != http.StatusOK {
		t.Fatalf("the HostZit behind 1:1 NAT with its proof was refused: %d", code)
	}
	// a wrong key, another body, an old proof: refused
	for name, hdr := range map[string]map[string]string{
		"wrong key":    proof([]byte("another key of thirty-two bytes!"), time.Now(), body),
		"another body": proof(key, time.Now(), `{"uids":[1000099]}`),
		"old":          proof(key, time.Now().Add(-10*time.Minute), body),
	} {
		if code := put(remote, "203.0.113.7", hdr); code != http.StatusForbidden {
			t.Fatalf("%s: a remote HostZit passed: %d", name, code)
		}
	}
	if fetched.Load() > 2 {
		t.Fatalf("the local socket was asked %d times; at most once more for a new key", fetched.Load())
	}
	// HostZit started again with a new key: the proof is checked against it
	key = []byte("a brand new key of 32 bytes, ok!")
	s.localKey.mu.Lock()
	s.localKey.tried = time.Time{}
	s.localKey.mu.Unlock()
	if code := put(nat, "198.51.100.20", proof(key, time.Now(), body)); code != http.StatusOK {
		t.Fatalf("the proof under HostZit's new key was refused: %d", code)
	}
}

// E-R5 and E-R10: a link follows no redirect, and keeps one transport.
func TestHostZitCallFollowsNoRedirect(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	var leaked atomic.Int32
	trap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Add(1)
	}))
	defer trap.Close()
	hz := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, trap.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer hz.Close()
	link := &store.HostZitLink{URL: hz.URL, Token: st.SealSecret("hostzit.token", "hzt_secret_value"), Insecure: true, ScopeAll: true}
	if err := st.SaveHostZitLink(ctx, link); err != nil {
		t.Fatal(err)
	}
	stc, _, err := s.hostzitCall(ctx, link, http.MethodGet, "/api/v1/zit/info", nil)
	if err != nil || stc != http.StatusTemporaryRedirect {
		t.Fatalf("answer %d %v", stc, err)
	}
	if leaked.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
	// a redirect counts as a refusal: the domain question decides nothing
	if _, ok, wait := s.HostedDomain(ctx, link.ID, "x.test"); ok || wait == submit.NotWaiting {
		t.Fatalf("a redirect was taken as an answer: %v %v", ok, wait)
	}
	// one transport per link while it stays the same, a new one when the
	// address changes
	t1 := s.linkTransports.get(link)
	if t2 := s.linkTransports.get(link); t1 != t2 {
		t.Fatal("a new transport for every call")
	}
	if t1.IdleConnTimeout == 0 {
		t.Fatal("the transport keeps idle connections forever")
	}
	moved := *link
	moved.URL = "https://other.example.net:8442"
	if s.linkTransports.get(&moved) == t1 {
		t.Fatal("a changed link kept the old transport")
	}
}

// E-R6: the pairing takes no network wider than a /24 or a /48.
func TestPairingRefusesWideNetworks(t *testing.T) {
	for _, bad := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/8", "203.0.0.0/16", "2001:db8::/32"} {
		if _, err := validAddresses([]string{bad}); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	if got, err := validAddresses([]string{"203.0.113.0/24", "2001:db8:1::/48", "198.51.100.7"}); err != nil || len(got) != 3 {
		t.Fatalf("narrow networks: %v %v", got, err)
	}
	s, st := linkServer(t)
	code, _, err := s.NewPairingCode(context.Background(), "admin", true, nil)
	if err != nil {
		t.Fatal(err)
	}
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
	r := httptest.NewRequest(http.MethodPost, "/api/v1/link/hostzit",
		strings.NewReader(`{"hostzit_url":"https://wide.example.net:8442","server_name":"wide","addresses":["203.0.113.7","0.0.0.0/0"]}`))
	r.Header.Set("Authorization", "Pairing "+body.Secret)
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "203.0.113.7:50000"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_address") {
		t.Fatalf("pairing with 0.0.0.0/0 answered %d %s", w.Code, w.Body.String())
	}
	if l, _ := st.HostZitLinks(context.Background()); len(l) != 0 {
		t.Fatalf("a link was made: %+v", l)
	}
}

// adminSession signs an administrator in and returns the session.
func adminSession(t *testing.T, st *store.Store) string {
	t.Helper()
	ctx := context.Background()
	u, err := st.CreateUser(ctx, store.NewUser{Username: "rvadmin", Role: store.RoleAdmin, Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// adminPost sends a form of the settings pages as that administrator.
func adminPost(t *testing.T, s *Server, tok, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.RemoteAddr = "127.0.0.1:1234"
	r.Host = "example.com"
	r.Header.Set("Origin", "http://example.com")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "ezsession", Value: tok})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// E-R7: a link typed in by hand never lands on a paired link, and a link
// moved to another address keeps nothing of the old server.
func TestHandEditOfALink(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	_, user, _ := pairWith(t, s, "https://h1.example.net:8442", "h1", "198.51.100.1")
	links, _ := st.HostZitLinks(ctx)
	paired := links[0]
	admin := adminSession(t, st)
	// a new link by hand with the paired address: refused, the link stays
	adminPost(t, s, admin, "/settings/hostzit", url.Values{"url": {"https://h1.example.net:8442"}, "token": {"hzt_typed_in_by_hand"}})
	l, err := st.HostZitLinkByID(ctx, paired.ID)
	if err != nil || l.TokenID != paired.TokenID || l.ServerName != "h1" || len(l.Addresses) == 0 {
		t.Fatalf("a link by hand replaced the paired link: %+v (%v)", l, err)
	}
	// the paired link gets its DNS token, and proves a website domain
	l.Token = st.SealSecret("hostzit.token", "hzt_of_h1")
	if err := st.SaveHostZitLink(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveRelayDomainProof(ctx, &store.RelayDomain{Domain: "site.test", LinkID: l.ID, Token: "t", ProvenAt: time.Now(), CheckedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// moved to another address without a new token: nothing of h1 is kept
	adminPost(t, s, admin, "/settings/hostzit", url.Values{"link": {itoa(l.ID)}, "url": {"https://h9.example.net:8442"}})
	l, err = st.HostZitLinkByID(ctx, paired.ID)
	if err != nil || l.URL != "https://h9.example.net:8442" {
		t.Fatalf("the link was not moved: %+v (%v)", l, err)
	}
	if l.Token != "" || l.TokenID != "" || l.Pin != "" || len(l.Addresses) != 0 {
		t.Fatalf("the moved link kept the old server's secrets: %+v", l)
	}
	if _, err := st.RelayDomainProof(ctx, "site.test", l.ID); err == nil {
		t.Fatal("the moved link kept the proofs of the old server")
	}
	if rl, err := st.RelayLoginOfLink(ctx, l.ID); err == nil && rl.Username == user {
		t.Fatal("the moved link kept the relay login of the old server")
	}
}

// E-R8: a DNS token HostZit refuses leaves the working one in place.
func TestRefusedDNSTokenKeepsTheWorkingOne(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	hz := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hzt_the_working_token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"product":"hostzit"}`)
	}))
	defer hz.Close()
	tok, _, _ := pairWith(t, s, hz.URL, "h1", "127.0.0.1")
	links, _ := st.HostZitLinks(ctx)
	l := links[0]
	l.Insecure = true
	if err := st.SaveHostZitLink(ctx, l); err != nil {
		t.Fatal(err)
	}
	send := func(token string) int {
		code, _ := call(t, s.Handler(), http.MethodPut, "/api/v1/link/hostzit/dns-token", tok, `{"token":"`+token+`"}`)
		return code
	}
	if code := send("hzt_the_working_token"); code != http.StatusOK {
		t.Fatalf("the working token: %d", code)
	}
	if code := send("hzt_a_token_hostzit_refuses"); code != http.StatusBadGateway {
		t.Fatalf("a refused token: %d", code)
	}
	l, _ = st.HostZitLinkByID(ctx, l.ID)
	if got, err := st.OpenSecret("hostzit.token", l.Token); err != nil || got != "hzt_the_working_token" {
		t.Fatalf("the working token is gone: %q %v", got, err)
	}
}

// E-R9: a link of one client may bring its customer's UUID only while
// that UUID is unknown here, and a customer of such a link is not served
// by the link for all customers.
func TestAssignedLinkCannotTakeAnotherLinksCustomer(t *testing.T) {
	ctx := context.Background()
	s, st := linkServer(t)
	reviewPackage(t, st)
	mainTok, _, _ := pairWith(t, s, "https://main.example.net:8442", "main", "127.0.0.1")
	clientTok, _, _ := pairWithScope(t, s, "https://client.example.net:8442", "client", "127.0.0.1", false, nil)
	links, _ := st.HostZitLinks(ctx)
	mainLink := links[0]
	// the main HostZit's websites named a customer of its own
	taken := "6f1d0e8a-1111-4000-8000-000000000001"
	if err := st.SaveRelayDomainProof(ctx, &store.RelayDomain{Domain: "theirs.test", LinkID: mainLink.ID, Token: "t", HZCustomer: taken, CheckedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	create := func(tok, id string) (int, map[string]any) {
		return call(t, h, http.MethodPost, "/api/v1/customers", tok, `{"id":"`+id+`","name":"N `+id[:4]+`","package":"rv"}`)
	}
	if code, m := create(clientTok, taken); code != http.StatusConflict {
		t.Fatalf("the client's HostZit took the main HostZit's customer: %d %v", code, m)
	}
	// the fact outlives the proof rows: they are pruned after 30 quiet
	// days, what a link named is kept as long as the link
	later := "6f1d0e8a-3333-4000-8000-000000000003"
	if err := st.SaveRelayDomainProof(ctx, &store.RelayDomain{Domain: "old.test", LinkID: mainLink.ID, Token: "t", HZCustomer: later, CheckedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.NoteNamedCustomer(ctx, mainLink.ID, later); err != nil {
		t.Fatal(err)
	}
	if err := st.PruneRelayDomainProofs(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if code, m := create(clientTok, later); code != http.StatusConflict {
		t.Fatalf("a UUID named before the proof rows were pruned: %d %v", code, m)
	}
	// a UUID nobody knows: created, the client's alone
	fresh := "6f1d0e8a-2222-4000-8000-000000000002"
	if code, m := create(clientTok, fresh); code != http.StatusCreated {
		t.Fatalf("a fresh UUID: %d %v", code, m)
	}
	if code, _ := call(t, h, http.MethodGet, "/api/v1/customers/"+fresh, clientTok, ""); code != http.StatusOK {
		t.Fatalf("the client's HostZit cannot see its customer: %d", code)
	}
	if code, _ := call(t, h, http.MethodGet, "/api/v1/customers/"+fresh, mainTok, ""); code != http.StatusNotFound {
		t.Fatalf("the link for all customers serves the client's customer: %d", code)
	}
	// the link for all customers still brings its own UUIDs
	if code, m := create(mainTok, taken); code != http.StatusCreated {
		t.Fatalf("the main HostZit cannot create its own customer: %d %v", code, m)
	}
}

// E-R11: one stranger cannot keep HostZit from pairing, and the counts of
// addresses that went quiet are forgotten.
func TestPairingLimiterIsPerAddress(t *testing.T) {
	var l pairingLimiter
	now := time.Now()
	for i := 0; i < 20; i++ {
		l.allow(now, pairingKey("198.51.100.66"))
	}
	if !l.allow(now, pairingKey("203.0.113.7")) {
		t.Fatal("a stranger's attempts blocked another address")
	}
	// IPv6 counts per /64
	for i := 0; i < 5; i++ {
		l.allow(now, pairingKey("2001:db8:1:2::"+itoa(int64(i+1))))
	}
	if l.allow(now, pairingKey("2001:db8:1:2::99")) {
		t.Fatal("a /64 got more than five attempts")
	}
	if !l.allow(now, pairingKey("2001:db8:1:3::1")) {
		t.Fatal("the next /64 was blocked")
	}
	for i := 0; i < 400; i++ {
		l.allow(now, pairingKey("10.9."+itoa(int64(i/250))+"."+itoa(int64(i%250))))
	}
	later := now.Add(2 * time.Minute)
	l.allow(later, pairingKey("203.0.113.8"))
	l.mu.Lock()
	n := len(l.hits)
	l.mu.Unlock()
	if n > 2 {
		t.Fatalf("%d addresses are still remembered after they went quiet", n)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// The daily wait for added names never holds back the mail host itself:
// a server whose host name changed gets a certificate for it at once.
func TestACMEDueMailHostNotHeldBack(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	cur := &x509.Certificate{DNSNames: []string{"mail.old.test", "a.test"}, NotAfter: now.Add(60 * 24 * time.Hour)}
	cur.Issuer.CommonName, cur.Subject.CommonName = "Test CA", "mail.old.test"
	a := ACMESettings{On: true, Agreed: true, LastOK: now.Add(-time.Hour)}
	if due, _ := acmeDue(a, cur, []string{"mail.old.test", "a.test", "b.test"}, now); due {
		t.Fatal("an added domain name did not wait for the day")
	}
	if due, why := acmeDue(a, cur, []string{"mail.new.test", "a.test"}, now); !due || why != "the names changed" {
		t.Fatalf("a new mail host name waited: %v %q", due, why)
	}
}

// E-R5: a redirect is shown on the HostZit page (a link follows none, so
// the call failed), a link with an http:// address sends nothing, and
// such an address is refused when it is saved.
func TestHostZitRedirectAndPlainHTTPShown(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	hz := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example.net/api", http.StatusMovedPermanently)
	}))
	defer hz.Close()
	link := &store.HostZitLink{URL: hz.URL, Token: st.SealSecret("hostzit.token", "hzt_secret_value"), Insecure: true, ScopeAll: true}
	if err := st.SaveHostZitLink(ctx, link); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := s.hostzitCall(ctx, link, http.MethodGet, "/api/v1/zit/info", nil); code != http.StatusMovedPermanently {
		t.Fatalf("answer %d", code)
	}
	d := s.hostzitPage(ctx)
	if len(d.Links) != 1 || d.Links[0].Redirect == nil || d.Links[0].Redirect.Status != 301 || d.Links[0].Redirect.Location != "https://elsewhere.example.net/api" {
		t.Fatalf("the redirect is not on the page: %+v", d.Links)
	}
	// a link saved with http:// before that was refused: no call at all
	var calls atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer plain.Close()
	old := &store.HostZitLink{URL: plain.URL, Token: st.SealSecret("hostzit.token", "hzt_plain"), ScopeAll: true}
	if err := st.SaveHostZitLink(ctx, old); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.hostzitCall(ctx, old, http.MethodGet, "/api/v1/zit/info", nil); err == nil || calls.Load() != 0 {
		t.Fatalf("a link with an http address was called: %v, %d calls", err, calls.Load())
	}
	for _, v := range s.hostzitPage(ctx).Links {
		if v.L.ID == old.ID && !v.PlainHTTP {
			t.Fatal("the http address is not flagged on the page")
		}
	}
	if _, err := validLinkURL("http://hz.example.net:8442"); err == nil || !strings.Contains(err.Error(), "plain text") {
		t.Fatalf("an http address: %v", err)
	}
}
