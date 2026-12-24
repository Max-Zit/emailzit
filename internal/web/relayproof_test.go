package web

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/submit"
)

// A zone inside HostZit proves nothing: every hosting account may create
// one for someone else's name. The public DNS of the domain has to show
// the record EmailZit asked that HostZit to publish, and until it does the
// sender is asked to try again — afterwards its mail is refused (HostZit's
// security review of the relay, 2026-11-14).
func TestAZoneInHostZitDoesNotVouchForADomain(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	now := time.Now()
	s.SetClock(func() time.Time { return now })
	var mu sync.Mutex
	published := map[string]string{} // the zones HostZit really publishes
	hz := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if name, ok := strings.CutPrefix(r.URL.Path, "/api/v1/dns/zones/"); ok {
			name = strings.TrimSuffix(name, "/owned/emailzit")
			var in struct {
				Records []hzRecord `json:"records"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			// real.test is delegated to this HostZit, fake.test only
			// exists inside it
			if name == "real.test" {
				for _, rec := range in.Records {
					published[rec.Name+"."+name] = rec.Content
				}
			}
			_, _ = io.WriteString(w, `{"zone":"`+name+`"}`)
			return
		}
		domain := strings.TrimPrefix(r.URL.Path, "/api/v1/domains/")
		_, _ = io.WriteString(w, `{"domain":"`+domain+`","customer_id":"hz-7","status":"active"}`)
	}))
	defer hz.Close()
	link := &store.HostZitLink{URL: hz.URL, Token: st.SealSecret("hostzit.token", "hzt_test"), Insecure: true, ScopeAll: true}
	if err := st.SaveHostZitLink(ctx, link); err != nil {
		t.Fatal(err)
	}
	s.PublicTXT = func(_ context.Context, _, name string) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		if v, ok := published[name]; ok {
			return []string{v}, nil
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}

	// the domain whose zone is really delegated to that HostZit may send
	if _, ok, wait := s.HostedDomain(ctx, link.ID, "real.test"); !ok || wait != submit.NotWaiting {
		t.Fatalf("a domain of that HostZit cannot send: ok=%v wait=%v", ok, wait)
	}
	// the record is published under the name EmailZit asks for
	mu.Lock()
	value := published["_emailzit.real.test"]
	mu.Unlock()
	if !strings.HasPrefix(value, relayProofPrefix) {
		t.Fatalf("the proof record says %q", value)
	}
	// a zone that only exists inside HostZit: first "try again later"
	if _, ok, wait := s.HostedDomain(ctx, link.ID, "fake.test"); ok || wait != submit.WaitingForDNS {
		t.Fatalf("a zone that is not in the public DNS: ok=%v wait=%v", ok, wait)
	}
	// and once the record has had its time, the mail is refused
	now = now.Add(relayProofGrace + time.Minute)
	s.ForgetHostedDomains()
	if _, ok, wait := s.HostedDomain(ctx, link.ID, "fake.test"); ok || wait != submit.NotWaiting {
		t.Fatalf("a zone that is not in the public DNS was accepted: ok=%v wait=%v", ok, wait)
	}
	if _, err := st.RelayDomainProof(ctx, "real.test", link.ID); err != nil {
		t.Fatalf("the proof of real.test was not kept: %v", err)
	}
	p, err := st.RelayDomainProof(ctx, "fake.test", link.ID)
	if err != nil || !p.ProvenAt.IsZero() {
		t.Fatalf("fake.test counts as proven: %+v (%v)", p, err)
	}

	// A SECOND HostZit must not pass with the record of the first: the
	// record of real.test is in the zone of the server that really holds
	// it, so the second link has to make a value of its own appear — and
	// its attempt leaves the proof of the first link alone.
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/dns/zones/") {
			_, _ = io.WriteString(w, `{"zone":"real.test"}`) // takes it, publishes nothing
			return
		}
		_, _ = io.WriteString(w, `{"domain":"real.test","customer_id":"hz-9","status":"active"}`)
	}))
	defer other.Close()
	second := &store.HostZitLink{URL: other.URL, Token: st.SealSecret("hostzit.token", "hzt_other"),
		Insecure: true, ScopeAll: true}
	if err := st.SaveHostZitLink(ctx, second); err != nil {
		t.Fatal(err)
	}
	now = now.Add(relayProofRetry + time.Minute)
	s.ForgetHostedDomains()
	if _, ok, _ := s.HostedDomain(ctx, second.ID, "real.test"); ok {
		t.Fatal("another HostZit passed with the proof of the first")
	}
	// its own record never appears, so after the grace it is refused
	now = now.Add(relayProofGrace + time.Minute)
	s.ForgetHostedDomains()
	if _, ok, wait := s.HostedDomain(ctx, second.ID, "real.test"); ok || wait != submit.NotWaiting {
		t.Fatalf("another HostZit was not refused: ok=%v wait=%v", ok, wait)
	}
	// the link that really holds the zone still may send
	s.ForgetHostedDomains()
	if _, ok, wait := s.HostedDomain(ctx, link.ID, "real.test"); !ok || wait != submit.NotWaiting {
		t.Fatalf("the probing of another HostZit took the proof away: ok=%v wait=%v", ok, wait)
	}
	// each link keeps a value of its own
	a, err := st.RelayDomainProof(ctx, "real.test", link.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.RelayDomainProof(ctx, "real.test", second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Token == b.Token || !b.ProvenAt.IsZero() {
		t.Fatalf("the two links share a proof: %+v / %+v", a, b)
	}
}

// The relay port is open for the addresses of all links together, so the
// login of a link may only be used from the addresses of that link (E8).
func TestRelayLoginOnlyFromTheAddressesOfTheLink(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	one := &store.HostZitLink{URL: "https://one.example.test:8442", ScopeAll: true, Addresses: []string{"203.0.113.5"}}
	two := &store.HostZitLink{URL: "https://two.example.test:8442", ScopeAll: true, Addresses: []string{"198.51.100.9/32"}}
	byHand := &store.HostZitLink{URL: "https://hand.example.test:8442", ScopeAll: true}
	for _, l := range []*store.HostZitLink{one, two, byHand} {
		if err := st.SaveHostZitLink(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		link *store.HostZitLink
		ip   string
		want bool
	}{
		{one, "203.0.113.5", true},
		{one, "198.51.100.9", false}, // the server of the other link
		{one, "127.0.0.1", true},     // a test on the server itself
		{two, "198.51.100.9", true},
		{two, "203.0.113.5", false},
		{byHand, "198.51.100.9", true}, // a link added by hand knows no addresses
	}
	for _, c := range cases {
		if got := s.RelayLoginAllows(ctx, c.link.ID, c.ip); got != c.want {
			t.Errorf("%s from %s: %v, want %v", c.link.URL, c.ip, got, c.want)
		}
	}
	if s.RelayLoginAllows(ctx, 9999, "203.0.113.5") {
		t.Error("a login without a link may be used")
	}
}

// A known customer's website domain whose DNS is NOT on that HostZit
// (Cloudflare): HostZit answers the proof with 404. The mail waits (451)
// like any record that is not visible yet, is refused after the grace,
// and passes once the record is set by hand at the domain's DNS - with
// the value EmailZit keeps for the link.
func TestWebsiteDomainWithDNSElsewhere(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	now := time.Now()
	s.SetClock(func() time.Time { return now })
	p := reviewPackage(t, st)
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Shop", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	hz := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/dns/zones/") {
			http.Error(w, `{"error":"not_found"}`, http.StatusNotFound) // the zone is not here
			return
		}
		_, _ = io.WriteString(w, `{"domain":"shop.test","customer_id":"`+c.ID+`","status":"active"}`)
	}))
	defer hz.Close()
	link := &store.HostZitLink{URL: hz.URL, Token: st.SealSecret("hostzit.token", "hzt_cf"), Insecure: true, ScopeAll: true}
	if err := st.SaveHostZitLink(ctx, link); err != nil {
		t.Fatal(err)
	}
	var byHand string
	s.PublicTXT = func(_ context.Context, _, name string) ([]string, error) {
		if name == "_emailzit.shop.test" && byHand != "" {
			return []string{byHand}, nil
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	if _, ok, wait := s.HostedDomain(ctx, link.ID, "shop.test"); ok || wait != submit.WaitingForDNS {
		t.Fatalf("right after the upgrade: ok=%v wait=%v, want 451", ok, wait)
	}
	// the customer HostZit named is recorded for good (E-R9)
	if !st.CustomerNamedByOtherLink(ctx, c.ID, link.ID+1000) || st.CustomerNamedByOtherLink(ctx, c.ID, link.ID) {
		t.Fatal("the customer named by the link was not recorded for that link")
	}
	now = now.Add(relayProofGrace + time.Minute)
	s.ForgetHostedDomains()
	if _, ok, wait := s.HostedDomain(ctx, link.ID, "shop.test"); ok || wait != submit.NotWaiting {
		t.Fatalf("after the grace: ok=%v wait=%v, want 550", ok, wait)
	}
	// the value is kept for the link (Settings -> HostZit shows it), and
	// set by hand at the DNS provider it proves the domain
	list, err := st.RelayDomainsOfLink(ctx, link.ID, 10)
	if err != nil || len(list) != 1 || list[0].Domain != "shop.test" {
		t.Fatalf("the record to set by hand is not listed: %+v %v", list, err)
	}
	byHand = relayProofPrefix + list[0].Token
	now = now.Add(relayProofRetry + time.Minute)
	s.ForgetHostedDomains()
	if cust, ok, wait := s.HostedDomain(ctx, link.ID, "shop.test"); !ok || cust != c.ID || wait != submit.NotWaiting {
		t.Fatalf("the record set by hand: %q %v %v", cust, ok, wait)
	}
}
