package acmecert

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/acmecert/acmetest"
)

func TestWanted(t *testing.T) {
	names, skipped := Wanted("Mail.Example.com.", []string{"example.com", "b.org", "", "example.com"})
	want := "mail.example.com autoconfig.example.com autodiscover.example.com mta-sts.example.com mail.b.org autoconfig.b.org autodiscover.b.org mta-sts.b.org"
	if strings.Join(names, " ") != want || len(skipped) != 0 {
		t.Fatalf("got %v %v", names, skipped)
	}
	var doms []string
	for i := 0; i < 40; i++ {
		doms = append(doms, fmt.Sprintf("d%d.test", i))
	}
	names, skipped = Wanted("mail.x.test", doms)
	if len(names) != MaxNames || names[0] != "mail.x.test" || len(skipped) != 1+40*4-MaxNames {
		t.Fatalf("cap: %d names, %d skipped", len(names), len(skipped))
	}
	if names[1] != "mail.d0.test" || skipped[0].Name != "mta-sts.d24.test" {
		t.Fatalf("order: %v / %v", names[1], skipped[0])
	}
}

func TestCheck(t *testing.T) {
	me := netip.MustParseAddr("203.0.113.5")
	other := netip.MustParseAddr("198.51.100.9")
	dns := map[string][]netip.Addr{
		"mail.x.test":       {me},
		"autoconfig.x.test": {netip.MustParseAddr("::ffff:203.0.113.5")},
		"mta-sts.x.test":    {other},
	}
	lookup := func(_ context.Context, n string) ([]netip.Addr, error) {
		if a, ok := dns[n]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	names := []string{"mail.x.test", "autoconfig.x.test", "autodiscover.x.test", "mta-sts.x.test"}
	in, sk := Check(context.Background(), lookup, []netip.Addr{me}, names)
	if strings.Join(in, " ") != "mail.x.test autoconfig.x.test" || len(sk) != 2 {
		t.Fatalf("in %v skipped %v", in, sk)
	}
	if sk[0].Name != "autodiscover.x.test" || sk[0].Reason != "the name does not resolve" || sk[1].Reason != "the name points at another server" {
		t.Fatalf("reasons %v", sk)
	}
	// the mail host points elsewhere: nothing is asked for
	in, sk = Check(context.Background(), lookup, []netip.Addr{other}, names)
	if len(in) != 0 || len(sk) != 4 || sk[0].Reason != "the name points at another server" {
		t.Fatalf("host elsewhere: %v %v", in, sk)
	}
	// behind NAT (no public address known): compared with the mail host
	in, _ = Check(context.Background(), lookup, nil, names)
	if strings.Join(in, " ") != "mail.x.test autoconfig.x.test" {
		t.Fatalf("NAT: %v", in)
	}
}

func TestBackoffAndNames(t *testing.T) {
	for n, want := range map[int]time.Duration{0: 0, 1: time.Hour, 2: 2 * time.Hour, 3: 4 * time.Hour, 5: 16 * time.Hour, 6: 24 * time.Hour, 50: 24 * time.Hour} {
		if got := Backoff(n); got != want {
			t.Errorf("Backoff(%d) = %v, want %v", n, got, want)
		}
	}
	if !SameNames([]string{"B.test", "a.test"}, []string{"a.test", "b.test"}) || SameNames([]string{"a.test"}, []string{"a.test", "b.test"}) {
		t.Fatal("SameNames")
	}
}

func TestChallenges(t *testing.T) {
	var c Challenges
	get := func(method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		c.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	if get("GET", ChallengePrefix+"abc").Code != 404 {
		t.Fatal("no order open must be 404")
	}
	c.Set("abc", "abc.thumb")
	if r := get("GET", ChallengePrefix+"abc"); r.Code != 200 || r.Body.String() != "abc.thumb" {
		t.Fatalf("right token: %d %q", r.Code, r.Body.String())
	}
	for _, p := range []string{ChallengePrefix + "abd", ChallengePrefix, ChallengePrefix + "abc/x"} {
		if get("GET", p).Code != 404 {
			t.Fatalf("%s must be 404", p)
		}
	}
	if get("POST", ChallengePrefix+"abc").Code != 404 {
		t.Fatal("POST must be 404")
	}
	c.Clear()
	if get("GET", ChallengePrefix+"abc").Code != 404 {
		t.Fatal("after the order the token is gone")
	}
}

func TestRunAgainstFakeCA(t *testing.T) {
	ch := &Challenges{}
	ca := acmetest.New(t, ch)
	o := Order{Directory: ca.URL("/dir"), Email: "admin@x.test", Agreed: true, Names: []string{"mail.x.test", "autoconfig.x.test"}, Challenges: ch}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Account.URL == "" || res.Account.Key == "" || res.Account.Directory != o.Directory {
		t.Fatalf("account not kept: %+v", res.Account)
	}
	blk, _ := pem.Decode([]byte(res.ChainPEM))
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !SameNames(leaf.DNSNames, o.Names) || time.Until(res.NotAfter) < 80*24*time.Hour {
		t.Fatalf("certificate: %v %v", leaf.DNSNames, err)
	}
	if !strings.Contains(res.KeyPEM, "PRIVATE KEY") {
		t.Fatal("no key")
	}
	// the answers are gone once the order is over
	rec := httptest.NewRecorder()
	ch.ServeHTTP(rec, httptest.NewRequest("GET", ChallengePrefix+"tok1-0", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatal("challenge answer still served after the order")
	}
	// the same account is used for the next order: no new registration
	o.Account = res.Account
	if _, err := Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if ca.Accounts != 1 {
		t.Fatalf("registered %d accounts, want 1", ca.Accounts)
	}
}

func TestRunLeavesOutRefusedNames(t *testing.T) {
	ch := &Challenges{}
	ca := acmetest.New(t, ch)
	ca.Refuse["mta-sts.b.test"] = true
	res, err := Run(context.Background(), Order{Directory: ca.URL("/dir"), Agreed: true, Names: []string{"mail.x.test", "mta-sts.b.test", "autoconfig.x.test"}, Challenges: ch})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failed) != 1 || res.Failed[0].Name != "mta-sts.b.test" || !strings.Contains(res.Failed[0].Reason, "no answer") {
		t.Fatalf("failed: %+v", res.Failed)
	}
	if !SameNames(res.Names, []string{"mail.x.test", "autoconfig.x.test"}) {
		t.Fatalf("names: %v", res.Names)
	}
	// the mail host itself refused: no second try, an error
	ca.Refuse["mail.x.test"] = true
	if _, err := Run(context.Background(), Order{Directory: ca.URL("/dir"), Agreed: true, Names: []string{"mail.x.test", "autoconfig.x.test"}, Challenges: ch}); err == nil {
		t.Fatal("an order without the mail host must fail")
	}
}

func TestRunNeedsAgreement(t *testing.T) {
	ch := &Challenges{}
	ca := acmetest.New(t, ch)
	if _, err := Run(context.Background(), Order{Directory: ca.URL("/dir"), Names: []string{"mail.x.test"}, Challenges: ch}); !errors.Is(err, ErrNoAgreement) {
		t.Fatalf("got %v", err)
	}
	if ca.Accounts != 0 || ca.Orders != 0 {
		t.Fatal("nothing may be asked without the agreement")
	}
}

// The client an administrator's directory URL is used with never reaches
// the server itself or the local network, also not through a redirect.
func TestSafeHTTPClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("secret")) }))
	defer srv.Close()
	if _, err := SafeHTTPClient().Get(srv.URL); err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("loopback reached: %v", err)
	}
	for _, a := range []string{"10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "fd00::1", "::1", "127.0.0.1"} {
		if PublicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s counted as public", a)
		}
	}
	if !PublicAddr(netip.MustParseAddr("203.0.113.5")) || !PublicAddr(netip.MustParseAddr("2001:db8::1")) {
		t.Error("public address refused")
	}
}

// Every address of a name has to be ours: a name with one address here and
// one elsewhere fails at the authority whenever it asks the other one
// (review of 2026-12-24, E-R3). Behind NAT, where the server knows no
// public IPv4 of its own, an IPv4 address counts when the mail host has it.
func TestCheckWantsEveryAddressOurs(t *testing.T) {
	me4 := netip.MustParseAddr("203.0.113.5")
	me6 := netip.MustParseAddr("2001:db8::5")
	other := netip.MustParseAddr("198.51.100.9")
	dns := map[string][]netip.Addr{
		"mail.x.test":         {me4, me6},
		"autoconfig.x.test":   {me4, other},                               // half elsewhere
		"autodiscover.x.test": {me4, me6},                                 // all ours
		"mta-sts.x.test":      {me6, netip.MustParseAddr("2001:db8::99")}, // a second IPv6 elsewhere
	}
	lookup := func(_ context.Context, n string) ([]netip.Addr, error) {
		if a, ok := dns[n]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	names := []string{"mail.x.test", "autoconfig.x.test", "autodiscover.x.test", "mta-sts.x.test"}
	in, _ := Check(context.Background(), lookup, []netip.Addr{me4, me6}, names)
	if strings.Join(in, " ") != "mail.x.test autodiscover.x.test" {
		t.Fatalf("both families known: %v", in)
	}
	// behind NAT the server knows only its IPv6: the IPv4 of the names is
	// compared with the mail host's
	in, _ = Check(context.Background(), lookup, []netip.Addr{me6}, names)
	if strings.Join(in, " ") != "mail.x.test autodiscover.x.test" {
		t.Fatalf("only IPv6 known: %v", in)
	}
}
