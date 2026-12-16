package web

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/acmecert"
	"github.com/max-zit/emailzit/internal/acmecert/acmetest"
)

// acmeTestServer is a panel with a mail host, a fake certificate authority
// that asks the panel's public handler for the challenges, and an install
// step that only remembers the certificate.
func acmeTestServer(t *testing.T) (*Server, *acmetest.CA, *[]*x509.Certificate) {
	t.Helper()
	s, st := testServer(t)
	ctx := context.Background()
	m := defaultMail()
	m.Hostname = "mail.x.test"
	if err := st.SetSetting(ctx, settingMail, m); err != nil {
		t.Fatal(err)
	}
	me := netip.MustParseAddr("203.0.113.5")
	s.acme.Lookup = func(_ context.Context, n string) ([]netip.Addr, error) {
		if strings.HasSuffix(n, ".x.test") {
			return []netip.Addr{me}, nil
		}
		return nil, errors.New("no such host")
	}
	s.acme.Mine = func() []netip.Addr { return []netip.Addr{me} }
	s.acme.HTTPClient = &http.Client{} // the fake authority listens on 127.0.0.1
	s.acme.Port80 = func() (string, bool) { return "", false }
	// the authority reaches the challenges through port 80's handler
	ca := acmetest.New(t, s.PublicHandler("8444"))
	installed := &[]*x509.Certificate{}
	s.acme.Install = func(_ context.Context, chain, key string) error {
		blk, _ := pem.Decode([]byte(chain))
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return err
		}
		if !strings.Contains(key, "PRIVATE KEY") {
			return errors.New("no key")
		}
		*installed = append(*installed, c)
		return nil
	}
	old := installedCert
	installedCert = func() (*x509.Certificate, error) {
		if len(*installed) == 0 {
			return nil, errors.New("none")
		}
		return (*installed)[len(*installed)-1], nil
	}
	t.Cleanup(func() { installedCert = old })
	return s, ca, installed
}

func TestACMEOrderInstallRenew(t *testing.T) {
	s, ca, installed := acmeTestServer(t)
	ctx := context.Background()
	// switched off: nothing is asked for
	if ok, err := s.acmeOnce(ctx, false); ok || err != nil || ca.Orders != 0 {
		t.Fatalf("off: %v %v, %d orders", ok, err, ca.Orders)
	}
	a := ACMESettings{On: true, Email: "admin@x.test", Directory: ca.URL("/dir")}
	_ = s.store.SetSetting(ctx, settingACME, a)
	// on without the agreement: still nothing
	if ok, _ := s.acmeOnce(ctx, false); ok || ca.Orders != 0 || ca.Accounts != 0 {
		t.Fatal("asked without the agreement to the terms")
	}
	a.Agreed = true
	_ = s.store.SetSetting(ctx, settingACME, a)
	ok, err := s.acmeOnce(ctx, false)
	if err != nil || !ok || len(*installed) != 1 {
		t.Fatalf("first order: %v %v, %d installed", ok, err, len(*installed))
	}
	got := s.acmeSettings(ctx)
	if got.LastOK.IsZero() || got.LastErr != "" || got.AccountKey == "" || strings.Contains(got.AccountKey, "PRIVATE KEY") {
		t.Fatalf("state after the order: %+v", got)
	}
	if k, err := s.store.OpenSecret(sealACMEKey, got.AccountKey); err != nil || !strings.Contains(k, "PRIVATE KEY") {
		t.Fatal("the account key is not kept sealed")
	}
	if c := (*installed)[0]; c.DNSNames[0] != "mail.x.test" {
		t.Fatalf("names %v", c.DNSNames)
	}
	// not due again: no second order
	if ok, _ := s.acmeOnce(ctx, false); ok || ca.Orders != 1 {
		t.Fatalf("renewed a fresh certificate (%d orders)", ca.Orders)
	}
	// forced ("Fetch now"): same account, no new registration
	if ok, err := s.acmeOnce(ctx, true); !ok || err != nil || ca.Accounts != 1 {
		t.Fatalf("forced: %v %v, %d accounts", ok, err, ca.Accounts)
	}
	// nothing is answered on the challenge path once the order is over
	for _, h := range []http.Handler{s.PublicHandler("8444"), s.Handler()} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", acmecert.ChallengePrefix+"tok1-0", nil)
		req.RemoteAddr = "127.0.0.1:1"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("challenge path answered %d after the order", rec.Code)
		}
	}
}

func TestACMEFailureBacksOff(t *testing.T) {
	s, ca, installed := acmeTestServer(t)
	ctx := context.Background()
	ca.Refuse["mail.x.test"] = true
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	_ = s.store.SetSetting(ctx, settingACME, ACMESettings{On: true, Agreed: true, Directory: ca.URL("/dir")})
	if ok, err := s.acmeOnce(ctx, false); ok || err == nil || len(*installed) != 0 {
		t.Fatalf("refused mail host: %v %v", ok, err)
	}
	a := s.acmeSettings(ctx)
	if a.Failures != 1 || a.LastErr == "" || !a.NextTry.Equal(now.Add(time.Hour)) {
		t.Fatalf("after one failure: %d %q %v", a.Failures, a.LastErr, a.NextTry)
	}
	orders := ca.Orders
	if _, err := s.acmeOnce(ctx, false); err != nil || ca.Orders != orders {
		t.Fatal("asked again before the wait was over")
	}
	now = now.Add(61 * time.Minute)
	_, _ = s.acmeOnce(ctx, false)
	if a := s.acmeSettings(ctx); a.Failures != 2 || !a.NextTry.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("after two failures: %d %v", a.Failures, a.NextTry)
	}
}

func TestACMEDue(t *testing.T) {
	now := time.Now()
	on := ACMESettings{On: true, Agreed: true}
	want := []string{"mail.x.test", "mta-sts.x.test"}
	cert := func(days int, names ...string) *x509.Certificate {
		return &x509.Certificate{NotAfter: now.Add(time.Duration(days) * 24 * time.Hour), DNSNames: names}
	}
	cert0 := cert(60, want...)
	cert0.Issuer.CommonName = "CA"
	for name, c := range map[string]struct {
		a    ACMESettings
		cur  *x509.Certificate
		want bool
	}{
		"off":           {ACMESettings{On: false, Agreed: true}, nil, false},
		"no agreement":  {ACMESettings{On: true}, nil, false},
		"none yet":      {on, nil, true},
		"fresh":         {on, cert0, false},
		"ends soon":     {on, func() *x509.Certificate { c := cert(20, want...); c.Issuer.CommonName = "CA"; return c }(), true},
		"names changed": {on, func() *x509.Certificate { c := cert(60, "mail.x.test"); c.Issuer.CommonName = "CA"; return c }(), true},
		"waiting":       {ACMESettings{On: true, Agreed: true, NextTry: now.Add(time.Hour)}, nil, false},
	} {
		if got, _ := acmeDue(c.a, c.cur, want, now); got != c.want {
			t.Errorf("%s: due %v, want %v", name, got, c.want)
		}
	}
}

// What a round found is written onto the settings as they are now: an
// administrator who switched the certificate off or chose another authority
// while the order ran keeps that choice.
func TestACMEStoreKeepsTheAdminsChoice(t *testing.T) {
	s, _ := testServer(t)
	ctx := context.Background()
	_ = s.store.SetSetting(ctx, settingACME, ACMESettings{On: true, Agreed: true, Directory: "staging", AccountURL: "u1"})
	run := s.acmeSettings(ctx)
	// meanwhile on the page: off, and production
	_ = s.store.SetSetting(ctx, settingACME, ACMESettings{On: false, Agreed: true, Directory: ""})
	run.LastErr, run.Failures, run.AccountURL, run.AccountKey = "boom", 3, "u2", "k"
	if err := s.acmeStore(ctx, run); err != nil {
		t.Fatal(err)
	}
	got := s.acmeSettings(ctx)
	if got.On || got.Directory != "" || got.AccountURL == "u2" || got.LastErr != "boom" || got.Failures != 0 {
		t.Fatalf("the round overwrote the administrator's choice: %+v", got)
	}
}
