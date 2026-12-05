package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/max-zit/emailzit/internal/netacl"
)

// Nothing of this server belongs in a search engine: every answer of the
// panel, the webmail and the sign-in pages carries the header, and both
// listeners serve a robots.txt that keeps crawlers out but leaves
// /.well-known alone (the MTA-STS policy lives there).
func TestNoIndex(t *testing.T) {
	s, st := testServer(t)
	ctx := context.Background()
	if err := st.SetSetting(ctx, settingMail, MailSettings{Hostname: "mail.example.net", MaxMessageMB: 25}); err != nil {
		t.Fatal(err)
	}
	all, err := netacl.Parse([]string{"0.0.0.0/0", "::/0"})
	if err != nil {
		t.Fatal(err)
	}
	s.MgmtACL.Set(all) // the panel listener's address check is not what is tested here
	panel, public := s.Handler(), s.PublicHandler("8444")

	get := func(h http.Handler, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "mail.example.net"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// the header is on the panel's pages, on the sign-ins, on what is not
	// found, and on the redirect of the public ports to webmail
	for _, c := range []struct {
		name string
		h    http.Handler
		path string
	}{
		{"login", panel, "/login"},
		{"webmail sign-in", panel, "/mail/login"},
		{"panel page without a session", panel, "/settings/mail"},
		{"not found", panel, "/nothing-here"},
		{"public redirect to webmail", public, "/"},
		{"autoconfig", public, "/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=ana@acme.test"},
		{"mta-sts policy", public, "/.well-known/mta-sts.txt"},
	} {
		if got := get(c.h, c.path).Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
			t.Errorf("%s: X-Robots-Tag %q", c.name, got)
		}
	}

	// robots.txt on both listeners, and it does not shut out /.well-known
	for _, c := range []struct {
		name string
		h    http.Handler
	}{{"panel", panel}, {"public", public}} {
		w := get(c.h, "/robots.txt")
		if w.Code != http.StatusOK {
			t.Errorf("%s robots.txt: %d", c.name, w.Code)
			continue
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("%s robots.txt: content type %q", c.name, ct)
		}
		body := w.Body.String()
		for _, want := range []string{"User-agent: *", "Allow: /.well-known/", "Disallow: /"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s robots.txt: %q missing from %q", c.name, want, body)
			}
		}
	}
}
