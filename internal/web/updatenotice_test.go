package web

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/update"
)

// The notice "a new version is available": administrators see it on every
// page except the Updates page itself, other roles never do. The × hides
// it for that user for five days, in every browser; a newer version shows
// it again at once.
func TestUpdateNotice(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	s.DevNo2FA = true
	s.Version = "0.13.0"
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	const pw = "correct horse battery staple"
	for n, role := range map[string]string{"anna": store.RoleAdmin, "vera": store.RoleViewer} {
		if _, err := st.CreateUser(ctx, store.NewUser{Username: n, Password: pw, Role: role}); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	login := func(user string) *http.Client {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if loc := post(t, cl, srv.URL, "/login", url.Values{"username": {user}, "password": {pw}}); loc != "/" {
			t.Fatalf("login %s went to %q", user, loc)
		}
		return cl
	}
	anna, vera := login("anna"), login("vera")

	body := func(c *http.Client, path string) string {
		t.Helper()
		resp, err := c.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	const hide = `action="/settings/version/hide-notice"`
	shown := func(c *http.Client, path string) bool { return strings.Contains(body(c, path), hide) }
	available := func(v string) {
		s.upd.mu.Lock()
		if v == "" {
			s.upd.latest = nil
		} else {
			s.upd.latest = &update.Manifest{Version: v}
		}
		s.upd.mu.Unlock()
	}

	if shown(anna, "/") {
		t.Fatal("notice without a newer version")
	}
	available("0.13.0") // not newer
	if shown(anna, "/") {
		t.Fatal("notice for the version that is installed")
	}

	available("0.14.0")
	page := body(anna, "/domains")
	for _, want := range []string{hide, "EmailZit 0.14.0 is available (installed: 0.13.0).", `href="/settings/version"`,
		`href="https://github.com/Max-Zit/emailzit/releases/tag/v0.14.0"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the notice lacks %q", want)
		}
	}
	if shown(anna, "/settings/version") {
		t.Error("notice on the Updates page itself")
	}
	if shown(vera, "/") {
		t.Error("a viewer sees the notice")
	}
	if loc := post(t, vera, srv.URL, "/settings/version/hide-notice", url.Values{}); loc == "/" {
		t.Error("a viewer may hide the notice")
	}

	// × hides it for this user, in every browser
	if loc := post(t, anna, srv.URL, "/settings/version/hide-notice", url.Values{}); loc != "/" {
		t.Fatalf("hiding went to %q", loc)
	}
	other := login("anna")
	if shown(anna, "/") || shown(other, "/domains") {
		t.Error("notice still there after the ×")
	}
	now = now.Add(5*24*time.Hour - time.Minute)
	if shown(anna, "/") {
		t.Error("notice back before five days")
	}
	now = now.Add(2 * time.Minute)
	if !shown(anna, "/") {
		t.Error("notice not back after five days")
	}

	// a version newer than the hidden one shows it again at once
	post(t, anna, srv.URL, "/settings/version/hide-notice", url.Values{})
	if shown(anna, "/") {
		t.Fatal("notice right after the ×")
	}
	available("0.15.0")
	if !shown(anna, "/") {
		t.Error("a newer version does not show the notice again")
	}

	// a mailbox user never sees it (the webmail layout has no notice)
	if strings.Contains(body(anna, "/mail/login"), hide) {
		t.Error("the mailbox sign-in shows the notice")
	}
}

func TestShowUpdateNotice(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour)
	cases := []struct {
		name              string
		available, hidden string
		until             *time.Time
		want              bool
	}{
		{"nothing available", "", "", nil, false},
		{"never hidden", "0.14.0", "", nil, true},
		{"hidden, still waiting", "0.14.0", "0.14.0", &later, false},
		{"hidden, time is up", "0.14.0", "0.14.0", &now, true},
		{"a newer one than the hidden", "0.15.0", "0.14.0", &later, true},
		{"hidden version without a time", "0.14.0", "0.14.0", nil, true},
	}
	for _, c := range cases {
		if got := showUpdateNotice(c.available, c.hidden, c.until, now); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
