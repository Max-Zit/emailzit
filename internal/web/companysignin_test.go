package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// F4: somebody who only ever uses the company sign-in is not locked on
// /account for ever.
//
// Staff made in the panel carry MustChangePassword. Before 0.21 the gate
// in requireUser skipped only ViaSSO and ViaActing, so a company
// (OIDC) session was sent to /account on every page - and /account then
// asked for a "current password" that person never received, because the
// temporary one was never used. Seen live on ez-mail1 by the FullZit
// routine.
//
// And the other half, which is why ViaCompany is NOT folded into
// oneClick: such a session may still not set a password without giving
// the current one. A stolen session must not turn into a password.
func TestACompanySignInIsNotStuckOnChooseAPassword(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()

	u, err := st.CreateUser(ctx, store.NewUser{Username: "oidc-staff", Role: store.RoleAdmin,
		Password: "a-temporary-password-1", MustChangePassword: true})
	if err != nil {
		t.Fatal(err)
	}
	if !u.MustChangePassword {
		t.Fatal("staff made in the panel no longer carry MustChangePassword; this test is then pointless")
	}
	tok, x, err := st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSessionVia(ctx, x, store.ViaCompany); err != nil {
		t.Fatal(err)
	}
	ck := &http.Cookie{Name: "ezsession", Value: tok}

	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Host = "example.com"
		r.AddCookie(ck)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// The panel is open to them, not only /account.
	for _, path := range []string{"/", "/mailboxes", "/settings/security"} {
		w := get(path)
		if w.Code == http.StatusSeeOther && w.Header().Get("Location") == "/account" {
			t.Errorf("GET %s sent a company sign-in to /account to choose a password", path)
		}
	}

	// But setting a password still needs the current one: the page must
	// not offer the first-password form to this session.
	acc := get("/account")
	if acc.Code != http.StatusOK {
		t.Fatalf("GET /account: %d", acc.Code)
	}
	if !strings.Contains(acc.Body.String(), `name="current"`) {
		t.Error("/account does not ask a company sign-in for the current password")
	}

	// And it is really enforced, not only hidden.
	r := httptest.NewRequest(http.MethodPost, "/account/password",
		strings.NewReader("password=a-brand-new-password-2&password2=a-brand-new-password-2"))
	r.RemoteAddr = "127.0.0.1:1234"
	r.Host = "example.com"
	r.Header.Set("Origin", "http://example.com")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(ck)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code == http.StatusSeeOther {
		t.Error("a company session set a new password without giving the current one")
	}
}
