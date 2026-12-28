package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
	"github.com/max-zit/emailzit/internal/store"
)

const factorSecretA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const factorSecretB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
const factorPassword = "correct horse battery staple"

// TestSecondFactorsOfAnAccount drives the panel pages of finding N8: adding
// a second authenticator app needs the password AND a code of an app the
// account already has, a wrong proof changes nothing, and the last factor
// cannot be removed.
func TestSecondFactorsOfAnAccount(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()

	u, err := st.CreateUser(ctx, store.NewUser{Username: "fadmin", Role: store.RoleAdmin, Password: factorPassword})
	if err != nil {
		t.Fatal(err)
	}
	owner := strconv.FormatInt(u.ID, 10)
	if _, err := st.AddTOTPFactor(ctx, store.OwnerUser, owner, "Phone", factorSecretA, 0); err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	ck := &http.Cookie{Name: "ezsession", Value: tok}

	// A clock that can be moved: a code is spent once, so every step of
	// the test waits for the next 30-second window, as a person would.
	clock := time.Now()
	s.SetClock(func() time.Time { return clock })
	next := func() { clock = clock.Add(31 * time.Second) }
	code := func(secret string) string {
		c, err := auth.TOTPCode(secret, clock.Unix()/30)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	post := func(path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Origin", "http://example.com")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Host = "example.com"
		r.AddCookie(ck)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	count := func() int {
		n, err := st.CountFactors(ctx, store.OwnerUser, owner, "")
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	// the page offers the set-up and keeps the new secret in its cookie
	w := post("/account/factors/app/start", "")
	if w.Code != http.StatusOK {
		t.Fatalf("starting the set-up: %d", w.Code)
	}
	var pending *http.Cookie
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "ezfactorapp") {
			pending = c
		}
	}
	if pending == nil {
		t.Fatal("no cookie with the new secret")
	}
	// the key is shown as text, so it can be typed into the app
	secret := ""
	for _, line := range strings.Split(w.Body.String(), "\n") {
		if i := strings.Index(line, `class="secret"`); i >= 0 {
			rest := line[i:]
			if a, b := strings.Index(rest, ">"), strings.Index(rest, "</code>"); a >= 0 && b > a {
				secret = strings.TrimSpace(rest[a+1 : b])
			}
		}
	}
	if len(secret) < 16 {
		t.Fatalf("the page did not show the key as text (%q)", secret)
	}

	// a wrong password changes nothing, however right the codes are
	body := url.Values{"name": {"Tablet"}, "password": {"wrong"},
		"code": {code(factorSecretA)}, "new_code": {code(secret)}}.Encode()
	if w := post("/account/factors/app", body, pending); w.Code != http.StatusBadRequest {
		t.Errorf("a wrong password gave %d", w.Code)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d factors after the refused try", n)
	}

	next()
	// the password alone is not enough either: a factor must prove it
	body = url.Values{"name": {"Tablet"}, "password": {factorPassword},
		"code": {""}, "new_code": {code(secret)}}.Encode()
	if w := post("/account/factors/app", body, pending); w.Code != http.StatusBadRequest {
		t.Errorf("the password without a code gave %d", w.Code)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d factors after the second refused try", n)
	}

	next()
	// with both, the app is added
	body = url.Values{"name": {"Tablet"}, "password": {factorPassword},
		"code": {code(factorSecretA)}, "new_code": {code(secret)}}.Encode()
	if w := post("/account/factors/app", body, pending); w.Code != http.StatusSeeOther {
		t.Fatalf("adding the app gave %d: %s", w.Code, w.Body.String())
	}
	if n := count(); n != 2 {
		t.Fatalf("%d factors after adding one", n)
	}

	next()
	// removing one works with the proof, the last one never does
	list, err := st.Factors(ctx, store.OwnerUser, owner)
	if err != nil {
		t.Fatal(err)
	}
	body = url.Values{"password": {factorPassword}, "code": {code(factorSecretA)}}.Encode()
	if w := post("/account/factors/"+strconv.FormatInt(list[1].ID, 10)+"/delete", body); w.Code != http.StatusSeeOther {
		t.Errorf("removing the second app gave %d", w.Code)
	}
	if n := count(); n != 1 {
		t.Fatalf("%d factors after removing one", n)
	}
	next()
	body = url.Values{"password": {factorPassword}, "code": {code(factorSecretA)}}.Encode()
	if w := post("/account/factors/"+strconv.FormatInt(list[0].ID, 10)+"/delete", body); w.Code != http.StatusBadRequest {
		t.Errorf("removing the last factor gave %d", w.Code)
	}
	if n := count(); n != 1 {
		t.Errorf("the last factor is gone (%d left)", n)
	}
}

// TestSignInWithTheSecondApp proves that a code of ANY of the account's
// apps signs in, not only of the first one, and that a code is spent once.
func TestSignInWithTheSecondApp(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)

	u, err := st.CreateUser(ctx, store.NewUser{Username: "ftwo", Role: store.RoleAdmin, Password: factorPassword})
	if err != nil {
		t.Fatal(err)
	}
	owner := strconv.FormatInt(u.ID, 10)
	if _, err := st.AddTOTPFactor(ctx, store.OwnerUser, owner, "Phone", factorSecretA, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddTOTPFactor(ctx, store.OwnerUser, owner, "Tablet", factorSecretB, 0); err != nil {
		t.Fatal(err)
	}
	step := s.now().Unix() / 30
	second, err := auth.TOTPCode(factorSecretB, step)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/login/2fa", nil)
	f, ok := s.checkAppCode(r.Context(), store.OwnerUser, owner, second)
	if !ok || f.Name != "Tablet" {
		t.Fatalf("the code of the second app was refused (%v %v)", f, ok)
	}
	if _, ok := s.checkAppCode(r.Context(), store.OwnerUser, owner, second); ok {
		t.Error("the same code was accepted twice")
	}
	// the other app is untouched by that
	first, err := auth.TOTPCode(factorSecretA, step)
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := s.checkAppCode(r.Context(), store.OwnerUser, owner, first); !ok || f.Name != "Phone" {
		t.Errorf("the first app was spent by the second one's code (%v %v)", f, ok)
	}
}

// The limit of authenticator apps is spelled out in the message the person
// reads, so the number in the text and the constant must stay in step.
func TestTheTextOfTheAppLimit(t *testing.T) {
	if store.MaxTOTPFactors != 5 {
		t.Fatalf("the limit is %d, but the message says five apps (factorpages.go)", store.MaxTOTPFactors)
	}
}
