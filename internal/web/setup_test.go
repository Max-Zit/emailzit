package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// The first-run setup needs the token, makes exactly one administrator
// even when two requests come at once, and does not work without a token,
// not even while there are no users.
func TestSetupNeedsTheTokenAndRunsOnce(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler() // once: Handler builds the route list, the requests below run in parallel
	post := func(token, user string) int {
		form := url.Values{"token": {token}, "username": {user}, "password": {"correct horse battery staple"},
			"password2": {"correct horse battery staple"}}
		r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://example.com")
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// no token: no setup, whatever is sent
	if code := post("", "nobody"); code != http.StatusForbidden {
		t.Errorf("setup without a token answered %d", code)
	}
	if n, _ := st.UserCount(ctx); n != 0 {
		t.Fatalf("setup without a token made %d users", n)
	}
	s.SetSetupToken("the-token-123")
	if code := post("wrong", "nobody"); code != http.StatusBadRequest {
		t.Errorf("a wrong token answered %d", code)
	}
	// two at once with the right token: one administrator
	var wg sync.WaitGroup
	for _, u := range []string{"first", "second"} {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			post("the-token-123", u)
		}(u)
	}
	wg.Wait()
	if n, _ := st.UserCount(ctx); n != 1 {
		t.Errorf("the setup made %d administrators", n)
	}
	if code := post("the-token-123", "third"); code != http.StatusSeeOther {
		t.Errorf("setup after the first administrator answered %d", code)
	}
	if n, _ := st.UserCount(ctx); n != 1 {
		t.Errorf("the setup ran again: %d users", n)
	}
}
