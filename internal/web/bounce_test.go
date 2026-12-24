package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// bounceTarget reads the address back out of a bounce page.
func bounceTarget(body string) string {
	const mark = `<meta http-equiv="refresh" content="0;url=`
	i := strings.Index(body, mark)
	if i < 0 {
		return ""
	}
	rest := body[i+len(mark):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return html.UnescapeString(rest[:j])
}

// TestBouncePage: the page that opens a local address again, same-site,
// shows nothing but that address, is never cached, sends no Referer, has
// no script of its own, keeps the flash message for the page it opens and
// refuses to open anything that is not on this panel.
func TestBouncePage(t *testing.T) {
	s, _ := testServer(t)
	run := func(to string, withFlash bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/login/oidc/callback?state=x&code=<b>evil</b>", nil)
		if withFlash {
			r.AddCookie(&http.Cookie{Name: flashCookie, Value: "Saved."})
		}
		w := httptest.NewRecorder()
		s.secure(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.bounce(w, r, to) })).ServeHTTP(w, r)
		return w
	}
	w := run("/login/2fa?next=%2Fcustomers&x=1", true)
	body := w.Body.String()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	if got := bounceTarget(body); got != "/login/2fa?next=%2Fcustomers&x=1" {
		t.Fatalf("refresh to %q", got)
	}
	if !strings.Contains(body, `href="/login/2fa?next=%2fcustomers&amp;x=1"`) && !strings.Contains(body, `href="/login/2fa?next=%2Fcustomers&amp;x=1"`) {
		t.Fatalf("no plain link to the target:\n%s", body)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("headers %v", w.Header())
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("csp %q", csp)
	}
	if strings.Contains(body, "evil") || strings.Contains(body, "<script>") {
		t.Fatal("the page shows something of the request, or has an inline script")
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == flashCookie {
			t.Fatal("the bounce page took the flash message that belongs to the next page")
		}
	}
	for _, bad := range []string{"https://evil.example/", "//evil.example/", "/\\evil.example", "/\tx", "", "javascript:alert(1)"} {
		if got := bounceTarget(run(bad, false).Body.String()); got != "/" {
			t.Errorf("%q bounced to %q", bad, got)
		}
	}
}
