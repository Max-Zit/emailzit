package web

import "net/http"

// The session cookie is SameSite=Strict. A browser that arrives from
// another site - the identity provider's callback, a console's link - does
// not send it, and it does not send it on a redirect that answers such a
// request either: a 303 from the callback straight to the start page lands
// on the sign-in although the session was just made. So the answer to a
// request that comes from another site is a small fixed page that opens a
// local address of this panel again, now same-site, with the cookie.
//
// The page carries nothing of the request: only the target, which the
// caller has already checked, a meta refresh (no script, so the strict
// content security policy stays as it is) and a plain link for a browser
// that does not follow the refresh. It is never stored by a cache and it
// sends no Referer onward.

// bounceData is what the bounce page shows.
type bounceData struct {
	To string
}

// localTarget tells whether p is a path on THIS panel: one slash, not two,
// no backslash right after it, no control character. The same rule as
// safeNext, but a refusal is reported instead of replaced, so a caller's
// mistake shows in a test rather than as a quiet trip to the start page.
func localTarget(p string) bool {
	return p != "" && safeNext(p) == p
}

// bounce answers 200 with the fixed page that opens to again, same-site.
// to must be a local path the caller already checked (safeNext,
// safeMailNext, a fixed path of its own); anything else goes to the start
// page. A flash message set before the call is shown on the target,
// because the bounce does not read it.
func (s *Server) bounce(w http.ResponseWriter, r *http.Request, to string) {
	if !localTarget(to) {
		to = "/"
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.render(w, r, http.StatusOK, "bounce", &Page{Title: "One moment", Refresh: to, Data: &bounceData{To: to}})
}

// bounceErr is redirectErr for a request that came from another site: the
// error message goes into the flash cookie, which the browser keeps from
// this answer and sends with the same-site request the page makes.
func (s *Server) bounceErr(w http.ResponseWriter, r *http.Request, to, msg string) {
	s.flash(w, r, "!"+translate(s.lang(r, userFrom(r)), msg))
	s.bounce(w, r, to)
}
