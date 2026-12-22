package web

// The page on which the owner of a new mailbox sets its first password.
//
// A mailbox made over the API gets a random password nobody is told; the
// link to this page is sent by mail to the address the technician gave.
// This is the only page of EmailZit that acts on a token in a URL without
// a sign-in, so it is kept narrow:
//
//   - one use, bound to one mailbox, and it runs out after 72 hours;
//   - an unknown, used and run-out link are answered exactly the same, so
//     nobody learns from the answer which it was;
//   - the same password rules as everywhere else in the panel;
//   - its own rate limit per address, so the page cannot be hammered;
//   - setting a password any other way kills the open links, and using a
//     link ends every session and webmail token of the mailbox;
//   - it is not indexed and the token never reaches a log or a referrer
//     (the page posts to itself with the token in the form, not the URL).

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// setPasswordPath is the page's address; the mail carries it with ?t=.
const setPasswordPath = "/mail/set-password" // #nosec G101 -- a URL path, not a password

// setPasswordTriesPerMinute is how often one address may try a link. The
// limit of apiRate counts over one minute, so this is per minute: enough
// for a person who mistypes a password, far too little to hunt for a
// token of 32 random characters.
const setPasswordTriesPerMinute = 20

type setPasswordData struct {
	Token   string
	Address string
	// Done is shown after the password was set.
	Done bool
}

func (s *Server) setPasswordRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+setPasswordPath, s.handleSetPassword)
	mux.HandleFunc("POST "+setPasswordPath, s.handleSetPassword)
}

// setPasswordLink is the whole link that goes into the mail.
func (s *Server) setPasswordLink(base, secret string) string {
	return base + setPasswordPath + "?t=" + secret
}

func (s *Server) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	// The token comes in the query on the first visit (the link in the
	// mail) and in the form afterwards, so it is not in the address bar of
	// the page that submits the password.
	secret := strings.TrimSpace(r.FormValue("t"))
	if secret == "" {
		secret = strings.TrimSpace(r.URL.Query().Get("t"))
	}
	lang := s.lang(r, nil)
	ip := clientIP(r)
	page := func(status int, d *setPasswordData, msg string) {
		p := &Page{Title: "Set your mailbox password", Data: d, Error: msg}
		if status == http.StatusOK && d.Done {
			p.Error = ""
		}
		s.render(w, r, status, "setpassword", p)
	}
	// Not a word about which link it was: unknown, used and run out all
	// answer the same.
	refuse := func() {
		page(http.StatusNotFound, &setPasswordData{}, translate(lang,
			"This link does not work any more. Ask whoever set up the mailbox for a new one."))
	}
	if secret == "" {
		refuse()
		return
	}
	if !s.apiRate.allowN("setpw:"+ip, s.now(), setPasswordTriesPerMinute) {
		w.Header().Set("Retry-After", "60")
		page(http.StatusTooManyRequests, &setPasswordData{}, translate(lang, "Too many attempts. Try again in a minute."))
		return
	}
	m, err := s.store.PasswordLinkMailbox(r.Context(), secret)
	switch {
	case errors.Is(err, store.ErrNotFound):
		refuse()
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	d := &setPasswordData{Token: secret, Address: m.Address}
	if r.Method == http.MethodGet {
		page(http.StatusOK, d, "")
		return
	}
	pw, pw2 := r.FormValue("password"), r.FormValue("password2")
	if pw != pw2 {
		page(http.StatusBadRequest, d, translate(lang, "The passwords do not match."))
		return
	}
	box, err := s.store.UsePasswordLink(r.Context(), secret, pw)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// somebody used the same link in the meantime
		refuse()
		return
	case err != nil:
		page(http.StatusBadRequest, d, err.Error())
		return
	}
	s.auditFor(r, box.CustomerID, box.Address, "mailbox.password.link-used", "mailbox:"+box.Address,
		"the first password was set through the one-time link")
	page(http.StatusOK, &setPasswordData{Address: box.Address, Done: true}, "")
}

// sendPasswordLink mails the one-time link to the address the technician
// gave. It goes out as the server itself, like every other notice.
func (s *Server) sendPasswordLink(ctx context.Context, m *store.Mailbox, to, secret string, expires time.Time) error {
	if s.SystemMail == nil {
		return errors.New("this server cannot send mail yet")
	}
	link := s.setPasswordLink(s.PublicPanelURL(ctx), secret)
	subject := "Set the password of " + m.Address
	body := "A mailbox was set up for you:\n\n" +
		"    " + m.Address + "\n\n" +
		"Choose its password here:\n\n" +
		"    " + link + "\n\n" +
		"The link works once and only until " + expires.UTC().Format("2006-01-02 15:04") + " UTC.\n" +
		"If you did not expect this mail, ignore it: without the link nobody can use the mailbox.\n"
	return s.SystemMail(ctx, "", []string{to}, subject, body)
}
