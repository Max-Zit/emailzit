package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/sieve"
	"github.com/max-zit/emailzit/internal/store"
)

// The guard of the rule in helperorder.go: every write of the panel that
// needs the root helper is driven with a helper that refuses EVERY call,
// and no refusal may be answered with a success message.
//
// It is the test that found N2, N3 and N4 in the review of 2026-12-25:
// until then "Mailbox deleted.", "Spam settings saved." and "Customer
// created." were shown although the mail server had taken nothing. A new
// write that asks the helper belongs in the table below.

var errHelperDown = errors.New("the mail helper is not answering")

// failMail refuses everything the panel asks of the root helper.
type failMail struct{ stubMail }

func (m *failMail) Apply(context.Context, MailSettings) error              { return errHelperDown }
func (m *failMail) CustomerCreated(context.Context, *store.Customer) error { return errHelperDown }
func (m *failMail) Trash(context.Context, string, string, string) error    { return errHelperDown }
func (m *failMail) Ping(context.Context) error                             { return errHelperDown }
func (m *failMail) DKIM(context.Context, *store.DKIMKey) error             { return errHelperDown }
func (m *failMail) DKIMOff(context.Context, string) error                  { return errHelperDown }
func (m *failMail) Spam(context.Context, string, string) error             { return errHelperDown }
func (m *failMail) Sieve(context.Context, string, string) error            { return errHelperDown }
func (m *failMail) Restore(context.Context, string, string, string, string, string) (*mailhelper.RestoreResult, error) {
	return nil, errHelperDown
}
func (m *failMail) Share(context.Context, string, string, string, string) error {
	return errHelperDown
}
func (m *failMail) Kick(context.Context, string) error { return errHelperDown }

func TestWhatTheUserIsToldWhenTheMailServerRefuses(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	s.Mail = &failMail{}
	h := s.Handler()

	p := &store.Package{Slug: "h", Name: "H", MaxDomains: 3, MaxMailboxes: 4, MaxAliases: 3, StorageMB: 100,
		MailboxMB: 10, MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "H C", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.CreateDomain(ctx, store.Staff, c.ID, "refuse.test", true)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(local string) *store.Mailbox {
		m, err := st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d.ID, LocalPart: local, Password: "a-long-password-1"})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	ana, carl := mk("ana"), mk("carl")

	admin, err := st.CreateUser(ctx, store.NewUser{Username: "h-admin", Role: store.RoleAdmin,
		Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, admin.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	ck := &http.Cookie{Name: "ezsession", Value: tok}

	post := func(path, body string) string {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Origin", "http://example.com")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Host = "example.com"
		r.AddCookie(ck)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusSeeOther {
			t.Errorf("POST %s: %d, want 303", path, w.Code)
		}
		for _, co := range w.Result().Cookies() {
			if co.Name == flashCookie {
				msg, _ := url.QueryUnescape(co.Value)
				return msg
			}
		}
		return ""
	}

	// Every one of these needs the helper, and every one of them must say
	// so. An error message starts with "!" (render.go).
	for _, tc := range []struct{ what, path, body string }{
		{"change the spam setting of a mailbox", "/mailboxes/" + ana.ID + "/spam", "spam_level=strict"},
		{"change the spam setting of a customer", "/customers/" + c.ID + "/spam", "spam_level=strict"},
		{"create a customer", "/customers", "name=New+One&package=" + strconv.FormatInt(p.ID, 10)},
		{"create a mailbox", "/domains/" + d.ID + "/mailboxes", "local=new&password=a-long-password-2&password2=a-long-password-2"},
		{"delete a mailbox without shares", "/mailboxes/" + carl.ID + "/delete", "confirm=" + url.QueryEscape(carl.Address)},
		{"delete a mailbox", "/mailboxes/" + ana.ID + "/delete", "confirm=" + url.QueryEscape(ana.Address)},
		{"delete a domain", "/domains/" + d.ID + "/delete", "confirm=refuse.test"},
		// 0.20: a restore on a server that keeps no nightly copy of the mail
		// must say so, not start something.
		{"bring mail back", "/mailboxes/" + ana.ID + "/restore", "backup=20261229-010000&whole=1"},
	} {
		msg := post(tc.path, tc.body)
		t.Logf("%-38s -> %q", tc.what, msg)
		if !strings.HasPrefix(msg, "!") {
			t.Errorf("%s: the mail server refused everything, and the person reads %q", tc.what, msg)
		}
	}

	// The deletions must have changed nothing, because the mail could not
	// be moved away (finding N2).
	if _, err := st.MailboxByID(ctx, store.Staff, carl.ID); err != nil {
		t.Errorf("the mailbox was deleted although its mail stayed at the live path: %v", err)
	}
	if _, err := st.DomainByID(ctx, store.Staff, d.ID); err != nil {
		t.Errorf("the domain was deleted although its mail stayed at the live path: %v", err)
	}
}

// trashRefusesMail answers every call but refuses to move mail away: the
// case the ping cannot catch, where the row is already gone when the mail
// server says no (finding N2).
type trashRefusesMail struct{ stubMail }

func (m *trashRefusesMail) Trash(context.Context, string, string, string) error {
	return errHelperDown
}

// TestTheMailServerRefusesToMoveMailAway proves what happens when the row
// is gone and the mail is not: the person is told, the mail is written down
// as left behind, and the next apply of the mail configuration moves it.
func TestTheMailServerRefusesToMoveMailAway(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	s.Mail = &trashRefusesMail{}
	h := s.Handler()

	p := &store.Package{Slug: "l", Name: "L", MaxDomains: 2, MaxMailboxes: 2, MaxAliases: 2, StorageMB: 100,
		MailboxMB: 10, MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "L C", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.CreateDomain(ctx, store.Staff, c.ID, "left.test", true)
	if err != nil {
		t.Fatal(err)
	}
	m, err := st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d.ID, LocalPart: "dana", Password: "a-long-password-1"})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := st.CreateUser(ctx, store.NewUser{Username: "l-admin", Role: store.RoleAdmin,
		Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, admin.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/mailboxes/"+m.ID+"/delete",
		strings.NewReader("confirm="+url.QueryEscape(m.Address)))
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("Origin", "http://example.com")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Host = "example.com"
	r.AddCookie(&http.Cookie{Name: "ezsession", Value: tok})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	msg := ""
	for _, co := range w.Result().Cookies() {
		if co.Name == flashCookie {
			msg, _ = url.QueryUnescape(co.Value)
		}
	}
	t.Logf("deleting a mailbox whose mail cannot be moved -> %q", msg)
	if !strings.HasPrefix(msg, "!") {
		t.Errorf("the mail stayed at the live path and the person reads %q", msg)
	}
	// the row is gone, so the leftover has to be written down
	list, err := st.MailLeftovers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Address() != m.Address {
		t.Fatalf("mail left behind: %d rows, want the one of %s", len(list), m.Address)
	}
	// and a helper that answers again clears it
	s.Mail = &stubMail{}
	s.retryMailLeftovers(ctx)
	if list, err = st.MailLeftovers(ctx); err != nil || len(list) != 0 {
		t.Errorf("after a good try %d rows are left, %v", len(list), err)
	}
}

// TestTheFiltersAndTheAutoReplyWhenTheMailServerRefuses: since 0.20 the
// personal Sieve script is written by the helper from the database, so
// the row goes first and a refusal must come back as "saved here, but the
// mail server did not take it" - never as nothing at all. Both the mail
// user's own page and the API go through this one function.
func TestTheFiltersAndTheAutoReplyWhenTheMailServerRefuses(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	s.Mail = &failMail{}
	p := &store.Package{Slug: "f", Name: "F", MaxDomains: 1, MaxMailboxes: 2, MaxAliases: 1, StorageMB: 100,
		MailboxMB: 10, MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "F C", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.CreateDomain(ctx, store.Staff, c.ID, "sieve.test", true)
	if err != nil {
		t.Fatal(err)
	}
	m, err := st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d.ID, LocalPart: "ana", Password: "a-long-password-1"})
	if err != nil {
		t.Fatal(err)
	}
	err = s.setMailboxAutoReply(ctx, m, sieve.AutoReply{On: true, Body: "away"})
	if !errors.Is(err, errSavedNotApplied) {
		t.Errorf("a refused auto-reply answered %v, want errSavedNotApplied", err)
	}
	// The setting IS stored: every apply writes the scripts again, so it
	// heals by itself. That is the whole reason the order changed.
	raw, err := st.MailboxSieve(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "away") {
		t.Errorf("the setting was not stored, so nothing can repair it later: %s", raw)
	}
}
