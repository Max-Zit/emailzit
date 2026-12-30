package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// What a CUSTOMER login may do, pinned (A1 of 2026-12-30).
//
// Two decisions live here, and both were silent until 0.21:
//
//  1. Bringing mail back out of the provider's nightly copies is STAFF
//     work. `write` includes RoleCustomer, so until 0.21 a tenant could
//     start a restore that reads the provider's SFTP target, unseals it
//     with the provider's one backup passphrase, fills the panel's disk
//     and holds a server-wide lock.
//  2. Four eyes is about the provider's own people. A customer acting on
//     their OWN mailbox is let through at once, as in every panel of this
//     kind. That is the decision (see fourEyes in approvals.go), so it is
//     asserted rather than left to be re-discovered as a hole.
func TestWhatACustomerLoginMayDo(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()

	p := &store.Package{Slug: "c", Name: "C", MaxDomains: 2, MaxMailboxes: 4, MaxAliases: 2, StorageMB: 100,
		MailboxMB: 10, MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "C C", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.CreateDomain(ctx, store.Staff, c.ID, "tenant.test", true)
	if err != nil {
		t.Fatal(err)
	}
	m, err := st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d.ID, LocalPart: "ana",
		Password: "a-long-password-1"})
	if err != nil {
		t.Fatal(err)
	}
	// Four eyes ON, so the second decision is really being tested.
	if err := st.SetSetting(ctx, settingFourEyes, true); err != nil {
		t.Fatal(err)
	}

	u, err := st.CreateUser(ctx, store.NewUser{Username: "tenant", Role: store.RoleCustomer, CustomerID: c.ID,
		Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	ck := &http.Cookie{Name: "ezsession", Value: tok}

	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Host = "example.com"
		r.AddCookie(ck)
		if method == http.MethodPost {
			r.Header.Set("Origin", "http://example.com")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 1. The restore is not theirs - neither the page nor the start.
	if w := do(http.MethodGet, "/mailboxes/"+m.ID+"/restore", ""); w.Code == http.StatusOK {
		t.Errorf("a customer opened the restore page (%d); it is staff work", w.Code)
	}
	if w := do(http.MethodPost, "/mailboxes/"+m.ID+"/restore", "backup=20261229-010000&whole=1"); w.Code == http.StatusSeeOther {
		t.Errorf("a customer started a restore (%d); it is staff work", w.Code)
	}
	// And the button is not on their mailbox page either, so they are not
	// shown a door they cannot open.
	page := do(http.MethodGet, "/mailboxes/"+m.ID, "")
	if page.Code != http.StatusOK {
		t.Fatalf("a customer cannot open their own mailbox page: %d", page.Code)
	}
	if strings.Contains(page.Body.String(), "/restore") {
		t.Error("the mailbox page offers a customer the restore button")
	}
	// The auto-reply IS theirs: it is the mailbox's own setting.
	if !strings.Contains(page.Body.String(), "/auto_reply") {
		t.Error("the mailbox page does not offer a customer the auto-reply")
	}

	// 2. Four eyes does not stand in a customer's way on their own
	// mailbox: the change happens, and nothing is left waiting.
	before, err := st.Approvals(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w := do(http.MethodPost, "/mailboxes/"+m.ID+"/reset-2fa", "confirm="+url.QueryEscape(m.Address))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("a customer resetting the 2FA of their own mailbox: %d, want 303", w.Code)
	}
	after, err := st.Approvals(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Errorf("a customer's change on their own mailbox was put to an administrator (%d waiting, was %d); "+
			"that is a decision to make on purpose, not by accident", len(after), len(before))
	}
}
