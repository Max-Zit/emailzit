package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// TestForeignIDs walks every panel route that carries an {id} as a customer
// who may write, but with the REAL ids of another customer's domain,
// mailbox, alias and app password.
//
// TestRoles walks the same routes with ids that do not exist, so until now
// nothing ever tried a foreign id that is really there: the store functions
// all take a Scope and hand the check to MailboxByID / DomainByID /
// AliasByID, which was read in the review of 2026-12-25 but never proven
// (finding N7). This test proves it: nothing of the other customer may be
// read or changed.
func TestForeignIDs(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	s.Mail = &stubMail{}
	h := s.Handler()

	p := &store.Package{Slug: "f", Name: "F", MaxDomains: 3, MaxMailboxes: 3, MaxAliases: 3, StorageMB: 100,
		MailboxMB: 10, MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	// two customers, each with everything a route can name
	type party struct {
		c     *store.Customer
		d     *store.Domain
		m     *store.Mailbox
		alias *store.Alias
		appID string
	}
	make := func(name, domain, local string) *party {
		c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: name, PackageID: p.ID})
		if err != nil {
			t.Fatal(err)
		}
		d, err := st.CreateDomain(ctx, store.Staff, c.ID, domain, true)
		if err != nil {
			t.Fatal(err)
		}
		m, err := st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d.ID, LocalPart: local, Password: "a-long-password-1"})
		if err != nil {
			t.Fatal(err)
		}
		al, err := st.CreateAlias(ctx, store.Staff, d.ID, "all", []string{m.Address}, false)
		if err != nil {
			t.Fatal(err)
		}
		_, ap, err := st.CreateAppPassword(ctx, m.ID, "phone")
		if err != nil {
			t.Fatal(err)
		}
		return &party{c: c, d: d, m: m, alias: al, appID: ap.ID}
	}
	a := make("A", "aaa.test", "ana")
	b := make("B", "bbb.test", "boris")

	// a user of A who may write
	u, err := st.CreateUser(ctx, store.NewUser{Username: "a-user", Role: store.RoleCustomer, CustomerID: a.c.ID,
		Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	ck := &http.Cookie{Name: "ezsession", Value: tok}

	// what B's ids are called in a route
	foreign := map[string]string{
		"/domains/":   b.d.ID,
		"/mailboxes/": b.m.ID,
		"/aliases/":   b.alias.ID,
		"/customers/": b.c.ID,
	}
	wild := regexp.MustCompile(`\{[^}]*\}`)
	tried, leaked := 0, 0
	for _, rt := range s.routes {
		method, pattern, _ := strings.Cut(rt.pattern, " ")
		if !strings.Contains(pattern, "{id}") || rt.who == "mail" {
			continue
		}
		id := ""
		for prefix, v := range foreign {
			if strings.HasPrefix(pattern, prefix) {
				id = v
			}
		}
		if id == "" {
			continue // an id of something this customer cannot have at all
		}
		path := strings.ReplaceAll(pattern, "{id}", id)
		path = strings.ReplaceAll(path, "{pid}", b.appID)
		path = wild.ReplaceAllString(path, b.m.ID) // any further wildcard
		path = strings.ReplaceAll(path, "{$}", "")

		body := "x=1&confirm=" + b.m.Address + "&name=taken&password=a-long-password-2&password2=a-long-password-2" +
			"&spam_level=strict&local=taken&destination=" + b.m.Address
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Origin", "http://example.com")
		r.Host = "example.com"
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		r.AddCookie(ck)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		tried++
		if w.Code >= 500 {
			t.Errorf("%s %s with a foreign id: %d", method, path, w.Code)
		}
		// nothing of B may be shown
		if w.Code == http.StatusOK {
			for _, secret := range []string{b.m.Address, b.d.Name, b.c.Name + " "} {
				if strings.Contains(w.Body.String(), secret) {
					t.Errorf("%s %s showed %q of the other customer", method, path, secret)
					leaked++
				}
			}
		}
	}
	if tried < 10 {
		t.Fatalf("only %d routes with a foreign id were tried", tried)
	}

	// and nothing of B may have changed
	if _, err := st.MailboxByID(ctx, store.Scope{CustomerID: b.c.ID}, b.m.ID); err != nil {
		t.Errorf("the mailbox of the other customer is gone: %v", err)
	}
	if _, err := st.DomainByID(ctx, store.Scope{CustomerID: b.c.ID}, b.d.ID); err != nil {
		t.Errorf("the domain of the other customer is gone: %v", err)
	}
	if _, err := st.AliasByID(ctx, store.Scope{CustomerID: b.c.ID}, b.alias.ID); err != nil {
		t.Errorf("the alias of the other customer is gone: %v", err)
	}
	if n, err := st.CountAppPasswords(ctx, b.m.ID); err != nil || n != 1 {
		t.Errorf("the app passwords of the other customer: %d, %v (want 1)", n, err)
	}
	mb, err := st.MailboxByID(ctx, store.Staff, b.m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mb.DisplayName == "taken" || mb.Disabled {
		t.Errorf("the mailbox of the other customer was changed: name %q, disabled %v", mb.DisplayName, mb.Disabled)
	}
	t.Logf("%d routes tried with the other customer's real ids, %d leaks", tried, leaked)
}
