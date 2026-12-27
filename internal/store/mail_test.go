package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/max-zit/emailzit/internal/testdb"
)

func TestMain(m *testing.M) { os.Exit(testdb.Main(m)) }

func open(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.UseSecretKey(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	return st
}

type fixture struct {
	st         *Store
	pkg        *Package
	a, b       *Customer
	da, db     *Domain
	ana, berta *Mailbox
}

const pw = "Test-password-123"

func setup(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{st: open(t)}
	f.pkg = &Package{Slug: "small", Name: "Small", MaxDomains: 2, MaxMailboxes: 3, MaxAliases: 3, StorageMB: 3000, MailboxMB: 1000,
		MaxMailboxMB: 2000, SendPerHour: 10, SendPerDay: 50, CustomerPerHour: 20, RcptPerMsg: 10}
	must(t, f.st.SavePackage(ctx, f.pkg))
	var err error
	f.a, err = f.st.CreateCustomer(ctx, NewCustomer{Name: "A", PackageID: f.pkg.ID})
	must(t, err)
	f.b, err = f.st.CreateCustomer(ctx, NewCustomer{Name: "B", PackageID: f.pkg.ID, ExternalID: "ext-b"})
	must(t, err)
	f.da, err = f.st.CreateDomain(ctx, Scope{CustomerID: f.a.ID}, "", "a.test", true)
	must(t, err)
	f.db, err = f.st.CreateDomain(ctx, Staff, f.b.ID, "B.test", true)
	must(t, err)
	f.ana, err = f.st.CreateMailbox(ctx, Scope{CustomerID: f.a.ID}, NewMailbox{DomainID: f.da.ID, LocalPart: "Ana", Password: pw})
	must(t, err)
	f.berta, err = f.st.CreateMailbox(ctx, Staff, NewMailbox{DomainID: f.db.ID, LocalPart: "berta", Password: pw})
	must(t, err)
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A customer can never see or change another customer's objects, whatever
// IDs it sends.
func TestCustomerIsolation(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	sa := Scope{CustomerID: f.a.ID}
	if f.ana.Address != "ana@a.test" || f.db.Name != "b.test" {
		t.Fatalf("names not normalised: %s %s", f.ana.Address, f.db.Name)
	}
	if _, err := f.st.DomainByID(ctx, sa, f.db.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("domain of B visible to A")
	}
	if _, err := f.st.MailboxByID(ctx, sa, f.berta.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("mailbox of B visible to A")
	}
	// a customer scope ignores the customer ID it passes
	d, err := f.st.CreateDomain(ctx, sa, f.b.ID, "sneaky.test", false)
	must(t, err)
	if d.CustomerID != f.a.ID {
		t.Fatal("domain created for another customer")
	}
	if _, err := f.st.CreateMailbox(ctx, sa, NewMailbox{DomainID: f.db.ID, LocalPart: "x", Password: pw}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mailbox in B's domain: %v", err)
	}
	if _, err := f.st.CreateAlias(ctx, sa, f.db.ID, "x", []string{"ana@a.test"}, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("alias in B's domain: %v", err)
	}
	// routing mail into another customer's mailbox by alias is refused
	if _, err := f.st.CreateAlias(ctx, sa, f.da.ID, "x", []string{"berta@b.test"}, false); err == nil || !strings.Contains(err.Error(), "another customer") {
		t.Fatalf("alias to B's mailbox: %v", err)
	}
	if err := f.st.SetCatchAll(ctx, sa, f.da.ID, "berta@b.test"); err == nil {
		t.Fatal("catch-all to B's mailbox")
	}
	for name, err := range map[string]error{
		"update":   f.st.UpdateMailbox(ctx, sa, f.berta.ID, MailboxUpdate{QuotaMB: 10}),
		"password": errOf(f.st.SetMailboxPassword(ctx, sa, f.berta.ID, pw+"x", false)),
		"2fa":      errOf(f.st.ResetMailboxTwoFactor(ctx, sa, f.berta.ID)),
		"delete":   f.st.DeleteMailbox(ctx, sa, f.berta.ID),
		"domain":   f.st.DeleteDomain(ctx, sa, f.db.ID),
		"verify":   f.st.SetDomainVerified(ctx, sa, f.db.ID, false),
		"catchall": f.st.SetCatchAll(ctx, sa, f.db.ID, ""),
		"bad id":   f.st.DeleteMailbox(ctx, sa, "x'; DROP TABLE mailboxes; --"),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s on B's object: %v", name, err)
		}
	}
	list, err := f.st.Mailboxes(ctx, sa, MailboxFilter{CustomerID: f.b.ID})
	must(t, err)
	for _, m := range list {
		if m.CustomerID != f.a.ID {
			t.Fatal("B's mailbox in A's list")
		}
	}
	doms, err := f.st.Domains(ctx, sa, f.b.ID)
	must(t, err)
	for _, d := range doms {
		if d.CustomerID != f.a.ID {
			t.Fatal("B's domain in A's list")
		}
	}
	// B's data is untouched
	if _, err := f.st.MailboxByID(ctx, Staff, f.berta.ID); err != nil {
		t.Fatal(err)
	}
}

func TestPackageLimits(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	sa := Scope{CustomerID: f.a.ID}
	_, err := f.st.CreateDomain(ctx, sa, "", "second.test", true)
	must(t, err)
	if _, err := f.st.CreateDomain(ctx, sa, "", "third.test", true); !errors.Is(err, ErrLimit) {
		t.Fatalf("third domain: %v", err)
	}
	if _, err := f.st.CreateMailbox(ctx, sa, NewMailbox{DomainID: f.da.ID, LocalPart: "big", Password: pw, QuotaMB: 2001}); err == nil {
		t.Fatal("mailbox above the largest size")
	}
	// storage: 3000 MB, ana has 1000
	_, err = f.st.CreateMailbox(ctx, sa, NewMailbox{DomainID: f.da.ID, LocalPart: "b", Password: pw, QuotaMB: 1500})
	must(t, err)
	if _, err := f.st.CreateMailbox(ctx, sa, NewMailbox{DomainID: f.da.ID, LocalPart: "c", Password: pw, QuotaMB: 600}); !errors.Is(err, ErrLimit) {
		t.Fatalf("storage over the package: %v", err)
	}
	_, err = f.st.CreateMailbox(ctx, sa, NewMailbox{DomainID: f.da.ID, LocalPart: "c", Password: pw, QuotaMB: 500})
	must(t, err)
	if _, err := f.st.CreateMailbox(ctx, sa, NewMailbox{DomainID: f.da.ID, LocalPart: "d", Password: pw, QuotaMB: 1}); !errors.Is(err, ErrLimit) {
		t.Fatalf("fourth mailbox: %v", err)
	}
	// a customer cannot lift its own sending limits
	h := 1000
	must(t, f.st.UpdateMailbox(ctx, sa, f.ana.ID, MailboxUpdate{QuotaMB: 1000, SendPerHour: &h}))
	m, _ := f.st.MailboxByID(ctx, Staff, f.ana.ID)
	if m.SendPerHour != nil {
		t.Fatal("customer changed the sending limit")
	}
	// suspended customers cannot add anything
	must(t, f.st.SetCustomerStatus(ctx, f.a.ID, CustomerSuspended, "unpaid"))
	if _, err := f.st.CreateAlias(ctx, sa, f.da.ID, "info", []string{"ana@a.test"}, false); !errors.Is(err, ErrInactive) {
		t.Fatalf("alias while suspended: %v", err)
	}
}

// The views Postfix and Dovecot read follow the state of customers,
// domains and mailboxes.
func TestMailViews(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	db := f.st.Pool()
	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		must(t, db.QueryRow(ctx, q, args...).Scan(&n))
		return n
	}
	pw, _, err := f.st.CreateAppPassword(ctx, f.ana.ID, "Thunderbird")
	must(t, err)
	login := func() int {
		return count(`SELECT count(*) FROM mda_logins WHERE username=$1 AND hash=encode(sha256(convert_to($2,'UTF8')),'hex')`, "ana@a.test", pw)
	}
	if login() != 1 {
		t.Fatal("app password not accepted by the Dovecot view")
	}
	if count(`SELECT count(*) FROM mda_logins WHERE username='ana@a.test' AND hash=encode(sha256(convert_to('wrong','UTF8')),'hex')`) != 0 {
		t.Fatal("wrong password accepted")
	}
	if count(`SELECT count(*) FROM mta_sender_logins WHERE sender='ana@a.test' AND login='ana@a.test'`) != 1 {
		t.Fatal("ana may not send as herself")
	}
	_, err = f.st.CreateAlias(ctx, Scope{CustomerID: f.a.ID}, f.da.ID, "info", []string{"ana@a.test", "x@example.org"}, true)
	must(t, err)
	if count(`SELECT count(*) FROM mta_sender_logins WHERE sender='info@a.test' AND login='ana@a.test'`) != 1 {
		t.Fatal("send-as alias missing")
	}
	if count(`SELECT count(*) FROM mta_sender_logins WHERE sender='berta@b.test' AND login='ana@a.test'`) != 0 {
		t.Fatal("ana may send as berta")
	}
	// a send-as alias on a domain the customer only added, not proved,
	// sends as nobody: anyone can add paypal.test
	forged, err := f.st.CreateDomain(ctx, Scope{CustomerID: f.a.ID}, "", "paypal.test", false)
	must(t, err)
	_, err = f.st.CreateAlias(ctx, Scope{CustomerID: f.a.ID}, forged.ID, "service", []string{"ana@a.test"}, true)
	must(t, err)
	if count(`SELECT count(*) FROM mta_sender_logins WHERE sender='service@paypal.test'`) != 0 {
		t.Fatal("a send-as alias on an unverified domain may send")
	}
	// nor on a domain staff disabled
	_, err = db.Exec(ctx, `UPDATE domains SET disabled=true WHERE id=$1`, f.da.ID)
	must(t, err)
	if count(`SELECT count(*) FROM mta_sender_logins WHERE sender='info@a.test'`) != 0 {
		t.Fatal("a send-as alias on a disabled domain may send")
	}
	_, err = db.Exec(ctx, `UPDATE domains SET disabled=false WHERE id=$1`, f.da.ID)
	must(t, err)
	must(t, f.st.SetCatchAll(ctx, Staff, f.da.ID, "ana@a.test"))
	if count(`SELECT count(*) FROM mta_aliases WHERE address='@a.test'`) != 1 || count(`SELECT count(*) FROM mta_aliases WHERE address='ana@a.test'`) != 1 {
		t.Fatal("catch-all or identity alias missing")
	}
	// A catch-all must not swallow the DMARC report address: virtual
	// aliases are resolved before the transport map, so without a row of
	// its own the report lands in the catch-all mailbox and the domain's
	// DMARC page stays empty.
	if count(`SELECT count(*) FROM mta_aliases WHERE address='dmarc-reports@a.test' AND destinations='dmarc-reports@a.test'`) != 1 {
		t.Fatal("the DMARC report address has no row of its own")
	}
	var uid int
	var home string
	must(t, db.QueryRow(ctx, `SELECT uid, home FROM mda_users WHERE username='ana@a.test'`).Scan(&uid, &home))
	if uid != f.a.UID() || home != "/var/vmail/"+f.a.ID+"/a.test/ana" {
		t.Fatalf("uid %d home %s", uid, home)
	}
	var uidB int
	must(t, db.QueryRow(ctx, `SELECT uid FROM mda_users WHERE username='berta@b.test'`).Scan(&uidB))
	if uidB == uid {
		t.Fatal("two customers share a UID")
	}
	// suspension: still receives, cannot sign in or send
	must(t, f.st.SetCustomerStatus(ctx, f.a.ID, CustomerSuspended, ""))
	if login() != 0 || count(`SELECT count(*) FROM mta_sender_logins WHERE login='ana@a.test'`) != 0 {
		t.Fatal("suspended customer can sign in or send")
	}
	if count(`SELECT count(*) FROM mta_mailboxes WHERE address='ana@a.test'`) != 1 {
		t.Fatal("suspended customer no longer receives")
	}
	// termination: mail refused
	must(t, f.st.SetCustomerStatus(ctx, f.a.ID, CustomerTerminated, ""))
	if count(`SELECT count(*) FROM mta_mailboxes WHERE address='ana@a.test'`) != 0 || count(`SELECT count(*) FROM mta_domains WHERE name='a.test'`) != 0 {
		t.Fatal("terminated customer still receives")
	}
	// unverified domains receive nothing
	d, err := f.st.CreateDomain(ctx, Scope{CustomerID: f.b.ID}, "", "new.test", false)
	must(t, err)
	if count(`SELECT count(*) FROM mta_domains WHERE name=$1`, d.Name) != 0 {
		t.Fatal("unverified domain receives mail")
	}
}

func TestMailUserSignIn(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	if _, err := f.st.CheckMailboxPassword(ctx, "ANA@a.test", pw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.CheckMailboxPassword(ctx, "ana@a.test", "wrong-password-1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("wrong password accepted")
	}
	must(t, f.st.SetCustomerStatus(ctx, f.a.ID, CustomerSuspended, ""))
	if _, err := f.st.CheckMailboxPassword(ctx, "ana@a.test", pw); !errors.Is(err, ErrNotFound) {
		t.Fatal("mail user of a suspended customer signed in")
	}
}

func TestAppPasswordFormat(t *testing.T) {
	p := NewAppPassword()
	if len(p) != 23 || strings.Count(p, "-") != 3 || strings.ContainsAny(p, "01lo") {
		t.Fatal(p)
	}
	if NewAppPassword() == p {
		t.Fatal("not random")
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"Example.COM.": "example.com", "bücher.de": "xn--bcher-kva.de", "a.b.c.test": "a.b.c.test"} {
		got, err := NormalizeDomain(in)
		if err != nil || got != want {
			t.Errorf("%s → %s %v", in, got, err)
		}
	}
	for _, bad := range []string{"localhost", "a..b", "-a.test", "a.123", "a_b.test", "x.test/", "a\n.test"} {
		if _, err := NormalizeDomain(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, bad := range []string{".a", "a.", "a..b", "a b", "a@b", "ä", strings.Repeat("a", 65)} {
		if ValidLocalPart(bad) == nil {
			t.Errorf("local part %q accepted", bad)
		}
	}
	if a, err := ParseAddress("Ana.B+tag@Example.COM"); err != nil || a != "ana.b+tag@example.com" {
		t.Fatal(a, err)
	}
	for _, bad := range []string{"ana", "ana@", "<a@b.test>", "a@b.test, c@d.test", "a\r\n@b.test"} {
		if _, err := ParseAddress(bad); err == nil {
			t.Errorf("address %q accepted", bad)
		}
	}
}

// The first mailbox of a domain gets the required addresses postmaster and
// abuse (RFC 5321, RFC 2142), and they do not use up the alias limit.
func TestRequiredAliases(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	list, err := f.st.Aliases(ctx, Scope{CustomerID: f.a.ID}, "", f.da.ID)
	must(t, err)
	found := map[string][]string{}
	for _, a := range list {
		found[a.Address] = a.Destinations
	}
	for _, name := range []string{"postmaster", "abuse"} {
		d := found[name+"@a.test"]
		if len(d) != 1 || d[0] != "ana@a.test" {
			t.Fatalf("%s@a.test points to %v", name, d)
		}
	}
	// the package allows 3 aliases; the two required ones are extra
	for _, n := range []string{"info", "sales", "jobs"} {
		if _, err := f.st.CreateAlias(ctx, Scope{CustomerID: f.a.ID}, f.da.ID, n, []string{"ana@a.test"}, false); err != nil {
			t.Fatalf("alias %s: %v", n, err)
		}
	}
	if _, err := f.st.CreateAlias(ctx, Scope{CustomerID: f.a.ID}, f.da.ID, "more", []string{"ana@a.test"}, false); !errors.Is(err, ErrLimit) {
		t.Fatalf("alias limit not enforced: %v", err)
	}
	// a second mailbox does not create them again
	if _, err := f.st.CreateMailbox(ctx, Scope{CustomerID: f.a.ID}, NewMailbox{DomainID: f.da.ID, LocalPart: "nikola", Password: pw}); err != nil {
		t.Fatal(err)
	}
	var n int
	must(t, f.st.Pool().QueryRow(ctx, `SELECT count(*) FROM aliases WHERE address='postmaster@a.test'`).Scan(&n))
	if n != 1 {
		t.Fatalf("postmaster@a.test exists %d times", n)
	}
}

// The delivery log of a customer holds the mail of its VERIFIED domains
// only: a customer who adds gmail.test (anyone can add any name) does not
// read what the other customers send there.
func TestDeliveryLogOnlyVerifiedDomains(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	for _, l := range [][2]string{
		{"ana@a.test", "friend@gmail.test"},     // A sends out
		{"berta@b.test", "boss@gmail.test"},     // B sends out
		{"news@gmail.test", "ana@a.test"},       // A receives
		{"berta@b.test", "ana@a.test"},          // B to A
		{"stranger@gmail.test", "x@other.test"}, // nobody's
	} {
		_, err := f.st.db.Exec(ctx, `INSERT INTO mail_log(at, sender, recipient, status) VALUES(now(), $1, $2, 'sent')`, l[0], l[1])
		must(t, err)
	}
	// A adds gmail.test without proving it
	_, err := f.st.CreateDomain(ctx, Scope{CustomerID: f.a.ID}, "", "gmail.test", false)
	must(t, err)
	list, err := f.st.DeliveryLog(ctx, Scope{CustomerID: f.a.ID}, LogFilter{})
	must(t, err)
	if len(list) != 3 {
		t.Errorf("A sees %d entries, want its own 3: %+v", len(list), list)
	}
	for _, e := range list {
		if e.Sender == "berta@b.test" && e.Recipient == "boss@gmail.test" || e.Sender == "stranger@gmail.test" {
			t.Errorf("A sees mail through an unverified domain: %+v", e)
		}
	}
	list, err = f.st.DeliveryLog(ctx, Scope{CustomerID: f.b.ID}, LogFilter{})
	must(t, err)
	if len(list) != 2 {
		t.Errorf("B sees %d entries, want its own 2: %+v", len(list), list)
	}
	if list, _ := f.st.DeliveryLog(ctx, Staff, LogFilter{}); len(list) != 5 {
		t.Errorf("staff see %d entries, want all 5", len(list))
	}
}

// A list never cuts a limit down silently: too large is an error, All is
// every row (the nightly mail backup lost every customer after the 500th).
func TestListLimits(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	_, err := f.st.db.Exec(ctx, `INSERT INTO customers(id, name, package_id)
		SELECT gen_random_uuid(), 'Bulk ' || i, $1 FROM generate_series(1, 600) i`, f.pkg.ID)
	must(t, err)
	if _, err := f.st.Customers(ctx, CustomerFilter{Limit: 501}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("limit 501: %v", err)
	}
	if l, err := f.st.Customers(ctx, CustomerFilter{}); err != nil || len(l) != 200 {
		t.Fatalf("default: %d %v", len(l), err)
	}
	if l, err := f.st.Customers(ctx, CustomerFilter{Limit: All}); err != nil || len(l) != 602 {
		t.Fatalf("all: %d %v", len(l), err)
	}
	if _, err := f.st.Mailboxes(ctx, Staff, MailboxFilter{Limit: 100000}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("mailboxes limit 100000: %v", err)
	}
	_, err = f.st.db.Exec(ctx, `INSERT INTO mailboxes(id, customer_id, domain_id, local_part, address, quota_mb, package_id)
		SELECT gen_random_uuid(), $1, $2, 'u' || i, 'u' || i || '@b.test', 1, package_id FROM mailboxes, generate_series(1, 1100) i WHERE id = $3`, f.b.ID, f.db.ID, f.berta.ID)
	must(t, err)
	if l, err := f.st.Mailboxes(ctx, Staff, MailboxFilter{CustomerID: f.b.ID}); err != nil || len(l) != 1000 {
		t.Fatalf("mailboxes default: %d %v", len(l), err)
	}
	if l, err := f.st.Mailboxes(ctx, Staff, MailboxFilter{CustomerID: f.b.ID, Limit: All}); err != nil || len(l) != 1101 {
		t.Fatalf("mailboxes all: %d %v", len(l), err)
	}
}

// Deleting a mailbox must leave no alias, no required alias and no
// catch-all pointing at an address that is gone: Postfix would still
// ACCEPT the mail (mta_aliases) and bounce it at delivery, which sends
// backscatter to senders who never wrote it.
func TestDeleteMailboxCleansAliases(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	sc := Scope{CustomerID: f.a.ID}
	second, err := f.st.CreateMailbox(ctx, sc, NewMailbox{DomainID: f.da.ID, LocalPart: "nikola", Password: pw})
	must(t, err)
	// one alias only to ana, one to ana and nikola, and the catch-all
	_, err = f.st.CreateAlias(ctx, sc, f.da.ID, "only", []string{"ana@a.test"}, false)
	must(t, err)
	_, err = f.st.CreateAlias(ctx, sc, f.da.ID, "both", []string{"ana@a.test", "nikola@a.test"}, false)
	must(t, err)
	must(t, f.st.SetCatchAll(ctx, Staff, f.da.ID, "ana@a.test"))
	must(t, f.st.DeleteMailbox(ctx, sc, f.ana.ID))
	count := func(q string, args ...any) int {
		var n int
		must(t, f.st.Pool().QueryRow(ctx, q, args...).Scan(&n))
		return n
	}
	if n := count(`SELECT count(*) FROM mta_aliases WHERE destinations LIKE '%ana@a.test%'`); n != 0 {
		t.Fatalf("%d aliases still deliver to the deleted mailbox", n)
	}
	if n := count(`SELECT count(*) FROM aliases WHERE address='only@a.test'`); n != 0 {
		t.Fatal("an alias that lost its last destination stayed")
	}
	// postmaster@ and abuse@ are made with the domain and pointed at ana
	for _, name := range []string{"postmaster", "abuse"} {
		if n := count(`SELECT count(*) FROM aliases WHERE address=$1`, name+"@a.test"); n != 0 {
			t.Fatalf("%s@a.test still points at the deleted mailbox", name)
		}
	}
	if n := count(`SELECT count(*) FROM domains WHERE id=$1 AND catch_all=''`, f.da.ID); n != 1 {
		t.Fatal("the catch-all still points at the deleted mailbox")
	}
	// the alias with two destinations keeps the other one
	var dest []string
	must(t, f.st.Pool().QueryRow(ctx, `SELECT destinations FROM aliases WHERE address='both@a.test'`).Scan(&dest))
	if len(dest) != 1 || dest[0] != "nikola@a.test" {
		t.Fatalf("both@a.test points to %v", dest)
	}
	// and the other mailbox is untouched
	if _, err := f.st.MailboxByID(ctx, sc, second.ID); err != nil {
		t.Fatalf("the other mailbox: %v", err)
	}
}

// MaySendAs is what Rspamd asks for the From HEADER of an authenticated
// message; Postfix checks the envelope against the same data. A login that
// is not a mailbox of this server (mail from websites, the HostZit relay)
// is "not known", and nothing is decided for it.
func TestMaySendAs(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	sc := Scope{CustomerID: f.a.ID}
	// a second mailbox of the same customer and a send-as alias
	_, err := f.st.CreateMailbox(ctx, sc, NewMailbox{DomainID: f.da.ID, LocalPart: "sef", Password: pw})
	must(t, err)
	_, err = f.st.CreateAlias(ctx, sc, f.da.ID, "info", []string{"ana@a.test"}, true)
	must(t, err)
	check := func(login string, from ...string) (bool, bool) {
		t.Helper()
		known, allowed, err := f.st.MaySendAs(ctx, login, from)
		must(t, err)
		return known, allowed
	}
	// its own address, and the send-as alias
	for _, from := range []string{"ana@a.test", "info@a.test"} {
		if known, allowed := check("ana@a.test", from); !known || !allowed {
			t.Errorf("ana may not send as %s (known %v)", from, known)
		}
	}
	// a colleague of the SAME domain: this is the hole the rule closes
	if known, allowed := check("ana@a.test", "sef@a.test"); !known || allowed {
		t.Errorf("ana may send as her colleague sef@a.test (known %v)", known)
	}
	// another customer's address, and an address that does not exist
	for _, from := range []string{"berta@b.test", "nobody@a.test"} {
		if known, allowed := check("ana@a.test", from); !known || allowed {
			t.Errorf("ana may send as %s", from)
		}
	}
	// the case of the address does not matter
	if known, allowed := check("Ana@A.test", "ANA@a.test"); !known || !allowed {
		t.Errorf("the check depends on the case (known %v)", known)
	}
	// a login that is not a mailbox here: mail from websites names the
	// hosting account, the HostZit relay has a login of its own
	for _, login := range []string{"wordpress-7", "hostzit-relay-1@mail.example.com", ""} {
		if known, _ := check(login, "anything@a.test"); known {
			t.Errorf("%q counts as a mailbox of this server", login)
		}
	}
	// a mailbox that cannot sign in at all is not known either (Postfix
	// refuses its envelope sender, and it has no session to send with)
	must(t, f.st.UpdateMailbox(ctx, Staff, f.ana.ID, MailboxUpdate{DisplayName: "", QuotaMB: f.ana.QuotaMB,
		Disabled: true, PackageID: f.ana.PackageID}))
	if known, _ := check("ana@a.test", "ana@a.test"); known {
		t.Error("a disabled mailbox is still known to the sender check")
	}
}

// TestMaySendAsPlusAndSeveral: the two the review of 2026-12-23 found in
// the rule as 0.16.0 shipped it. A plus address is the user's OWN address
// (the server delivers it, recipient_delimiter), so refusing it turned
// valid mail away; and the header was read one address deep, so a
// colleague named next to the sender went through.
func TestMaySendAsPlusAndSeveral(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	sc := Scope{CustomerID: f.a.ID}
	_, err := f.st.CreateMailbox(ctx, sc, NewMailbox{DomainID: f.da.ID, LocalPart: "sef", Password: pw})
	must(t, err)
	check := func(login string, from ...string) (bool, bool) {
		t.Helper()
		known, allowed, err := f.st.MaySendAs(ctx, login, from)
		must(t, err)
		return known, allowed
	}
	// her own address with an extension: hers, and it must go out
	for _, from := range []string{"ana+shop@a.test", "ana+a+b@a.test", "ANA+Shop@A.test"} {
		if known, allowed := check("ana@a.test", from); !known || !allowed {
			t.Errorf("ana may not send as her own %s (known %v)", from, known)
		}
	}
	// a colleague's address with an extension is still a colleague's
	if known, allowed := check("ana@a.test", "sef+x@a.test"); !known || allowed {
		t.Errorf("ana may send as sef+x@a.test (known %v)", known)
	}
	// every address of the header counts, in any order
	if known, allowed := check("ana@a.test", "ana@a.test", "sef@a.test"); !known || allowed {
		t.Errorf("a colleague next to her own address goes through (known %v)", known)
	}
	if known, allowed := check("ana@a.test", "sef@a.test", "ana@a.test"); !known || allowed {
		t.Errorf("a colleague first goes through (known %v)", known)
	}
	// several addresses that are ALL hers are fine
	if known, allowed := check("ana@a.test", "ana@a.test", "ana+shop@a.test"); !known || !allowed {
		t.Errorf("her own two addresses are refused (known %v)", known)
	}
	// an empty header decides nothing
	if known, _ := check("ana@a.test"); known {
		t.Error("an empty header counts as known")
	}
}

// errOf keeps only the error of a call that also returns a count.
func errOf(_ int, err error) error { return err }
