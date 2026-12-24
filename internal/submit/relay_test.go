package submit

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/tlsutil"
)

// fakeRelayStore is the database of the relay in the tests. acme.test is a
// mail domain here, shop.test is hosted on HostZit (set by the test), and
// down.test cannot be asked about.
type fakeRelayStore struct {
	mu       sync.Mutex
	pass     string
	limits   store.SendLimits
	hour     int // recipients of an unknown customer's domain in the last hour
	sent     int
	log      []store.RelayMail
	touched  bool
	noLimits bool
}

func (f *fakeRelayStore) CheckRelayLogin(ctx context.Context, user, pass string) (string, int64, error) {
	if user != "hostzit-relay@mail.test" || pass != f.pass {
		return "", 0, store.ErrNotFound
	}
	return "relay-1", 7, nil
}

func (f *fakeRelayStore) TouchRelayLogin(ctx context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.touched = true
	return nil
}

func (f *fakeRelayStore) DomainCustomer(ctx context.Context, domain string) (string, error) {
	switch domain {
	case "acme.test":
		return "cust-1", nil
	case "other-customer.test": // a mail domain of a customer this link does not serve
		return "other-customer", nil
	}
	return "", store.ErrNotFound
}

func (f *fakeRelayStore) RelayLimits(ctx context.Context, customerID string) (*store.SendLimits, error) {
	if f.noLimits {
		return nil, errors.New("database is away")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	l := f.limits
	l.CustomerID = customerID
	l.CustomerHour = f.sent
	return &l, nil
}

func (f *fakeRelayStore) RelayDomainHour(ctx context.Context, domain string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hour, nil
}

func (f *fakeRelayStore) LogRelaySent(ctx context.Context, customerID string, rcpts int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent += rcpts
	return nil
}

func (f *fakeRelayStore) LogRelay(ctx context.Context, m store.RelayMail) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, m)
	return nil
}

func (f *fakeRelayStore) entries() []store.RelayMail {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]store.RelayMail(nil), f.log...)
}

// startRelay runs the relay on a loopback port and returns its address.
func startRelay(t *testing.T, f *fakeRelayStore, got chan<- string) string {
	return startRelayWith(t, f, got, 1<<20)
}

// startRelayWith also says how large a message may be.
func startRelayWith(t *testing.T, f *fakeRelayStore, got chan<- string, max int64, tweak ...func(*RelayServer)) string {
	t.Helper()
	cert, err := tlsutil.LoadOrCreate(t.TempDir(), "panel", "EmailZit test", 1)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &RelayServer{Store: f, Log: slog.New(slog.DiscardHandler), TLS: tlsutil.ServerConfig(cert),
		Hostname: func(context.Context) string { return "mail.test" },
		MaxBytes: func(context.Context) int64 { return max },
		Dial:     fakePostfix(got),
		Hosted: func(_ context.Context, linkID int64, domain string) (string, bool, Waiting) {
			if linkID != 7 {
				return "", false, NotWaiting // only the link of the login asks
			}
			switch domain {
			case "acme.test":
				return "cust-1", true, NotWaiting // the websites of that customer are on this HostZit
			case "shop.test":
				return "", true, NotWaiting // hosted, but the customer is not in EmailZit
			case "down.test":
				return "", false, WaitingForHostZit // HostZit cannot be asked
			case "waiting.test":
				return "", false, WaitingForDNS // its proof is not in the public DNS yet
			}
			return "", false, NotWaiting
		},
		// the link serves every customer except the one of other.test
		Serves: func(_ context.Context, linkID int64, customerID string) bool {
			return linkID == 7 && customerID != "other-customer"
		},
		// the login works only from the address of its own link
		Allows: func(_ context.Context, linkID int64, ip string) bool {
			return linkID == 7 && ip == "127.0.0.1"
		},
	}
	for _, f := range tweak {
		f(s)
	}
	go func() { _ = s.Serve(ctx, l) }()
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

// signedIn returns a client that has signed in with the relay login.
func signedIn(t *testing.T, addr, pass string) *smtp.Client {
	t.Helper()
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true, ServerName: "mail.test"}); err != nil { // #nosec G402 -- our own test certificate
		t.Fatal(err)
	}
	host, _, _ := net.SplitHostPort(addr)
	if err := c.Auth(smtp.PlainAuth("", "hostzit-relay@mail.test", pass, host)); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRelayTakesMailOfAHostedWebsite(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret", limits: store.SendLimits{CustomerPerHour: 100, RcptPerMsg: 10}}
	got := make(chan string, 4)
	addr := startRelay(t, f, got)
	c := signedIn(t, addr, "s3cret")
	if err := c.Mail("web@acme.test"); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{"a@example.test", "b@example.test"} {
		if err := c.Rcpt(to); err != nil {
			t.Fatal(err)
		}
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("From: Shop <web@acme.test>\r\nSubject: Order\r\n\r\nThank you.\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("the message was not taken: %v", err)
	}
	_ = c.Quit()

	session := <-got
	for _, want := range []string{"XCLIENT LOGIN=relay", "MAIL FROM:<web@acme.test>", "RCPT TO:<a@example.test>", "Thank you."} {
		if !strings.Contains(session, want) {
			t.Errorf("Postfix did not see %q in:\n%s", want, session)
		}
	}
	if f.sent != 2 {
		t.Errorf("counted %d recipients, want 2", f.sent)
	}
	e := f.entries()
	if len(e) != 1 || e[0].Status != "sent" || e[0].CustomerID != "cust-1" || e[0].QueueID != "ABC123" || e[0].Rcpts != 2 {
		t.Errorf("the relay log holds %+v", e)
	}
	if !f.touched {
		t.Error("the last use of the login was not recorded")
	}
}

func TestRelayRefusesAForeignSenderAndAForeignFrom(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret", limits: store.SendLimits{CustomerPerHour: 100, RcptPerMsg: 10}}
	got := make(chan string, 4)
	addr := startRelay(t, f, got)
	c := signedIn(t, addr, "s3cret")

	// a domain nobody hosts
	err := c.Mail("someone@other.test")
	if err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("a foreign sender domain was answered with %v", err)
	}
	// HostZit cannot be asked: try again later, do not refuse for good
	if err := c.Mail("someone@down.test"); err == nil || !strings.Contains(err.Error(), "451") || !strings.Contains(err.Error(), "hosting server cannot be asked") {
		t.Fatalf("an unreachable HostZit was answered with %v", err)
	}
	// waiting for the public DNS of the domain says so, not that the
	// hosting server could not be asked: the owner of the website reads
	// this text in HostZit (its finding in the joint test J3)
	if err := c.Mail("web@waiting.test"); err == nil || !strings.Contains(err.Error(), "451") || !strings.Contains(err.Error(), "public DNS") {
		t.Fatalf("a domain whose proof is still missing was answered with %v", err)
	}
	// a domain HostZit hosts, but the From header is of another domain
	if err := c.Mail("web@shop.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("a@example.test"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("From: web@acme.test\r\nSubject: x\r\n\r\nhi\r\n")); err != nil {
		t.Fatal(err)
	}
	err = w.Close()
	if err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("a From of another domain was answered with %v", err)
	}
	_ = c.Quit()

	var reasons []string
	for _, e := range f.entries() {
		if e.Status != "refused" {
			t.Errorf("entry %+v is not a refusal", e)
		}
		reasons = append(reasons, e.Reason)
	}
	if len(reasons) != 2 || !strings.Contains(reasons[1], "another domain") {
		t.Errorf("the refusals are %q", reasons)
	}
}

func TestRelayKeepsTheLimits(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret", limits: store.SendLimits{CustomerPerHour: 3, RcptPerMsg: 1}}
	got := make(chan string, 4)
	addr := startRelay(t, f, got)
	c := signedIn(t, addr, "s3cret")
	if err := c.Mail("web@acme.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("a@example.test"); err != nil {
		t.Fatal(err)
	}
	err := c.Rcpt("b@example.test")
	if err == nil || !strings.Contains(err.Error(), "452") {
		t.Fatalf("the second recipient was answered with %v", err)
	}
	_ = c.Quit()

	// a domain of HostZit without a customer here has its own limit
	f2 := &fakeRelayStore{pass: "s3cret", hour: RelayUnknownPerHour}
	addr2 := startRelay(t, f2, got)
	c2 := signedIn(t, addr2, "s3cret")
	if err := c2.Mail("web@shop.test"); err != nil {
		t.Fatal(err)
	}
	if err := c2.Rcpt("a@example.test"); err == nil || !strings.Contains(err.Error(), "452") {
		t.Fatalf("the hourly limit of the domain was answered with %v", err)
	}
	_ = c2.Quit()
}

func TestRelayRefusesAWrongPasswordAndAuthWithoutTLS(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret"}
	got := make(chan string, 4)
	addr := startRelay(t, f, got)

	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true, ServerName: "mail.test"}); err != nil { // #nosec G402 -- our own test certificate
		t.Fatal(err)
	}
	host, _, _ := net.SplitHostPort(addr)
	err = c.Auth(smtp.PlainAuth("", "hostzit-relay@mail.test", "wrong", host))
	if err == nil || !strings.Contains(err.Error(), "535") {
		t.Fatalf("a wrong password was answered with %v", err)
	}
	// Without a sign-in no mail is taken, and AUTH before STARTTLS is
	// refused (the client of net/smtp hangs up after a failed sign-in and
	// will not try AUTH in the clear, so ask by hand).
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	tc := textproto.NewConn(raw)
	if _, _, err := tc.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	if err := tc.PrintfLine("EHLO h1.test"); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := tc.ReadResponse(250); err != nil {
		t.Fatal(err)
	} else if strings.Contains(msg, "AUTH") {
		t.Error("AUTH is offered before STARTTLS")
	}
	if err := tc.PrintfLine("MAIL FROM:<web@acme.test>"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tc.ReadResponse(530); err != nil {
		t.Errorf("MAIL FROM without a sign-in: %v", err)
	}
	if err := tc.PrintfLine("AUTH PLAIN AGhvc3R6aXQtcmVsYXlAbWFpbC50ZXN0AHMzY3JldA=="); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tc.ReadResponse(538); err != nil {
		t.Errorf("a sign-in without TLS: %v", err)
	}
}

func TestEnvelopeAddress(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"FROM:<a@b.test>", "a@b.test", true},
		{"from:<a@b.test> SIZE=100 BODY=8BITMIME", "a@b.test", true},
		{" FROM: <a@b.test>", "a@b.test", true},
		{"FROM:<@relay.test:a@b.test>", "a@b.test", true},
		{"FROM:<>", "", true},
		{"TO:<a@b.test>", "", false},
		{"FROM:a@b.test", "", false},
		{"FROM:<a@b.test", "", false},
	} {
		got, _, ok := envelope(c.in, "FROM")
		if ok != c.ok || got != c.want {
			t.Errorf("envelope(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// A message larger than the limit is refused and the connection ends (the
// rest of the message is not read away); the next message goes over a new
// connection. A client that says SIZE is told before it sends.
func TestRelayRefusesATooLargeMessage(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret", limits: store.SendLimits{CustomerPerHour: 100, RcptPerMsg: 10}}
	got := make(chan string, 4)
	addr := startRelayWith(t, f, got, 2048)
	c := signedIn(t, addr, "s3cret")
	if err := c.Mail("web@acme.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("a@example.test"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("From: web@acme.test\r\nSubject: big\r\n\r\n" + strings.Repeat("x", 4096) + "\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err == nil || !strings.Contains(err.Error(), "552") {
		t.Fatalf("a message over the limit was answered with %v", err)
	}
	if err := c.Mail("web@acme.test"); err == nil {
		t.Error("the connection was kept open after a message over the limit")
	}
	c2 := signedIn(t, addr, "s3cret")
	if err := c2.Mail("web@acme.test"); err != nil {
		t.Fatalf("a new connection does not work: %v", err)
	}
	_ = c2.Quit()
	if e := f.entries(); len(e) != 1 || e[0].Reason != "the message is too large" {
		t.Errorf("the relay log holds %+v", e)
	}
}

// A link that serves only its own customers never carries the mail of
// another customer's mail domain, even though the domain is here
// (INTEGRATION.md E13).
func TestRelayRefusesADomainOfAnotherCustomer(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret", limits: store.SendLimits{CustomerPerHour: 100, RcptPerMsg: 10}}
	addr := startRelay(t, f, make(chan string, 2))
	c := signedIn(t, addr, "s3cret")
	defer func() { _ = c.Quit() }()
	if err := c.Mail("web@other-customer.test"); err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("a mail domain of another customer was answered with %v", err)
	}
}

// The login of one HostZit must not send with the mail domain of a
// customer whose websites are on ANOTHER HostZit: a link that serves every
// customer has to show that its own HostZit holds the domain (found in the
// joint test J5 of the HostZit routine).
func TestRelayRefusesAMailDomainOfAnotherHostZit(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret", limits: store.SendLimits{CustomerPerHour: 100, RcptPerMsg: 10}}
	addr := startRelayWith(t, f, make(chan string, 2), 1<<20, func(s *RelayServer) {
		// this HostZit hosts nothing of acme.test
		s.Hosted = func(context.Context, int64, string) (string, bool, Waiting) { return "", false, NotWaiting }
	})
	c := signedIn(t, addr, "s3cret")
	defer func() { _ = c.Quit() }()
	if err := c.Mail("web@acme.test"); err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("the mail domain of a customer of another HostZit was answered with %v", err)
	}
}

// A customer an administrator assigned to the link needs no question to
// HostZit: the assignment is their own word (and a client's own HostZit is
// linked exactly that way).
func TestRelayTakesAnAssignedCustomerWithoutAsking(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret", limits: store.SendLimits{CustomerPerHour: 100, RcptPerMsg: 10}}
	asked := false
	addr := startRelayWith(t, f, make(chan string, 2), 1<<20, func(s *RelayServer) {
		s.Hosted = func(context.Context, int64, string) (string, bool, Waiting) {
			asked = true
			return "", false, NotWaiting
		}
		s.Assigned = func(_ context.Context, linkID int64, customerID string) bool {
			return linkID == 7 && customerID == "cust-1"
		}
	})
	c := signedIn(t, addr, "s3cret")
	defer func() { _ = c.Quit() }()
	if err := c.Mail("web@acme.test"); err != nil {
		t.Fatalf("the mail of an assigned customer was refused: %v", err)
	}
	if asked {
		t.Fatal("HostZit was asked about the domain of an assigned customer")
	}
}

// The relay port is open for the addresses of all links together, so the
// login of one link must not work from the server of another (E8).
func TestRelayLoginOnlyFromTheAddressesOfItsLink(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret"}
	addr := startRelayWith(t, f, make(chan string, 2), 1<<20, func(s *RelayServer) {
		s.Allows = func(context.Context, int64, string) bool { return false } // another link's server
	})
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.StartTLS(&tls.Config{InsecureSkipVerify: true, ServerName: "mail.test"}); err != nil { // #nosec G402 -- our own test certificate
		t.Fatal(err)
	}
	host, _, _ := net.SplitHostPort(addr)
	if err := c.Auth(smtp.PlainAuth("", "hostzit-relay@mail.test", "s3cret", host)); err == nil || !strings.Contains(err.Error(), "535") {
		t.Fatalf("the login of another link was answered with %v", err)
	}
}

// fanoutRelayStore is a fakeRelayStore that knows aliases of this server.
type fanoutRelayStore struct {
	*fakeRelayStore
	aliases map[string]int
}

func (f fanoutRelayStore) Fanout(_ context.Context, rcpts []string) (int, error) {
	n := 0
	for _, r := range rcpts {
		if w, ok := f.aliases[r]; ok {
			n += w
		} else {
			n++
		}
	}
	return n, nil
}

// A domain of HostZit without a customer here counts an alias of this
// server as every address it leads to, like a known customer does; an
// alias that alone is above the hourly limit is refused for good.
func TestRelayUnknownDomainCountsAliases(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret", hour: RelayUnknownPerHour - 5}
	st := fanoutRelayStore{f, map[string]int{"team@acme.test": 10, "all@acme.test": RelayUnknownPerHour + 1, "two@acme.test": 2}}
	got := make(chan string, 4)
	addr := startRelayWith(t, f, got, 1<<20, func(s *RelayServer) { s.Store = st })
	c := signedIn(t, addr, "s3cret")
	if err := c.Mail("web@shop.test"); err != nil {
		t.Fatal(err)
	}
	// one envelope recipient, ten addresses: over the 5 left this hour
	if err := c.Rcpt("team@acme.test"); err == nil || !strings.Contains(err.Error(), "452") {
		t.Fatalf("an alias of ten with five left: %v", err)
	}
	f.mu.Lock()
	f.hour = 0
	f.mu.Unlock()
	if err := c.Rcpt("all@acme.test"); err == nil || !strings.Contains(err.Error(), "550") || !strings.Contains(err.Error(), "alone leads to") || strings.Contains(err.Error(), "fewer") {
		t.Fatalf("an alias alone above the hourly limit: %v", err)
	}
	if err := c.Rcpt("two@acme.test"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("From: web@shop.test\r\nSubject: x\r\n\r\nhi\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_ = c.Quit()
	<-got
	var sent []store.RelayMail
	for _, e := range f.entries() {
		if e.Status == "sent" {
			sent = append(sent, e)
		}
	}
	if len(sent) != 1 || sent[0].Rcpts != 2 {
		t.Fatalf("relay_log for the domain holds %+v, want the two addresses of the alias", sent)
	}
}

// TestRelayRunningTotalIsTemporary: a recipient that fits the account's
// hourly limit alone but not next to the recipients before it is answered
// for now (452 4.5.3), so the sending server delivers it in another
// message; only a recipient above the limit on its own is refused for
// good, wherever it stands, and a limit of 0 says the account may not send.
func TestRelayRunningTotalIsTemporary(t *testing.T) {
	f := &fakeRelayStore{pass: "s3cret", limits: store.SendLimits{CustomerPerHour: 12, RcptPerMsg: 10}}
	st := fanoutRelayStore{f, map[string]int{"team@acme.test": 10, "all@acme.test": 13}}
	got := make(chan string, 4)
	addr := startRelayWith(t, f, got, 1<<20, func(s *RelayServer) { s.Store = st })
	c := signedIn(t, addr, "s3cret")
	if err := c.Mail("web@acme.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("team@acme.test"); err != nil {
		t.Fatalf("the alias of ten: %v", err)
	}
	if err := c.Rcpt("team@acme.test"); err == nil || !strings.Contains(err.Error(), "452") || !strings.Contains(err.Error(), "4.5.3") || !strings.Contains(err.Error(), "another message") {
		t.Fatalf("the alias again (20 of 12): %v", err)
	}
	if err := c.Rcpt("a@else.test"); err != nil {
		t.Fatalf("an 11th address: %v", err)
	}
	if err := c.Rcpt("all@acme.test"); err == nil || !strings.Contains(err.Error(), "550") || !strings.Contains(err.Error(), "alone leads to 13") {
		t.Fatalf("an alias above the limit on its own, third: %v", err)
	}
	if err := c.Reset(); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.limits.CustomerPerHour = 0
	f.mu.Unlock()
	if err := c.Mail("web@acme.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("a@else.test"); err == nil || !strings.Contains(err.Error(), "550") || !strings.Contains(err.Error(), "may not send") {
		t.Fatalf("a limit of 0: %v", err)
	}
	_ = c.Quit()
}
