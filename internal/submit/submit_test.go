package submit

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/sendcount"
	"github.com/max-zit/emailzit/internal/store"
)

func TestPrepare(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	msg := "To: Ana <ana@x.test>, bo@y.test\r\nCc: cy@z.test\r\nBcc: secret@w.test\r\nSubject: hi\r\n  folded\r\n\r\nbody\r\n.\r\n"
	p, err := prepare(Request{Extract: true, Sender: "web@acme.test", Name: "Shop Ž", Rcpts: []string{"cmd@q.test,ana@X.test"}}, []byte(msg), "mail.acme.test", now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.rcpts, " ") != "cmd@q.test ana@X.test bo@y.test cy@z.test secret@w.test" {
		t.Fatalf("rcpts %v", p.rcpts)
	}
	d := string(p.data)
	if strings.Contains(d, "secret@") || strings.Contains(d, "\r") || !strings.Contains(d, "Subject: hi\n  folded\n\nbody\n.\n") {
		t.Fatalf("data %q", d)
	}
	if p.from != "web@acme.test" || !strings.HasPrefix(d, "From: =?utf-8?q?Shop_=C5=BD?= <web@acme.test>\nDate: Fri, 30 Oct 2026 12:00:00 +0000\nMessage-ID: <") {
		t.Fatalf("added headers %q", d)
	}

	// without -t the headers do not add recipients
	p, err = prepare(Request{Rcpts: []string{"a@b.test"}}, []byte("From: x@acme.test\nTo: other@c.test\nDate: x\nMessage-ID: <1@x>\n\nhi"), "h", now)
	if err != nil || len(p.rcpts) != 1 || p.from != "x@acme.test" || !strings.HasPrefix(string(p.data), "From: x@acme.test\n") {
		t.Fatalf("%v %+v", err, p)
	}

	bad := map[string]string{
		"no recipients": "From: x@acme.test\n\nhi",
		"two From":      "From: x@acme.test\nFrom: y@acme.test\nTo: a@b.test\n\nhi",
		"bad header":    "From x@acme.test\nTo: a@b.test\n\nhi",
		"bad To":        "From: x@acme.test\nTo: <<a\n\nhi",
		"bare CR":       "From: x@acme.test\nX-A: 1\rFrom: ceo@bank.test\nTo: a@b.test\n\nhi",
		"no From":       "To: a@b.test\n\nhi",
		"two in From":   "From: x@acme.test, y@acme.test\nTo: a@b.test\n\nhi",
		"injection":     "From: x@acme.test\nTo: <a@b.test>\n\nhi",
	}
	for name, m := range bad {
		req := Request{Extract: true}
		if name == "injection" {
			req.Rcpts = []string{"a@b.test>\r\nRCPT TO:<c@d.test"}
		}
		if _, err := prepare(req, []byte(m), "h", now); err == nil || !IsPermanent(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type fakeStore struct {
	l       store.SendLimits
	sent    int
	refused int
	blocked bool
	// disabled: the mailbox is switched off and nothing else is wrong.
	disabled bool
}

func (f *fakeStore) WebSendLimits(ctx context.Context, uid int) (*store.SendLimits, error) {
	if uid != 1000012 {
		return nil, store.ErrNotFound
	}
	l := f.l
	l.WebUID = uid
	l.SentHour, l.SentDay, l.CustomerHour, l.Blocked = f.sent, f.sent, f.sent, f.blocked
	return &l, nil
}
func (f *fakeStore) CustomerSendDomain(ctx context.Context, c, d string) (bool, error) {
	return d == "acme.test", nil
}
func (f *fakeStore) LogSent(ctx context.Context, l *store.SendLimits, n int, ip string) error {
	f.sent += n
	return nil
}
func (f *fakeStore) LogWebRefused(ctx context.Context, uid int, r string) (int, error) {
	f.refused++
	return f.refused, nil
}
func (f *fakeStore) BlockWebSending(ctx context.Context, uid int) (bool, error) {
	was := f.blocked
	f.blocked = true
	return !was, nil
}

// fakePostfix answers one SMTP session and records it.
func fakePostfix(got chan<- string) func(context.Context) (net.Conn, error) {
	return func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			tc := textproto.NewConn(b)
			var log strings.Builder
			_ = tc.PrintfLine("220 fake ESMTP")
			for {
				line, err := tc.ReadLine()
				if err != nil {
					got <- log.String()
					return
				}
				log.WriteString(line + "\n")
				switch {
				case strings.HasPrefix(line, "XCLIENT"):
					_ = tc.PrintfLine("220 fake ESMTP")
				case strings.HasPrefix(line, "RCPT TO:<refuse@"):
					_ = tc.PrintfLine("550 5.1.1 no such user")
				case line == "DATA":
					_ = tc.PrintfLine("354 go ahead")
					body, _ := tc.ReadDotBytes()
					log.WriteString(string(body) + "<end>\n")
					_ = tc.PrintfLine("250 2.0.0 Ok: queued as ABC123")
				case line == "QUIT":
					_ = tc.PrintfLine("221 bye")
					got <- log.String()
					return
				default:
					_ = tc.PrintfLine("250 ok")
				}
			}
		}()
		return a, nil
	}
}

func TestServer(t *testing.T) {
	f := &fakeStore{l: store.SendLimits{CustomerID: "c", PerHour: 4, PerDay: 100, CustomerPerHour: 100, RcptPerMsg: 3}}
	got := make(chan string, 10)
	uid := 1000012
	var blockedUID int
	s := &Server{Store: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		PeerUID:  func(net.Conn) (int, error) { return uid, nil },
		Dial:     fakePostfix(got),
		Hostname: func(context.Context) string { return "mail.acme.test" },
		MaxBytes: func(context.Context) int64 { return 1000 },
		Blocked:  func(u int, r string) { blockedUID = u },
	}
	ctx := context.Background()
	msg := "From: Shop <shop@acme.test>\nTo: a@x.test, b@y.test\nSubject: order\n\nthanks\n.\n"
	id, err := s.process(ctx, uid, Request{Extract: true, Sender: "bounce@acme.test"}, []byte(msg))
	if err != nil || id != "ABC123" {
		t.Fatalf("send: %q %v", id, err)
	}
	session := <-got
	for _, want := range []string{"EHLO mail.acme.test\nXCLIENT LOGIN=web-1000012\nEHLO mail.acme.test\nMAIL FROM:<bounce@acme.test>\nRCPT TO:<a@x.test>\nRCPT TO:<b@y.test>\nDATA\n", "Subject: order\n\nthanks\n.\n<end>"} {
		if !strings.Contains(session, want) {
			t.Fatalf("session misses %q:\n%s", want, session)
		}
	}
	if f.sent != 2 {
		t.Fatal("not counted", f.sent)
	}
	// a foreign -f falls back to the From address
	if _, err := s.process(ctx, uid, Request{Rcpts: []string{"c@x.test"}, Sender: "x@gmail.test"}, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	if session := <-got; !strings.Contains(session, "MAIL FROM:<shop@acme.test>\n") {
		t.Fatal(session)
	}
	// limits: per hour (3 sent, 4 allowed), recipients per message
	if _, err := s.process(ctx, uid, Request{Extract: true}, []byte(msg)); err == nil || IsPermanent(err) || !strings.Contains(err.Error(), "per hour") {
		t.Fatalf("hour limit: %v", err)
	}
	if _, err := s.process(ctx, uid, Request{Rcpts: []string{"1@x.test", "2@x.test", "3@x.test", "4@x.test"}}, []byte(msg)); !IsPermanent(err) {
		t.Fatalf("rcpt limit: %v", err)
	}
	// only the customer's own domains
	if _, err := s.process(ctx, uid, Request{Rcpts: []string{"a@x.test"}}, []byte("From: ceo@bank.test\n\nsend money")); !IsPermanent(err) || !strings.Contains(err.Error(), "bank.test") {
		t.Fatalf("foreign From: %v", err)
	}
	// unknown user IDs are refused
	if _, err := s.process(ctx, 1000099, Request{Rcpts: []string{"a@x.test"}}, []byte(msg)); !IsPermanent(err) {
		t.Fatalf("unknown uid: %v", err)
	}
	// Postfix refusing a recipient is permanent
	f.sent = 0
	if _, err := s.process(ctx, uid, Request{Rcpts: []string{"refuse@x.test"}}, []byte(msg)); !IsPermanent(err) {
		t.Fatalf("postfix 550: %v", err)
	}
	<-got
	// a website that keeps trying is blocked
	f.refused = AbuseThreshold - 1
	_, _ = s.process(ctx, uid, Request{Rcpts: []string{"a@x.test"}}, []byte("From: ceo@bank.test\n\nx"))
	if !f.blocked || blockedUID != uid {
		t.Fatal("not blocked")
	}
	if _, err := s.process(ctx, uid, Request{Rcpts: []string{"a@x.test"}}, []byte(msg)); !IsPermanent(err) || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("blocked: %v", err)
	}
}

// lockedStore is fakeStore for parallel connections.
type lockedStore struct {
	mu sync.Mutex
	f  fakeStore
}

func (s *lockedStore) WebSendLimits(ctx context.Context, uid int) (*store.SendLimits, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.WebSendLimits(ctx, uid)
}
func (s *lockedStore) CustomerSendDomain(ctx context.Context, c, d string) (bool, error) {
	return s.f.CustomerSendDomain(ctx, c, d)
}
func (s *lockedStore) LogSent(ctx context.Context, l *store.SendLimits, n int, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.LogSent(ctx, l, n, ip)
}
func (s *lockedStore) LogWebRefused(ctx context.Context, uid int, r string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.LogWebRefused(ctx, uid, r)
}
func (s *lockedStore) BlockWebSending(ctx context.Context, uid int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.BlockWebSending(ctx, uid)
}

// A hacked website sending from many processes at once: the messages that
// passed but are not logged yet count, so together they stay within the
// hourly limit instead of all passing the same old count.
func TestServerParallel(t *testing.T) {
	ls := &lockedStore{f: fakeStore{l: store.SendLimits{CustomerID: "c", PerHour: 6, PerDay: 100, CustomerPerHour: 100, RcptPerMsg: 3}}}
	got := make(chan string, 100)
	s := &Server{Store: ls, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dial:     fakePostfix(got),
		Hostname: func(context.Context) string { return "mail.acme.test" },
		MaxBytes: func(context.Context) int64 { return 1000 },
		Pending:  &sendcount.Pending{},
	}
	ctx := context.Background()
	msg := "From: shop@acme.test\nTo: a@x.test, b@y.test\n\nx\n"
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.process(ctx, 1000012, Request{Extract: true}, []byte(msg)); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 3 || ls.f.sent != 6 {
		t.Fatalf("%d messages (%d recipients) passed, limit 6 recipients", ok.Load(), ls.f.sent)
	}
}

// The customer whose mail Dovecot runs an auto-reply as (uid 2000001).
func (f *fakeStore) CustomerByMailUID(_ context.Context, uid int) (string, error) {
	if uid != 2000001 {
		return "", store.ErrNotFound
	}
	return "c", nil
}

func (f *fakeStore) SendLimitsFor(_ context.Context, address string) (*store.SendLimits, error) {
	if address != "ana@acme.test" {
		return nil, store.ErrNotFound
	}
	l := f.l
	l.MailboxID, l.WebUID = "mb-ana", 0
	l.SentHour, l.SentDay, l.CustomerHour, l.Blocked = f.sent, f.sent, f.sent, f.blocked || f.disabled
	l.OnlyDisabled = f.disabled && !f.blocked
	return &l, nil
}

func (s *lockedStore) CustomerByMailUID(ctx context.Context, uid int) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.CustomerByMailUID(ctx, uid)
}

func (s *lockedStore) SendLimitsFor(ctx context.Context, address string) (*store.SendLimits, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.SendLimitsFor(ctx, address)
}

// TestMailboxSendsItsAutoReply: Dovecot runs a Sieve auto-reply as the
// MAILBOX's own user and calls sendmail, which Postfix refuses to anybody
// but root - so until 0.17 the out-of-office reply was written and never
// sent, on every server, with nothing in any log to say so (proven on the
// lab server on 2026-12-23: "User unknown(2000001) is not allowed to
// submit mail"). The socket knows the mailbox by the same user ID it
// already reads for a website, and a mailbox may send only as itself.
func TestMailboxSendsItsAutoReply(t *testing.T) {
	f := &fakeStore{l: store.SendLimits{CustomerID: "c", PerHour: 10, PerDay: 100, CustomerPerHour: 100, RcptPerMsg: 3}}
	got := make(chan string, 10)
	uid := 2000001
	s := &Server{Store: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		PeerUID:  func(net.Conn) (int, error) { return uid, nil },
		Dial:     fakePostfix(got),
		Hostname: func(context.Context) string { return "mail.acme.test" },
		MaxBytes: func(context.Context) int64 { return 100000 },
		Blocked:  func(int, string) {},
	}
	ctx := context.Background()
	reply := "From: ana@acme.test\nTo: somebody@x.test\nSubject: out of office\n\nback on Monday\n.\n"
	if _, err := s.process(ctx, uid, Request{Extract: true}, []byte(reply)); err != nil {
		t.Fatalf("the mailbox could not send its own reply: %v", err)
	}
	// its own address with an extension is still its own
	plus := "From: ana+shop@acme.test\nTo: somebody@x.test\nSubject: out of office\n\nback\n.\n"
	if _, err := s.process(ctx, uid, Request{Extract: true}, []byte(plus)); err != nil {
		t.Errorf("the mailbox may not send as its own plus address: %v", err)
	}
	// Every mailbox of a customer is delivered as the SAME user, so the
	// user ID names the customer and the address decides the rest: a
	// colleague of the same customer is allowed (its own auto-reply uses
	// this path too), an address that is not a mailbox of this server is
	// not, and neither is another customer's domain.
	colleague := "From: sef@acme.test\nTo: somebody@x.test\nSubject: out of office\n\nhi\n.\n"
	if _, err := s.process(ctx, uid, Request{Extract: true}, []byte(colleague)); err == nil {
		t.Error("a colleague of the same customer could not send its own reply")
	} else if !strings.Contains(err.Error(), "not a mailbox") {
		t.Errorf("the refusal of an address that is no mailbox reads: %v", err)
	}
	foreign := "From: x@other.test\nTo: somebody@x.test\nSubject: hello\n\nhi\n.\n"
	if _, err := s.process(ctx, uid, Request{Extract: true}, []byte(foreign)); err == nil {
		t.Error("a customer's mail user sent as another customer's domain")
	}
	// a user ID that is neither a hosting account nor a mailbox
	if _, err := s.process(ctx, 4242, Request{Extract: true}, []byte(reply)); err == nil {
		t.Error("an unknown user ID was allowed to send")
	}
}

type fanoutFake struct {
	n   int
	err error
}

func (f fanoutFake) Fanout(context.Context, []string) (int, error) { return f.n, f.err }

// An alias of this server counts as the addresses it leads to; a store
// without the count, or one that fails, counts each recipient once, and
// nothing ever counts for less than the envelope.
func TestFanoutWeight(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	two := []string{"team@acme.test", "bo@else.test"}
	for name, c := range map[string]struct {
		st   any
		want int
	}{
		"an alias of forty and one address": {fanoutFake{n: 41}, 41},
		"no count in the store":             {&fakeStore{}, 2},
		"the count fails":                   {fanoutFake{err: io.ErrUnexpectedEOF}, 2},
		"never less than the envelope":      {fanoutFake{n: 1}, 2},
	} {
		if got := fanout(ctx, c.st, log, two); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

// fanoutWebStore is a fakeStore whose recipients lead to n addresses.
type fanoutWebStore struct {
	*fakeStore
	n int
}

func (f fanoutWebStore) Fanout(context.Context, []string) (int, error) { return f.n, nil }

// A website message whose alias alone leads to more addresses than the
// hourly limit is refused for good and never counted as abuse, however
// often the website tries.
func TestWebAliasAloneOverALimit(t *testing.T) {
	f := &fakeStore{l: store.SendLimits{CustomerID: "c", PerHour: 10, PerDay: 100, CustomerPerHour: 100, RcptPerMsg: 3}}
	uid := 1000012
	s := &Server{Store: fanoutWebStore{f, 25}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		PeerUID:  func(net.Conn) (int, error) { return uid, nil },
		Dial:     func(context.Context) (net.Conn, error) { t.Fatal("the message reached Postfix"); return nil, nil },
		Hostname: func(context.Context) string { return "mail.acme.test" },
		MaxBytes: func(context.Context) int64 { return 1000 },
	}
	msg := "From: Shop <shop@acme.test>\nTo: all@acme.test\nSubject: news\n\nhi\n.\n"
	for i := 0; i < AbuseThreshold+3; i++ {
		_, err := s.process(context.Background(), uid, Request{Extract: true}, []byte(msg))
		if !IsPermanent(err) || !strings.Contains(err.Error(), "25 recipients") || !strings.Contains(err.Error(), "limit of 10 recipients per hour") {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	if f.refused != 0 || f.blocked {
		t.Fatalf("counted as abuse: %d, blocked %v", f.refused, f.blocked)
	}
}

// TestTheAutoReplyOfASwitchedOffMailboxStillGoesOut: 0.20 made it
// possible to SET an auto-reply on a mailbox that is switched off, which
// is the case it exists for - the person has left and the address should
// say so. The lab then showed the reply was refused right here
// ("sending from this mailbox is blocked"), so the feature would have
// looked like it worked and sent nothing. An AUTOMATIC reply is let out
// when the only trouble is that the mailbox is off; a person's mail from
// the same mailbox is not, and a staff block or a customer who is no
// longer active still stops everything.
func TestTheAutoReplyOfASwitchedOffMailboxStillGoesOut(t *testing.T) {
	ctx := context.Background()
	uid := 2000001
	newServer := func(f *fakeStore, got chan string) *Server {
		return &Server{Store: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			PeerUID:  func(net.Conn) (int, error) { return uid, nil },
			Dial:     fakePostfix(got),
			Hostname: func(context.Context) string { return "mail.acme.test" },
			MaxBytes: func(context.Context) int64 { return 100000 },
			Blocked:  func(int, string) {}}
	}
	limits := store.SendLimits{CustomerID: "c", PerHour: 10, PerDay: 100, CustomerPerHour: 100, RcptPerMsg: 3}
	const auto = "From: ana@acme.test\nTo: somebody@x.test\nSubject: Ana has left\nAuto-Submitted: auto-replied\n\nshe no longer works here\n.\n"
	const byHand = "From: ana@acme.test\nTo: somebody@x.test\nSubject: hello\n\nwritten by a person\n.\n"

	// switched off, nothing else: the automatic reply goes out
	off := &fakeStore{l: limits, disabled: true}
	if _, err := newServer(off, make(chan string, 10)).process(ctx, uid, Request{Extract: true}, []byte(auto)); err != nil {
		t.Errorf("the automatic reply of a switched-off mailbox was refused: %v", err)
	}
	// the same mailbox, a message that is not an automatic reply: refused
	off2 := &fakeStore{l: limits, disabled: true}
	if _, err := newServer(off2, make(chan string, 10)).process(ctx, uid, Request{Extract: true}, []byte(byHand)); err == nil {
		t.Error("a message that is not an automatic reply went out of a switched-off mailbox")
	} else if !strings.Contains(err.Error(), "blocked") {
		t.Errorf("the refusal reads: %v", err)
	}
	// "Auto-Submitted: no" is what an ordinary message carries: not a reply
	plainWithField := strings.Replace(auto, "auto-replied", "no", 1)
	off3 := &fakeStore{l: limits, disabled: true}
	if _, err := newServer(off3, make(chan string, 10)).process(ctx, uid, Request{Extract: true}, []byte(plainWithField)); err == nil {
		t.Error("Auto-Submitted: no was taken for an automatic reply")
	}
	// a staff block stops the automatic reply too
	hard := &fakeStore{l: limits, disabled: true, blocked: true}
	if _, err := newServer(hard, make(chan string, 10)).process(ctx, uid, Request{Extract: true}, []byte(auto)); err == nil {
		t.Error("a mailbox blocked by staff still sent its automatic reply")
	}
}
