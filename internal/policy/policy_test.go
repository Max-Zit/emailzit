package policy

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/max-zit/emailzit/internal/sendcount"
	"github.com/max-zit/emailzit/internal/store"
)

type fakeStore struct {
	l       store.SendLimits
	sent    int
	refused int
	blocked bool
}

func (f *fakeStore) SendLimitsFor(ctx context.Context, a string) (*store.SendLimits, error) {
	l := f.l
	l.SentHour, l.SentDay, l.CustomerHour = f.sent, f.sent, f.sent
	l.Blocked = f.blocked
	return &l, nil
}
func (f *fakeStore) LogSent(ctx context.Context, l *store.SendLimits, n int, ip string) error {
	f.sent += n
	return nil
}
func (f *fakeStore) LogRefused(ctx context.Context, id, r string) (int, error) {
	f.refused++
	return f.refused, nil
}
func (f *fakeStore) BlockSending(ctx context.Context, id string) (bool, error) {
	was := f.blocked
	f.blocked = true
	return !was, nil
}

func req(state, inst string, rc int) map[string]string {
	m := map[string]string{"request": "smtpd_access_policy", "protocol_state": state, "sasl_username": "Ana@a.test", "instance": inst}
	if rc > 0 {
		m["recipient_count"] = strings.Repeat("", 0) + string(rune('0'+rc))
	}
	return m
}

func TestLimits(t *testing.T) {
	f := &fakeStore{l: store.SendLimits{MailboxID: "m", PerHour: 5, PerDay: 100, CustomerPerHour: 100, RcptPerMsg: 3}}
	var blocked string
	s := &Service{Store: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), AllowUID: -1, Blocked: func(a, r string) { blocked = a }}
	ctx := context.Background()
	// unauthenticated mail (port 25) is not limited here
	if a := s.Decide(ctx, map[string]string{"request": "smtpd_access_policy", "protocol_state": "RCPT"}); a != "DUNNO" {
		t.Fatal(a)
	}
	for i := 0; i < 3; i++ {
		if a := s.Decide(ctx, req("RCPT", "i1", 0)); a != "DUNNO" {
			t.Fatalf("rcpt %d: %s", i, a)
		}
	}
	if a := s.Decide(ctx, req("RCPT", "i1", 0)); !strings.HasPrefix(a, "452 4.5.3") {
		t.Fatalf("4th recipient: %s", a)
	}
	s.Decide(ctx, req("DATA", "i1", 3))
	if f.sent != 3 {
		t.Fatalf("sent %d", f.sent)
	}
	// 3 sent this hour, limit 5: two more, then deferred
	s.Decide(ctx, req("RCPT", "i2", 0))
	s.Decide(ctx, req("RCPT", "i2", 0))
	if a := s.Decide(ctx, req("RCPT", "i2", 0)); !strings.HasPrefix(a, "DEFER_IF_PERMIT 4.7.1") {
		t.Fatalf("over the hour: %s", a)
	}
	// a spam run keeps trying: blocked at the threshold. Every attempt is its
	// own transaction — within ONE transaction only the first refusal counts
	// (one message to many recipients must not block the mailbox).
	for i := 0; i < AbuseThreshold; i++ {
		s.Decide(ctx, req("RCPT", fmt.Sprintf("spam%d", i), 0))
	}
	if !f.blocked || blocked != "ana@a.test" {
		t.Fatal("not blocked after the abuse threshold")
	}
	if a := s.Decide(ctx, req("RCPT", "i4", 0)); !strings.HasPrefix(a, "REJECT 5.7.1") {
		t.Fatalf("blocked mailbox: %s", a)
	}
}

// lockedStore is fakeStore for parallel sessions.
type lockedStore struct {
	mu sync.Mutex
	f  fakeStore
}

func (s *lockedStore) SendLimitsFor(ctx context.Context, a string) (*store.SendLimits, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.SendLimitsFor(ctx, a)
}
func (s *lockedStore) LogSent(ctx context.Context, l *store.SendLimits, n int, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.LogSent(ctx, l, n, ip)
}
func (s *lockedStore) LogRefused(ctx context.Context, id, r string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.LogRefused(ctx, id, r)
}
func (s *lockedStore) BlockSending(ctx context.Context, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.BlockSending(ctx, id)
}

// Parallel sessions of one mailbox (a stolen password used from many
// machines) all see the same send_log: the recipients that passed but are
// not logged yet count too, so together they stay within the limit.
func TestParallelSessions(t *testing.T) {
	ls := &lockedStore{f: fakeStore{l: store.SendLimits{MailboxID: "m", CustomerID: "c", PerHour: 5, PerDay: 100, CustomerPerHour: 100, RcptPerMsg: 3}}}
	s := &Service{Store: ls, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), AllowUID: -1, Pending: &sendcount.Pending{}}
	ctx := context.Background()
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if s.Decide(ctx, req("RCPT", fmt.Sprint("p", i), 0)) == "DUNNO" {
				ok.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if ok.Load() != 5 {
		t.Fatalf("%d recipients passed in parallel, limit 5", ok.Load())
	}
	// the passed ones are logged at DATA; the refused ones never get there
	for i := 0; i < 40; i++ {
		s.Decide(ctx, req("DATA", fmt.Sprint("p", i), 0))
	}
	if ls.f.sent != 5 {
		t.Fatalf("logged %d", ls.f.sent)
	}
	if a := s.Decide(ctx, req("RCPT", "q", 0)); a == "DUNNO" {
		t.Fatal("over the limit after logging")
	}
}

// The abuse block fires at and above the threshold (parallel sessions
// step over the exact number) and notifies once.
func TestBlockAboveThreshold(t *testing.T) {
	f := &fakeStore{l: store.SendLimits{MailboxID: "m", PerHour: 1, PerDay: 100, CustomerPerHour: 100, RcptPerMsg: 3}, sent: 1, refused: AbuseThreshold + 3}
	notices := 0
	s := &Service{Store: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), AllowUID: -1, Pending: &sendcount.Pending{},
		Blocked: func(a, r string) { notices++ }}
	s.Decide(context.Background(), req("RCPT", "x", 0))
	if !f.blocked || notices != 1 {
		t.Fatalf("blocked %v, %d notices", f.blocked, notices)
	}
	f.blocked = true // as BlockSending left it; a second refusal does not notify again
	s.refuse(context.Background(), "ana@a.test", &f.l, "per hour", "x")
	if notices != 1 {
		t.Fatalf("%d notices", notices)
	}
}

// TestOneRefusalPerMessage: a message whose recipients run past the hourly
// limit is deferred for every recipient past it, but counts as ONE refused
// attempt — otherwise a single honest mistake blocks the mailbox for abuse.
// Recipients past the per-message count are answered for now (452 4.5.3)
// and never count: the sending server delivers them in another message.
func TestOneRefusalPerMessage(t *testing.T) {
	f := &fakeStore{l: store.SendLimits{MailboxID: "m", PerHour: 1000, PerDay: 1000, CustomerPerHour: 1000, RcptPerMsg: 3}}
	var blocked string
	s := &Service{Store: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), AllowUID: -1, Pending: &sendcount.Pending{}, Blocked: func(a, r string) { blocked = a }}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if a := s.Decide(ctx, req("RCPT", "one", 0)); a != "DUNNO" {
			t.Fatalf("recipient %d: %s", i+1, a)
		}
	}
	// 200 recipients over the count per message, all in the same transaction
	for i := 0; i < 200; i++ {
		if a := s.Decide(ctx, req("RCPT", "one", 0)); !strings.HasPrefix(a, "452 4.5.3 ") {
			t.Fatalf("recipient over the count %d: %s", i, a)
		}
	}
	if f.refused != 0 {
		t.Fatalf("refused attempts logged for recipients past the count: %d, want 0", f.refused)
	}
	s.Decide(ctx, req("DATA", "one", 3))
	// 3 sent, 5 per hour: two more fit, the rest of this message is deferred
	f.l.PerHour, f.l.RcptPerMsg = 5, 100
	for i := 0; i < 2; i++ {
		if a := s.Decide(ctx, req("RCPT", "two", 0)); a != "DUNNO" {
			t.Fatalf("recipient %d within the hour: %s", i+1, a)
		}
	}
	for i := 0; i < 50; i++ {
		if a := s.Decide(ctx, req("RCPT", "two", 0)); !strings.HasPrefix(a, "DEFER_IF_PERMIT 4.7.1") {
			t.Fatalf("recipient over the hour %d: %s", i, a)
		}
	}
	if f.refused != 1 {
		t.Fatalf("refused attempts logged: %d, want 1", f.refused)
	}
	if f.blocked || blocked != "" {
		t.Fatal("the mailbox was blocked by one message over the limit")
	}
	// the next transaction counts again
	s.Decide(ctx, req("RCPT", "three", 0))
	if f.refused != 2 {
		t.Fatalf("refused attempts after a second message: %d, want 2", f.refused)
	}
}

// fanoutStore is a fakeStore that knows one alias of the server.
type fanoutStore struct {
	fakeStore
	aliases map[string]int
}

func (f *fanoutStore) Fanout(_ context.Context, rcpts []string) (int, error) {
	n := 0
	for _, r := range rcpts {
		if w, ok := f.aliases[strings.ToLower(r)]; ok {
			n += w
		} else {
			n++
		}
	}
	return n, nil
}

// TestAliasCountsAsItsAddresses: one envelope recipient that is an alias
// of this server with forty destinations counts as forty against the
// hourly limit, so an alias is no way around the abuse brake; the limit of
// recipients per message stays what the mail program sent.
func TestAliasCountsAsItsAddresses(t *testing.T) {
	f := &fanoutStore{fakeStore: fakeStore{l: store.SendLimits{MailboxID: "m", CustomerID: "c", PerHour: 50, PerDay: 1000, CustomerPerHour: 1000, RcptPerMsg: 2}},
		aliases: map[string]int{"team@a.test": 40}}
	s := &Service{Store: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), AllowUID: -1, Pending: &sendcount.Pending{}}
	ctx := context.Background()
	rcpt := func(inst, to string) string {
		r := req("RCPT", inst, 0)
		r["recipient"] = to
		return s.Decide(ctx, r)
	}
	if a := rcpt("a1", "team@a.test"); a != "DUNNO" {
		t.Fatalf("the alias: %s", a)
	}
	if a := rcpt("a1", "bob@else.example"); a != "DUNNO" {
		t.Fatalf("a second recipient: %s", a)
	}
	s.Decide(ctx, req("END-OF-MESSAGE", "a1", 2))
	if f.sent != 41 {
		t.Fatalf("logged %d recipients, want 41 (the alias expanded)", f.sent)
	}
	// 41 of 50 this hour: the alias again would be 81
	if a := rcpt("a2", "team@a.test"); !strings.HasPrefix(a, "DEFER_IF_PERMIT 4.7.1") {
		t.Fatalf("the alias over the hour: %s", a)
	}
	// a plain address still fits
	if a := rcpt("a3", "carol@else.example"); a != "DUNNO" {
		t.Fatalf("a plain recipient: %s", a)
	}
}

// TestAliasAloneOverALimit: an alias that alone leads to more addresses
// than the hourly limit allows can never go out. It is refused for good
// (5xx, the client stops) and the refusals do not count towards the abuse
// block, however often the client tries.
func TestAliasAloneOverALimit(t *testing.T) {
	f := &fanoutStore{fakeStore: fakeStore{l: store.SendLimits{MailboxID: "m", CustomerID: "c", PerHour: 50, PerDay: 1000, CustomerPerHour: 1000, RcptPerMsg: 5}},
		aliases: map[string]int{"all@a.test": 60}}
	s := &Service{Store: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), AllowUID: -1, Pending: &sendcount.Pending{}}
	ctx := context.Background()
	for i := 0; i < AbuseThreshold+5; i++ {
		r := req("RCPT", fmt.Sprintf("t%d", i), 0)
		r["recipient"] = "all@a.test"
		a := s.Decide(ctx, r)
		if !strings.HasPrefix(a, "REJECT 5.7.1 ") || !strings.Contains(a, "address all@a.test alone leads to 60 addresses") || !strings.Contains(a, "limit of 50 recipients per hour") || strings.Contains(a, "fewer") {
			t.Fatalf("try %d: %s", i, a)
		}
	}
	if f.refused != 0 || f.blocked {
		t.Fatalf("counted as abuse: %d refusals, blocked %v", f.refused, f.blocked)
	}
	// an account-wide limit counts the same way
	f.l.PerHour, f.l.CustomerPerHour = 100, 40
	r := req("RCPT", "x", 0)
	r["recipient"] = "all@a.test"
	if a := s.Decide(ctx, r); !strings.Contains(a, "per hour for the whole account") {
		t.Fatalf("customer limit: %s", a)
	}
}

// TestRunningTotalIsTemporary: a recipient that fits alone but takes the
// message as a whole above a limit is answered for now (452 4.5.3): in a
// message of its own it may go out, so a permanent answer would bounce it
// for nothing. It does not count as abuse. A recipient above the limit on
// its own is refused for good wherever it stands in the message, and a
// limit of 0 says that the mailbox may not send at all.
func TestRunningTotalIsTemporary(t *testing.T) {
	f := &fanoutStore{fakeStore: fakeStore{l: store.SendLimits{MailboxID: "m", CustomerID: "c", PerHour: 50, PerDay: 1000, CustomerPerHour: 1000, RcptPerMsg: 100}},
		aliases: map[string]int{"team@a.test": 40, "all@a.test": 60}}
	s := &Service{Store: f, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), AllowUID: -1, Pending: &sendcount.Pending{}}
	ctx := context.Background()
	rcpt := func(inst, to string) string {
		r := req("RCPT", inst, 0)
		r["recipient"] = to
		return s.Decide(ctx, r)
	}
	if a := rcpt("m1", "team@a.test"); a != "DUNNO" {
		t.Fatalf("the alias: %s", a)
	}
	// 40 + 40 = 80 > 50, but 40 alone fits: for now, not for good
	for i := 0; i < AbuseThreshold+5; i++ {
		a := rcpt("m1", "team@a.test")
		if !strings.HasPrefix(a, "452 4.5.3 ") || !strings.Contains(a, "already reaches 40 recipients") || !strings.Contains(a, "another message") {
			t.Fatalf("the alias again (%d): %s", i, a)
		}
	}
	// ten plain addresses still fit next to the 40
	for i := 0; i < 10; i++ {
		if a := rcpt("m1", fmt.Sprintf("p%d@else.example", i)); a != "DUNNO" {
			t.Fatalf("plain recipient %d: %s", i, a)
		}
	}
	if a := rcpt("m1", "one-more@else.example"); !strings.HasPrefix(a, "452 4.5.3 ") {
		t.Fatalf("the 51st address: %s", a)
	}
	s.Decide(ctx, req("END-OF-MESSAGE", "m1", 0))
	f.sent = 0
	// an alias above the limit on its own, as the second recipient: for good
	if a := rcpt("m2", "bob@else.example"); a != "DUNNO" {
		t.Fatalf("first recipient: %s", a)
	}
	if a := rcpt("m2", "all@a.test"); !strings.HasPrefix(a, "REJECT 5.7.1 ") || !strings.Contains(a, "alone leads to 60 addresses") {
		t.Fatalf("the big alias second: %s", a)
	}
	if f.refused != 0 || f.blocked {
		t.Fatalf("counted as abuse: %d refusals, blocked %v", f.refused, f.blocked)
	}
	// a limit of 0: the mailbox may not send, whatever the recipients
	f.l.PerHour = 0
	if a := rcpt("m3", "bob@else.example"); !strings.HasPrefix(a, "REJECT 5.7.1 ") || !strings.Contains(a, "may not send") || strings.Contains(a, "fewer") {
		t.Fatalf("limit 0: %s", a)
	}
	f.l.PerHour, f.l.CustomerPerHour = 50, 0
	if a := rcpt("m4", "bob@else.example"); !strings.Contains(a, "This account may not send") {
		t.Fatalf("account limit 0: %s", a)
	}
}
