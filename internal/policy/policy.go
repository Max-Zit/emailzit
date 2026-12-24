// Package policy is EmailZit's Postfix policy service: it enforces the
// sending limits of signed-in mailboxes (recipients per message, per hour
// and day for the mailbox, per hour for the whole customer) and blocks a
// mailbox that keeps trying far beyond its limit — the usual sign of a
// stolen password used for spam. Postfix asks it on the submission ports
// at RCPT (each recipient) and at DATA (the message is counted). A
// recipient that is an alias of this server counts as every address it
// leads to (Fanouter).
package policy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/emailzit/internal/sendcount"
	"github.com/max-zit/emailzit/internal/store"
)

// Store is what the service needs from the database.
type Store interface {
	SendLimitsFor(ctx context.Context, address string) (*store.SendLimits, error)
	LogSent(ctx context.Context, l *store.SendLimits, rcpts int, ip string) error
	LogRefused(ctx context.Context, mailboxID, reason string) (int, error)
	// BlockSending blocks the mailbox; true = it was not blocked before.
	BlockSending(ctx context.Context, mailboxID string) (bool, error)
}

// Fanouter counts how many addresses recipients reach once Postfix has
// expanded this server's aliases (store.Store does). A Store without it
// counts every envelope recipient once.
type Fanouter interface {
	Fanout(ctx context.Context, rcpts []string) (int, error)
}

// weight is what one recipient counts for against the per-hour and
// per-day limits: the addresses it reaches, at least one. A database
// error counts it once rather than refusing honest mail.
func weight(ctx context.Context, st any, log *slog.Logger, rcpts []string) int {
	f, ok := st.(Fanouter)
	if !ok || len(rcpts) == 0 {
		return len(rcpts)
	}
	n, err := f.Fanout(ctx, rcpts)
	if err != nil {
		log.Error("policy: alias expansion", "err", err)
		return len(rcpts)
	}
	return max(n, len(rcpts))
}

// AbuseThreshold is how many refused attempts within an hour block a
// mailbox's sending.
const AbuseThreshold = 30

// Service answers policy requests.
type Service struct {
	Store Store
	Log   *slog.Logger
	// Blocked is called when a mailbox was blocked automatically (audit,
	// notification).
	Blocked func(address, reason string)
	// AllowUID may connect (the postfix user); -1 = anybody (tests).
	AllowUID int
	PeerUID  func(c net.Conn) (int, error)
	// Pending holds the recipients that passed but are not logged yet;
	// nil = sendcount.Shared.
	Pending *sendcount.Pending

	mu    sync.Mutex
	count map[string]instance // recipients so far per SMTP transaction
}

type instance struct {
	n     int // what the recipients so far count for (aliases expanded)
	rcpts int // the envelope recipients so far
	seen  time.Time
	hold  *sendcount.Hold
	// refused is set once a recipient of this transaction was refused, so
	// one message to many recipients counts as one refused attempt and not
	// as one per recipient (an honest mistake must not block the mailbox).
	refused bool
}

// abandoned is when a transaction that never reached DATA is forgotten
// and its held recipients freed: Postfix asks again within smtpd_timeout
// (300 s) while a transaction is alive.
const abandoned = 10 * time.Minute

func (s *Service) pending() *sendcount.Pending {
	if s.Pending != nil {
		return s.Pending
	}
	return sendcount.Shared
}

// Serve accepts connections until the listener closes.
func (s *Service) Serve(ctx context.Context, l net.Listener) error {
	go func() { <-ctx.Done(); _ = l.Close() }()
	go s.janitor(ctx)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.conn(ctx, c)
	}
}

func (s *Service) janitor(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			for k, v := range s.count {
				if time.Since(v.seen) > abandoned {
					v.hold.Release()
					delete(s.count, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *Service) conn(ctx context.Context, c net.Conn) {
	defer c.Close()
	if s.AllowUID >= 0 && s.PeerUID != nil {
		uid, err := s.PeerUID(c)
		if err != nil || (uid != s.AllowUID && uid != 0) {
			s.Log.Warn("policy: connection refused", "uid", uid, "err", err)
			return
		}
	}
	r := bufio.NewReader(io.LimitReader(c, 1<<20))
	for {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Minute))
		req, err := readRequest(r)
		if err != nil {
			return
		}
		action := s.Decide(ctx, req)
		if _, err := fmt.Fprintf(c, "action=%s\n\n", action); err != nil {
			return
		}
	}
}

// readRequest reads name=value lines up to an empty line.
func readRequest(r *bufio.Reader) (map[string]string, error) {
	req := map[string]string{}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return req, nil
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && len(req) < 100 {
			req[k] = v
		}
	}
}

// Decide returns the Postfix action for one request.
func (s *Service) Decide(ctx context.Context, req map[string]string) string {
	user := strings.ToLower(req["sasl_username"])
	if user == "" || req["request"] != "smtpd_access_policy" {
		return "DUNNO"
	}
	mark := s.pending().Mark() // before the counts are read
	l, err := s.Store.SendLimitsFor(ctx, user)
	if err != nil {
		s.Log.Error("policy: limits", "user", user, "err", err)
		return "DEFER_IF_PERMIT 4.3.0 Temporary problem, try again later"
	}
	key := req["instance"]
	switch req["protocol_state"] {
	case "RCPT":
		if l.Blocked {
			return "REJECT 5.7.1 Sending from this mailbox is blocked; contact your provider"
		}
		s.mu.Lock()
		in := s.count[key]
		s.mu.Unlock()
		rc := in.rcpts + 1
		// The recipients past the per-message count are answered for now
		// (452 4.5.3, as Postfix's own recipient limit does): the sending
		// server delivers them in another message. A permanent answer would
		// bounce them although the message is fine, and it is no attempt
		// above a sending limit, so it does not count as abuse.
		if rc > l.RcptPerMsg {
			return fmt.Sprintf("452 4.5.3 Too many recipients (at most %d per message); send the others in another message", l.RcptPerMsg)
		}
		// An alias of this server counts as every address it leads to:
		// Postfix expands it only after this check (store.Fanout).
		w := weight(ctx, s.Store, s.Log, []string{req["recipient"]})
		// A recipient that is above a limit ON ITS OWN (an alias that leads
		// to more addresses than the limit, or any recipient while the limit
		// is 0) can never go out. It is refused for good and not counted as
		// abuse: a refusal for now would only make the client try again,
		// and every try would count until the mailbox is blocked
		// (AbuseThreshold).
		if why, lim := l.AloneOver(w); why != "" {
			s.Log.Warn("policy: one recipient above a sending limit on its own", "user", user, "limit", why, "recipients", w)
			return "REJECT 5.7.1 " + upperFirst(store.RcptAloneOverText(req["recipient"], w, why, lim))
		}
		// A recipient that fits alone but not next to the ones before it is
		// answered for now: in a message of its own it may well go out.
		n := in.n + w
		if why, lim := l.AloneOver(n); why != "" {
			return "452 4.5.3 " + upperFirst(store.MessageFullText(in.n, why, lim))
		}
		// The counts of send_log miss the messages other sessions have let
		// through but not logged yet: those are added from the holds.
		h := in.hold
		if h == nil {
			h = s.pending().Hold(sendcount.Mailbox(l.MailboxID), sendcount.Customer(l.CustomerID))
		}
		var reason, action string
		if !h.Set(mark, n, func(o map[string]int) bool {
			mb, cu := o[sendcount.Mailbox(l.MailboxID)], o[sendcount.Customer(l.CustomerID)]
			switch {
			case l.PerHour >= 0 && l.SentHour+mb+n > l.PerHour:
				reason, action = "per hour", fmt.Sprintf("DEFER_IF_PERMIT 4.7.1 Sending limit reached (%d recipients per hour); try again later", l.PerHour)
			case l.PerDay >= 0 && l.SentDay+mb+n > l.PerDay:
				reason, action = "per day", fmt.Sprintf("DEFER_IF_PERMIT 4.7.1 Sending limit reached (%d recipients per day); try again later", l.PerDay)
			case l.CustomerPerHour >= 0 && l.CustomerHour+cu+n > l.CustomerPerHour:
				reason, action = "customer per hour", "DEFER_IF_PERMIT 4.7.1 Sending limit of the account reached; try again later"
			default:
				return true
			}
			return false
		}) {
			if in.hold == nil {
				h.Release()
			}
			return s.refuseOnce(ctx, key, in, user, l, reason, action)
		}
		s.mu.Lock()
		if s.count == nil {
			s.count = map[string]instance{}
		}
		s.count[key] = instance{n: n, rcpts: rc, seen: time.Now(), hold: h}
		s.mu.Unlock()
		return "DUNNO"
	case "DATA", "END-OF-MESSAGE":
		s.mu.Lock()
		in := s.count[key]
		delete(s.count, key)
		s.mu.Unlock()
		n := in.n
		if rc, err := strconv.Atoi(req["recipient_count"]); err == nil && rc > 0 {
			// what this service saw counts with its aliases expanded; recipients
			// it did not see (a restart in between) count once each
			n = in.n + max(rc-in.rcpts, 0)
		}
		if n > 0 {
			if err := s.Store.LogSent(ctx, l, n, req["client_address"]); err != nil {
				s.Log.Error("policy: log", "user", user, "err", err)
				in.hold.Release()
				return "DUNNO"
			}
		}
		in.hold.Logged()
		return "DUNNO"
	}
	return "DUNNO"
}

// refuse records a refused attempt and blocks the mailbox when it keeps
// trying far beyond its limits. The count is ">=" and not "==": parallel
// sessions can step over the exact number, and a block that failed is
// tried again with the next attempt. BlockSending tells whether this call
// blocked the mailbox, so the notice goes out once; refusals before the
// last block or unblock do not count (spam_counted_from), so a mailbox
// staff unblocked is not blocked again at the next refusal.
func (s *Service) refuse(ctx context.Context, user string, l *store.SendLimits, reason, action string) string {
	n, err := s.Store.LogRefused(ctx, l.MailboxID, reason)
	if err != nil {
		s.Log.Error("policy: refused log", "user", user, "err", err)
		return action
	}
	s.Log.Warn("policy: sending limit", "user", user, "limit", reason, "refused_last_hour", n)
	if n >= AbuseThreshold {
		switch now, err := s.Store.BlockSending(ctx, l.MailboxID); {
		case err != nil:
			s.Log.Error("policy: block", "user", user, "err", err)
		case now:
			s.Log.Warn("policy: mailbox blocked for abuse", "user", user)
			if s.Blocked != nil {
				s.Blocked(user, fmt.Sprintf("%d sending attempts over the limit (%s) within an hour", n, reason))
			}
		}
	}
	return action
}

// refuseOnce records at most one refused attempt per SMTP transaction. One
// message whose recipients run past a sending limit is refused for every
// one of them, and counting each refusal would block the mailbox
// for abuse (AbuseThreshold) after a single honest mistake. The protection
// against a mailbox that keeps TRYING is untouched: every new transaction
// counts again.
func (s *Service) refuseOnce(ctx context.Context, key string, in instance, user string, l *store.SendLimits, reason, action string) string {
	if in.refused {
		return action
	}
	s.mu.Lock()
	if s.count == nil {
		s.count = map[string]instance{}
	}
	// The hold of this transaction is kept as it is: it is released when the
	// transaction ends or the janitor forgets it.
	s.count[key] = instance{n: in.n, rcpts: in.rcpts, seen: time.Now(), hold: in.hold, refused: true}
	s.mu.Unlock()
	return s.refuse(ctx, user, l, reason, action)
}

// upperFirst starts a sentence with a capital letter.
func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
