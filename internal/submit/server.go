package submit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/sendcount"
	"github.com/max-zit/emailzit/internal/store"
)

// Store is what the server needs from the database.
type Store interface {
	WebSendLimits(ctx context.Context, uid int) (*store.SendLimits, error)
	CustomerSendDomain(ctx context.Context, customerID, domain string) (bool, error)
	LogSent(ctx context.Context, l *store.SendLimits, rcpts int, ip string) error
	LogWebRefused(ctx context.Context, uid int, reason string) (int, error)
	// BlockWebSending blocks the account; true = it was not blocked before.
	BlockWebSending(ctx context.Context, uid int) (bool, error)
	// CustomerByMailUID names the customer whose mail is delivered as that
	// user ID; Dovecot runs a Sieve auto-reply as it. It is the CUSTOMER,
	// not one mailbox: every mailbox of a customer shares that user.
	CustomerByMailUID(ctx context.Context, uid int) (string, error)
	// SendLimitsFor are the limits of one mailbox of that customer.
	SendLimitsFor(ctx context.Context, address string) (*store.SendLimits, error)
}

// AbuseThreshold is how many refused attempts within an hour block a
// hosting account's mail (same as for mailboxes).
const AbuseThreshold = 30

// PostfixService is the Postfix SMTP service (master.cf) that takes the
// messages, reachable only by the group postdrop (the EmailZit server).
const PostfixService = "/var/spool/postfix/public/emailzit-submit"

// Server takes mail from websites.
type Server struct {
	Store   Store
	Log     *slog.Logger
	PeerUID func(c net.Conn) (int, error)
	// Dial connects to Postfix (PostfixService); replaced in tests.
	Dial func(ctx context.Context) (net.Conn, error)
	// Hostname is the mail host name (EHLO, Message-ID).
	Hostname func(ctx context.Context) string
	// MaxBytes is the largest message accepted.
	MaxBytes func(ctx context.Context) int64
	// Blocked is called when a hosting account was blocked automatically.
	Blocked func(uid int, reason string)
	// Pending holds the recipients that passed but are not logged yet;
	// nil = sendcount.Shared.
	Pending *sendcount.Pending
}

// Serve accepts connections until the listener closes.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	go func() { <-ctx.Done(); _ = l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go s.conn(ctx, c)
	}
}

func (s *Server) conn(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Minute))
	id, err := s.handle(ctx, c)
	r := Reply{ID: id}
	if err != nil {
		r.Error, r.Temp = err.Error(), !IsPermanent(err)
	}
	b, _ := json.Marshal(r)
	_, _ = c.Write(append(b, '\n'))
}

func (s *Server) handle(ctx context.Context, c net.Conn) (string, error) {
	uid, err := s.PeerUID(c)
	if err != nil {
		return "", fmt.Errorf("cannot tell who is connecting: %w", err)
	}
	br := bufio.NewReaderSize(c, 64<<10)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return "", refuse("bad request")
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil || len(req.Rcpts) > MaxRcpts {
		return "", refuse("bad request")
	}
	max := s.MaxBytes(ctx)
	raw, err := io.ReadAll(io.LimitReader(br, max+1))
	if err != nil {
		return "", fmt.Errorf("reading the message: %w", err)
	}
	if int64(len(raw)) > max {
		return "", refuse("the message is larger than %d MB", max>>20)
	}
	return s.process(ctx, uid, req, raw)
}

// process checks one message of a hosting account and passes it on.
func (s *Server) process(ctx context.Context, uid int, req Request, raw []byte) (string, error) {
	pend := s.Pending
	if pend == nil {
		pend = sendcount.Shared
	}
	mark := pend.Mark() // before the counts are read
	l, err := s.Store.WebSendLimits(ctx, uid)
	// A mailbox sends through here too: Dovecot runs a Sieve auto-reply as
	// the mailbox's own user, and Postfix refuses the sendmail command to
	// anybody but root - so until 0.17 the out-of-office reply was written
	// and never sent, on every server, silently. The mailbox is known by
	// the same user ID the socket already reads, and may send only as
	// itself, with its own limits.
	// ofCustomer is set when the caller is a customer's mail user rather
	// than a hosting account. The limits then belong to the mailbox named
	// in the message, which is checked against this customer below.
	ofCustomer := ""
	if errors.Is(err, store.ErrNotFound) {
		if cid, cErr := s.Store.CustomerByMailUID(ctx, uid); cErr == nil {
			ofCustomer = cid
			err = nil
			l = &store.SendLimits{CustomerID: cid}
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		s.Log.Warn("submit: unknown user", "uid", uid)
		return "", refuse("user ID %d may not send mail through EmailZit (not a hosting account of a customer)", uid)
	}
	if err != nil {
		return "", errors.New("temporary problem, try again later")
	}
	if l.Blocked {
		return "", refuse("sending mail from this hosting account is blocked; contact your provider")
	}
	p, err := prepare(req, raw, s.Hostname(ctx), time.Now())
	if err != nil {
		return "", err
	}
	// Both a website and a customer's own mail user send only as an
	// address of that customer's verified domains.
	allowed := func(a string) bool {
		ok, err := s.Store.CustomerSendDomain(ctx, l.CustomerID, domainOf(a))
		return err == nil && ok
	}
	if !allowed(p.from) {
		if ofCustomer != "" {
			return "", refuse("%s is not an address of this customer's mail domains", p.from)
		}
		return "", s.limit(ctx, l, "foreign sender", refuse("the From address %s is not in one of your verified mail domains", p.from))
	}
	// For a customer's mail user the limits are the sending mailbox's own
	// (an auto-reply that runs away is then stopped like any other mail).
	// The From has just been checked against this customer, so the address
	// decides which limits apply, not the caller's word.
	if ofCustomer != "" {
		ml, mErr := s.Store.SendLimitsFor(ctx, stripExtension(p.from))
		if mErr != nil || ml.CustomerID != ofCustomer {
			return "", refuse("%s is not a mailbox of this server", p.from)
		}
		l = ml
		if l.Blocked {
			// One exception, and only one: an AUTOMATIC reply out of a
			// mailbox whose only trouble is that it is switched off.
			//
			// Switching a mailbox off is exactly what happens when
			// somebody leaves, and an out-of-office reply on that address
			// is then the whole point - 0.20 made it possible to set one,
			// and the lab showed the reply was blocked here, which would
			// have shipped a feature that looks like it works and sends
			// nothing. A staff block (send_blocked) and a customer who is
			// suspended or terminated still stop everything.
			//
			// Nothing a person writes can come this way: only Dovecot's
			// own delivery runs as the mailbox's user and can reach this
			// socket, a mail program sends over 587 with an app password,
			// and a switched-off mailbox cannot sign in there at all. The
			// sending limits of the mailbox still apply below, so a reply
			// loop is stopped like any other mail.
			if !l.OnlyDisabled || !autoReplied(p.data) {
				return "", refuse("sending from this mailbox is blocked; contact your provider")
			}
			s.Log.Info("submit: an automatic reply of a switched-off mailbox is let out", "from", p.from, "recipients", len(p.rcpts))
		}
	}
	sender := p.from
	if req.Sender != "" && validAddr(req.Sender) && allowed(req.Sender) {
		sender = req.Sender
	}
	n := len(p.rcpts)
	if n > l.RcptPerMsg {
		return "", s.limit(ctx, l, "recipients per message", refuse("too many recipients (at most %d per message)", l.RcptPerMsg))
	}
	// The hourly and daily limits count what the message really reaches:
	// an alias of this server counts as every address it leads to, because
	// Postfix expands it only after this (store.Fanout).
	n = fanout(ctx, s.Store, s.Log, p.rcpts)
	// a message above a limit on its own can never go out: refused for
	// good, and not counted as abuse (the website would try again and be
	// blocked for it)
	if why, lim := l.AloneOver(n); why != "" {
		s.Log.Warn("submit: one message above a sending limit on its own", "uid", uid, "limit", why, "recipients", n)
		return "", refuse("%s", store.AloneOverText(n, why, lim))
	}
	// send_log misses what parallel connections let through but have not
	// logged yet: those recipients are held until this one is logged.
	h := pend.Hold(sendcount.Web(uid), sendcount.Customer(l.CustomerID))
	defer h.Release()
	var over error
	var reason string
	if !h.Set(mark, n, func(o map[string]int) bool {
		web, cu := o[sendcount.Web(uid)], o[sendcount.Customer(l.CustomerID)]
		switch {
		case l.PerHour >= 0 && l.SentHour+web+n > l.PerHour:
			reason, over = "per hour", fmt.Errorf("sending limit reached (%d recipients per hour); try again later", l.PerHour)
		case l.PerDay >= 0 && l.SentDay+web+n > l.PerDay:
			reason, over = "per day", fmt.Errorf("sending limit reached (%d recipients per day); try again later", l.PerDay)
		case l.CustomerPerHour >= 0 && l.CustomerHour+cu+n > l.CustomerPerHour:
			reason, over = "customer per hour", errors.New("sending limit of the account reached; try again later")
		default:
			return true
		}
		return false
	}) {
		return "", s.limit(ctx, l, reason, over)
	}
	id, err := s.inject(ctx, uid, sender, p)
	if err != nil {
		s.Log.Warn("submit: Postfix refused", "uid", uid, "err", err)
		return "", err
	}
	if err := s.Store.LogSent(ctx, l, n, ""); err != nil {
		s.Log.Error("submit: log", "uid", uid, "err", err)
	} else {
		h.Logged()
	}
	s.Log.Info("submit: queued", "uid", uid, "id", id, "from", sender, "rcpts", n)
	return id, nil
}

// limit records a refused attempt and blocks the hosting account when it
// keeps trying far beyond its limits (a hacked website sending spam). The
// count is ">=": parallel connections can step over the exact number and
// a failed block is tried again; BlockWebSending says whether this call
// blocked it, so the notice goes out once.
func (s *Server) limit(ctx context.Context, l *store.SendLimits, reason string, e error) error {
	n, err := s.Store.LogWebRefused(ctx, l.WebUID, reason)
	if err != nil {
		s.Log.Error("submit: refused log", "uid", l.WebUID, "err", err)
		return e
	}
	s.Log.Warn("submit: refused", "uid", l.WebUID, "reason", reason, "refused_last_hour", n)
	if n >= AbuseThreshold {
		switch now, err := s.Store.BlockWebSending(ctx, l.WebUID); {
		case err != nil:
			s.Log.Error("submit: block", "uid", l.WebUID, "err", err)
		case now && s.Blocked != nil:
			s.Blocked(l.WebUID, fmt.Sprintf("%d sending attempts refused (%s) within an hour", n, reason))
		}
	}
	return e
}

// inject passes the message to Postfix. XCLIENT names the hosting account
// as the signed-in user, so Rspamd signs with the domain's DKIM key and
// the delivery log shows web-<uid>.
func (s *Server) inject(ctx context.Context, uid int, sender string, p *prepared) (string, error) {
	return injectAs(ctx, s.Dial, s.Hostname(ctx), fmt.Sprintf("web-%d", uid), sender, p)
}

// injectAs hands a message to Postfix with XCLIENT LOGIN=login.
func injectAs(ctx context.Context, dial func(context.Context) (net.Conn, error), host, login, sender string, p *prepared) (string, error) {
	c, err := dial(ctx)
	if err != nil {
		return "", fmt.Errorf("the mail server is not reachable: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Minute))
	t := textproto.NewConn(c)
	step := func(want int, format string, a ...any) (string, error) {
		if format != "" {
			if err := t.PrintfLine(format, a...); err != nil {
				return "", err
			}
		}
		_, msg, err := t.ReadResponse(want)
		return msg, smtpErr(err)
	}
	if _, err := step(220, ""); err != nil {
		return "", err
	}
	if _, err := step(250, "EHLO %s", host); err != nil {
		return "", err
	}
	if _, err := step(220, "XCLIENT LOGIN=%s", login); err != nil {
		return "", err
	}
	if _, err := step(250, "EHLO %s", host); err != nil {
		return "", err
	}
	params := ""
	if !ascii(p.data) {
		params = " BODY=8BITMIME"
	}
	utf8 := !ascii([]byte(sender))
	for _, r := range p.rcpts {
		utf8 = utf8 || !ascii([]byte(r))
	}
	if utf8 {
		params += " SMTPUTF8"
	}
	if _, err := step(250, "MAIL FROM:<%s>%s", sender, params); err != nil {
		return "", err
	}
	for _, r := range p.rcpts {
		if _, err := step(25, "RCPT TO:<%s>", r); err != nil {
			return "", fmt.Errorf("%s: %w", r, err)
		}
	}
	if _, err := step(354, "DATA"); err != nil {
		return "", err
	}
	w := t.DotWriter()
	if _, err := w.Write(p.data); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	msg, err := step(250, "")
	if err != nil {
		return "", err
	}
	_ = t.PrintfLine("QUIT")
	id := msg
	if i := strings.LastIndex(msg, "queued as "); i >= 0 {
		id = strings.TrimSpace(msg[i+len("queued as "):])
	}
	return id, nil
}

// smtpErr makes 5xx answers permanent.
func smtpErr(err error) error {
	var te *textproto.Error
	if errors.As(err, &te) {
		if te.Code >= 500 {
			return refuse("%s", te.Msg)
		}
		return fmt.Errorf("%s", te.Msg)
	}
	return err
}

func ascii(b []byte) bool {
	return bytes.IndexFunc(b, func(r rune) bool { return r >= 0x80 }) < 0
}

// stripExtension removes a "+extension" from the local part, the way
// Postfix's recipient_delimiter does.
func stripExtension(addr string) string {
	local, domain, ok := strings.Cut(addr, "@")
	if !ok {
		return addr
	}
	if base, _, found := strings.Cut(local, "+"); found && base != "" {
		return base + "@" + domain
	}
	return addr
}

// Fanouter counts how many addresses recipients reach once Postfix has
// expanded this server's aliases (store.Store does).
type Fanouter interface {
	Fanout(ctx context.Context, rcpts []string) (int, error)
}

// fanout is what the recipients count for against the per-hour and
// per-day limits: at least one each, more for an alias of this server. A
// store without Fanout, or a database error, counts each one once.
func fanout(ctx context.Context, st any, log *slog.Logger, rcpts []string) int {
	f, ok := st.(Fanouter)
	if !ok || len(rcpts) == 0 {
		return len(rcpts)
	}
	n, err := f.Fanout(ctx, rcpts)
	if err != nil {
		log.Error("submit: alias expansion", "err", err)
		return len(rcpts)
	}
	return max(n, len(rcpts))
}
