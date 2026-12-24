package submit

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/sendcount"
	"github.com/max-zit/emailzit/internal/store"
)

// The relay for a linked HostZit on ANOTHER server (INTEGRATION.md E3).
// The websites there cannot reach the socket of emailzit-sendmail, so they
// send their mail over SMTP to this server with the relay login of the
// link. The listener is only open while a link with a relay login exists,
// and only for the addresses of that HostZit.
//
// Every message is checked here: the envelope sender must be a mail domain
// of this server or a domain HostZit hosts for one of its customers, the
// From address must use the same domain (so Rspamd signs it with that
// domain's DKIM key), and the customer's package limits apply. The message
// then goes to Postfix exactly like mail of a website on this server, so
// DKIM signing, the outgoing spam check and the delivery log all work as
// usual.

const (
	// RelayPort is where EmailZit takes mail from the websites of a linked
	// HostZit on another server.
	RelayPort = 2587
	// RelayUnknownPerHour caps the recipients an hour of a sender domain
	// that HostZit hosts for a customer who is not in EmailZit (no package
	// to count against).
	RelayUnknownPerHour = 200
	// RelayUnknownRcptPerMsg caps the recipients of one such message.
	RelayUnknownRcptPerMsg = 50
	// relayMaxRcpts caps the recipients of one message before any package
	// limit is looked at.
	relayMaxRcpts = 200
	// relayAuthTries is how many wrong passwords end the connection.
	relayAuthTries = 3
	// relayIdle is how long the client may say nothing.
	relayIdle = 2 * time.Minute
	// relayLineMax is the longest command line (the buffer size).
	relayLineMax = 4096
)

// RelayStore is what the relay needs from the database.
type RelayStore interface {
	CheckRelayLogin(ctx context.Context, username, password string) (id string, linkID int64, err error)
	TouchRelayLogin(ctx context.Context, id string) error
	DomainCustomer(ctx context.Context, domain string) (string, error)
	RelayLimits(ctx context.Context, customerID string) (*store.SendLimits, error)
	RelayDomainHour(ctx context.Context, domain string) (int, error)
	LogRelaySent(ctx context.Context, customerID string, rcpts int) error
	LogRelay(ctx context.Context, m store.RelayMail) error
}

// RelayServer takes mail from the websites of a linked HostZit.
type RelayServer struct {
	Store RelayStore
	Log   *slog.Logger
	// TLS is the panel's certificate; without it STARTTLS is not offered
	// and no mail is taken (the login would go in the clear).
	TLS      *tls.Config
	Hostname func(ctx context.Context) string
	MaxBytes func(ctx context.Context) int64
	// Dial connects to Postfix (PostfixService); replaced in tests.
	Dial func(ctx context.Context) (net.Conn, error)
	// Hosted asks HostZit whether the domain belongs to one of its
	// customers. A Waiting other than NotWaiting means nothing is decided
	// yet and the sender is asked to try again later.
	Hosted func(ctx context.Context, linkID int64, domain string) (customerID string, ok bool, wait Waiting)
	// Serves tells whether the link of the login may carry the mail of
	// this customer: a link that serves only the customers assigned to it
	// never carries another customer's mail (E13). nil = every customer.
	Serves func(ctx context.Context, linkID int64, customerID string) bool
	// Assigned tells whether an administrator assigned the customer to
	// this link by hand. Such a link carries that customer's mail without
	// asking HostZit; a link that serves every customer has to show that
	// its own HostZit holds the domain (J5). nil = never assigned.
	Assigned func(ctx context.Context, linkID int64, customerID string) bool
	// Allows tells whether the login of the link may be used from this
	// address: the port is open for the addresses of all links together,
	// so the login of one HostZit must not work from another (E8).
	// nil = every address of the allow-list.
	Allows func(ctx context.Context, linkID int64, ip string) bool
	// Now is the clock (tests).
	Now func() time.Time
	// Pending holds the recipients that passed but are not logged yet;
	// nil = sendcount.Shared.
	Pending *sendcount.Pending
}

func (s *RelayServer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Serve accepts connections until the listener closes.
func (s *RelayServer) Serve(ctx context.Context, l net.Listener) error {
	go func() { <-ctx.Done(); _ = l.Close() }()
	for {
		c, err := l.Accept()
		if err != nil {
			// the listener is closed when the link ends: not an error
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go func() {
			defer c.Close()
			(&relaySession{s: s, ctx: ctx, c: c}).run()
		}()
	}
}

// relaySession is one SMTP connection.
type relaySession struct {
	s   *RelayServer
	ctx context.Context
	c   net.Conn
	br  *bufio.Reader
	tr  *textproto.Reader

	host   string
	ip     string
	max    int64
	tlsOn  bool
	login  string // the ID of the relay login after AUTH
	linkID int64  // the HostZit link that login belongs to (E8)
	user   string
	tries  int

	// the message being taken
	from    string
	cust    string
	unknown bool // the sender's customer is not in EmailZit
	lim     *store.SendLimits
	hold    *sendcount.Hold // the recipients taken, until the message is logged
	rcpts   []string
	weight  int // what the recipients taken count for (aliases expanded)
}

func (z *relaySession) run() {
	defer z.reset() // frees what a cut-off transaction held
	z.ip, _, _ = net.SplitHostPort(z.c.RemoteAddr().String())
	z.host = z.s.Hostname(z.ctx)
	if z.host == "" {
		z.host = "localhost"
	}
	z.max = z.s.MaxBytes(z.ctx)
	if z.max <= 0 {
		z.max = 25 << 20
	}
	z.bind(z.c)
	if err := z.say(220, z.host+" EmailZit relay"); err != nil {
		return
	}
	for {
		_ = z.c.SetDeadline(z.s.now().Add(relayIdle))
		line, err := z.read()
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				_ = z.say(500, "5.5.2 Line too long")
			}
			return
		}
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(strings.TrimSpace(cmd))
		arg = strings.TrimSpace(arg)
		switch cmd {
		case "EHLO", "HELO":
			err = z.hello(cmd == "EHLO")
		case "STARTTLS":
			err = z.starttls()
		case "AUTH":
			err = z.auth(arg)
			if z.tries >= relayAuthTries {
				return
			}
		case "MAIL":
			err = z.mail(arg)
		case "RCPT":
			err = z.rcpt(arg)
		case "DATA":
			err = z.data()
		case "RSET":
			z.reset()
			err = z.say(250, "2.0.0 Ok")
		case "NOOP":
			err = z.say(250, "2.0.0 Ok")
		case "VRFY", "EXPN":
			err = z.say(252, "2.5.2 Cannot tell")
		case "QUIT":
			_ = z.say(221, "2.0.0 Bye")
			return
		default:
			err = z.say(500, "5.5.2 Unknown command")
		}
		if err != nil {
			return
		}
	}
}

// bind reads and writes on c (again after STARTTLS).
func (z *relaySession) bind(c net.Conn) {
	z.br = bufio.NewReaderSize(c, relayLineMax)
	z.tr = textproto.NewReader(z.br)
}

// read returns one command line without its line end. A line longer than
// the buffer ends the connection.
func (z *relaySession) read() (string, error) {
	b, err := z.br.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func (z *relaySession) say(code int, text string) error {
	_, err := fmt.Fprintf(z.c, "%d %s\r\n", code, text)
	return err
}

func (z *relaySession) reset() {
	z.hold.Release()
	z.hold = nil
	z.from, z.cust, z.unknown, z.lim, z.rcpts, z.weight = "", "", false, nil, nil, 0
}

func (z *relaySession) hello(ehlo bool) error {
	z.reset()
	if !ehlo {
		return z.say(250, z.host)
	}
	lines := []string{z.host, "SIZE " + strconv.FormatInt(z.max, 10), "8BITMIME", "SMTPUTF8", "ENHANCEDSTATUSCODES"}
	if z.tlsOn {
		lines = append(lines, "AUTH PLAIN LOGIN")
	} else if z.s.TLS != nil {
		lines = append(lines, "STARTTLS")
	}
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		if _, err := fmt.Fprintf(z.c, "250%s%s\r\n", sep, l); err != nil {
			return err
		}
	}
	return nil
}

func (z *relaySession) starttls() error {
	if z.s.TLS == nil || z.tlsOn {
		return z.say(503, "5.5.1 STARTTLS is not possible")
	}
	if err := z.say(220, "2.0.0 Ready to start TLS"); err != nil {
		return err
	}
	c := tls.Server(z.c, z.s.TLS)
	if err := c.HandshakeContext(z.ctx); err != nil {
		z.s.Log.Warn("relay: TLS handshake", "ip", z.ip, "err", err)
		return err
	}
	z.c = c
	z.tlsOn = true
	z.login, z.user, z.linkID = "", "", 0
	z.reset()
	z.bind(c)
	return nil
}

// auth signs the relay login in; only over TLS.
func (z *relaySession) auth(arg string) error {
	if !z.tlsOn {
		return z.say(538, "5.7.11 Encryption is needed before signing in")
	}
	if z.login != "" {
		return z.say(503, "5.5.1 Already signed in")
	}
	mech, rest, _ := strings.Cut(arg, " ")
	var user, pass string
	switch strings.ToUpper(strings.TrimSpace(mech)) {
	case "PLAIN":
		data := strings.TrimSpace(rest)
		if data == "" || data == "=" {
			if err := z.say(334, ""); err != nil {
				return err
			}
			line, err := z.read()
			if err != nil {
				return err
			}
			data = strings.TrimSpace(line)
		}
		raw, err := decode64(data)
		if err != nil {
			return z.say(501, "5.5.2 The sign-in data is not valid")
		}
		parts := strings.Split(string(raw), "\x00")
		if len(parts) != 3 {
			return z.say(501, "5.5.2 The sign-in data is not valid")
		}
		user, pass = parts[1], parts[2]
	case "LOGIN":
		ask := func(prompt, have string) (string, error) {
			if have != "" {
				return have, nil
			}
			if err := z.say(334, base64.StdEncoding.EncodeToString([]byte(prompt))); err != nil {
				return "", err
			}
			return z.read()
		}
		u, err := ask("Username:", strings.TrimSpace(rest))
		if err != nil {
			return err
		}
		p, err := ask("Password:", "")
		if err != nil {
			return err
		}
		ub, err1 := decode64(strings.TrimSpace(u))
		pb, err2 := decode64(strings.TrimSpace(p))
		if err1 != nil || err2 != nil {
			return z.say(501, "5.5.2 The sign-in data is not valid")
		}
		user, pass = string(ub), string(pb)
	default:
		return z.say(504, "5.5.4 Only PLAIN and LOGIN")
	}
	id, linkID, err := z.s.Store.CheckRelayLogin(z.ctx, user, pass)
	if err == nil && z.s.Allows != nil && !z.s.Allows(z.ctx, linkID, z.ip) {
		// the login belongs to another HostZit than the one calling (E8)
		z.s.Log.Warn("relay: the login of another link was used", "ip", z.ip, "user", user, "link", linkID)
		err = errWrongAddress
	}
	if err != nil {
		z.tries++
		z.s.Log.Warn("relay: sign-in refused", "ip", z.ip, "user", user, "try", z.tries)
		time.Sleep(time.Second)
		return z.say(535, "5.7.8 The login is not right")
	}
	z.login, z.user, z.linkID, z.tries = id, user, linkID, 0
	if err := z.s.Store.TouchRelayLogin(z.ctx, id); err != nil {
		z.s.Log.Error("relay: last use", "err", err)
	}
	z.s.Log.Info("relay: signed in", "ip", z.ip, "user", user)
	return z.say(235, "2.7.0 Signed in")
}

// Waiting says what a "try again later" waits for. The owner of the
// website reads this text in HostZit, so it has to name the right thing:
// until 0.11.3 every wait said that the hosting server could not be
// asked, while EmailZit was in fact waiting for the domain's own public
// DNS (HostZit's finding in the joint test J3, 2026-11-16).
type Waiting int

const (
	// NotWaiting: the answer about the domain is final.
	NotWaiting Waiting = iota
	// WaitingForHostZit: the hosting server could not be asked.
	WaitingForHostZit
	// WaitingForDNS: the record that proves the domain is not in its
	// public DNS yet.
	WaitingForDNS
)

// Text is what the sender is told while this wait lasts.
func (w Waiting) Text() string {
	if w == WaitingForDNS {
		return "4.7.1 The domain is being checked in its public DNS; try again later"
	}
	return "4.7.1 The hosting server cannot be asked about this domain; try again later"
}

// mail takes the envelope sender and decides whether the relay may send
// for its domain.
func (z *relaySession) mail(arg string) error {
	if z.login == "" {
		return z.say(530, "5.7.0 Sign in first")
	}
	if z.from != "" {
		return z.say(503, "5.5.1 A message is already being sent")
	}
	addr, params, ok := envelope(arg, "FROM")
	if !ok || addr == "" || !validAddr(addr) {
		return z.say(501, "5.1.7 MAIL FROM:<address> is needed")
	}
	for _, p := range params {
		if n, ok := strings.CutPrefix(strings.ToUpper(p), "SIZE="); ok {
			if v, err := strconv.ParseInt(n, 10, 64); err == nil && v > z.max {
				return z.say(552, fmt.Sprintf("5.3.4 The message is larger than %d MB", z.max>>20))
			}
		}
	}
	domain := strings.ToLower(domainOf(addr))
	cust, ok, wait := z.allowed(domain)
	switch {
	case wait != NotWaiting:
		return z.say(451, wait.Text())
	case !ok:
		z.refused(addr, 0, "the sender domain is not hosted here")
		return z.say(550, "5.7.1 Mail cannot be sent for this domain here")
	}
	z.from, z.cust, z.unknown = addr, cust, cust == ""
	if cust != "" {
		l, err := z.s.Store.RelayLimits(z.ctx, cust)
		if err != nil {
			z.s.Log.Error("relay: limits", "customer", cust, "err", err)
			z.reset()
			return z.say(451, "4.3.0 Temporary problem, try again later")
		}
		if l.Blocked {
			z.refused(addr, 0, "the customer is not active")
			z.reset()
			return z.say(550, "5.7.1 Mail cannot be sent for this domain here")
		}
		z.lim = l
	}
	return z.say(250, "2.1.0 Ok")
}

// allowed tells whether the relay may send for a domain: a mail domain of
// this server, or a domain HostZit hosts. The customer is the one in
// EmailZit ("" when the domain's customer is not here).
func (z *relaySession) allowed(domain string) (cust string, ok bool, wait Waiting) {
	if domain == "" {
		return "", false, NotWaiting
	}
	switch id, err := z.s.Store.DomainCustomer(z.ctx, domain); {
	case err == nil:
		return z.ownDomain(domain, id)
	case !errors.Is(err, store.ErrNotFound):
		z.s.Log.Error("relay: domain", "domain", domain, "err", err)
		return "", false, WaitingForHostZit
	}
	if z.s.Hosted == nil {
		return "", false, NotWaiting
	}
	return z.s.Hosted(z.ctx, z.linkID, domain)
}

// ownDomain decides about a mail domain of this server. The link must
// serve its customer (E13), and a link that serves EVERY customer must
// also show that its own HostZit holds this domain: without that the
// login of one HostZit sends with the mail domain of a customer of
// another HostZit, which is what the joint test J5 found. A customer an
// administrator assigned to the link needs no such question: the
// assignment is their own word.
func (z *relaySession) ownDomain(domain, customer string) (cust string, ok bool, wait Waiting) {
	if z.s.Serves != nil && !z.s.Serves(z.ctx, z.linkID, customer) {
		return "", false, NotWaiting // not a customer of this link (E13)
	}
	if z.s.Assigned != nil && z.s.Assigned(z.ctx, z.linkID, customer) {
		return customer, true, NotWaiting
	}
	if z.s.Hosted == nil {
		return customer, true, NotWaiting
	}
	switch at, hosted, wait := z.s.Hosted(z.ctx, z.linkID, domain); {
	case wait != NotWaiting:
		return "", false, wait
	case hosted && at == customer:
		return customer, true, NotWaiting
	}
	z.s.Log.Warn("relay: the HostZit of this login does not host the domain", "domain", domain, "link", z.linkID, "ip", z.ip)
	return "", false, NotWaiting
}

func (z *relaySession) rcpt(arg string) error {
	if z.from == "" {
		return z.say(503, "5.5.1 MAIL FROM comes first")
	}
	addr, _, ok := envelope(arg, "TO")
	if !ok || !validAddr(addr) {
		return z.say(501, "5.1.3 RCPT TO:<address> is needed")
	}
	n := len(z.rcpts) + 1
	if n > relayMaxRcpts {
		return z.say(452, fmt.Sprintf("4.5.3 Too many recipients (at most %d per message)", relayMaxRcpts))
	}
	w := fanout(z.ctx, z.s.Store, z.s.Log, []string{addr})
	if code, text := z.overLimit(n, addr, z.weight, w); code != 0 {
		return z.say(code, text)
	}
	z.rcpts = append(z.rcpts, addr)
	z.weight += w
	return z.say(250, "2.1.5 Ok")
}

// overLimit checks the package limits for n recipients; code 0 = within
// the limits. The counts are read afresh each time, and what parallel
// sessions let through but have not logged yet is added from the holds;
// the session's hold is then set to the weight of the message (the
// recipients with the aliases of this server expanded): prev for the
// recipients taken so far plus w for the new one addr ("" at DATA, where
// w is the whole message).
func (z *relaySession) overLimit(n int, addr string, prev, w int) (int, string) {
	weight := prev + w
	pend := z.s.Pending
	if pend == nil {
		pend = sendcount.Shared
	}
	domain := strings.ToLower(domainOf(z.from))
	if z.hold == nil {
		if z.unknown {
			z.hold = pend.Hold(sendcount.Domain(domain))
		} else {
			z.hold = pend.Hold(sendcount.Customer(z.cust))
		}
	}
	mark := pend.Mark() // before the counts are read
	if z.unknown {
		if n > RelayUnknownRcptPerMsg {
			return 452, fmt.Sprintf("4.5.3 Too many recipients (at most %d per message)", RelayUnknownRcptPerMsg)
		}
		sent, err := z.s.Store.RelayDomainHour(z.ctx, domain)
		if err != nil {
			z.s.Log.Error("relay: count", "err", err)
			return 451, "4.3.0 Temporary problem, try again later"
		}
		// the hourly limit counts what the message really reaches: an
		// alias of this server as every address it leads to (weight), as
		// for a known customer; relay_log keeps that count for the domain
		if code, text := oneMessageOver(addr, prev, w, RelayUnknownPerHour, "per hour"); code != 0 {
			return code, text
		}
		if !z.hold.Set(mark, weight, func(o map[string]int) bool { return sent+o[sendcount.Domain(domain)]+weight <= RelayUnknownPerHour }) {
			return 452, fmt.Sprintf("4.7.1 Sending limit of the domain reached (%d recipients per hour); try again later", RelayUnknownPerHour)
		}
		return 0, ""
	}
	l, err := z.s.Store.RelayLimits(z.ctx, z.cust)
	if err != nil {
		z.s.Log.Error("relay: limits", "customer", z.cust, "err", err)
		return 451, "4.3.0 Temporary problem, try again later"
	}
	z.lim = l
	// rcpt_per_msg is at least 1 (the package form and the database say
	// so); the same "more than" as for mailboxes and websites
	if n > l.RcptPerMsg {
		return 452, fmt.Sprintf("4.5.3 Too many recipients (at most %d per message)", l.RcptPerMsg)
	}
	// the customer's limit counts an alias of this server as every address
	// it leads to (weight), the same as for a domain without a customer
	if code, text := oneMessageOver(addr, prev, w, l.CustomerPerHour, "customer per hour"); code != 0 {
		return code, text
	}
	if !z.hold.Set(mark, weight, func(o map[string]int) bool {
		return l.CustomerPerHour < 0 || l.CustomerHour+o[sendcount.Customer(z.cust)]+weight <= l.CustomerPerHour
	}) {
		return 452, "4.7.1 Sending limit of the account reached; try again later"
	}
	return 0, ""
}

// oneMessageOver judges one message against an hourly limit (lim < 0 =
// none) with nothing sent before it. Only a recipient that is above the
// limit ON ITS OWN (a big alias of this server, or any recipient while the
// limit is 0) is refused for good: it can never go out. A recipient that
// fits alone but not next to the ones before it (prev) is answered for
// now, 452 4.5.3, and the sending server delivers it in another message.
// At DATA (addr "") the recipients all fitted a moment ago, so the limit
// changed in between: the message is answered for now and the next try
// is judged recipient by recipient again.
func oneMessageOver(addr string, prev, w, lim int, reason string) (int, string) {
	switch {
	case lim < 0 || prev+w <= lim:
		return 0, ""
	case addr == "":
		return 451, "4.7.1 The sending limits changed while the message was sent; try again later"
	case w > lim:
		return 550, "5.7.1 " + store.RcptAloneOverText(addr, w, reason, lim)
	}
	return 452, "4.5.3 " + store.MessageFullText(prev, reason, lim)
}

// data takes the message, checks it and hands it to Postfix.
func (z *relaySession) data() error {
	if z.from == "" || len(z.rcpts) == 0 {
		return z.say(503, "5.5.1 MAIL FROM and RCPT TO come first")
	}
	if err := z.say(354, "End with a single dot"); err != nil {
		return err
	}
	_ = z.c.SetDeadline(z.s.now().Add(10 * time.Minute))
	dot := z.tr.DotReader()
	raw, err := io.ReadAll(io.LimitReader(dot, z.max+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > z.max {
		// The rest of the message is not read away (that would be an
		// unbounded read), so the connection ends here: the next command
		// would otherwise be read out of the middle of the message. A
		// client that says SIZE in MAIL FROM is told before it sends.
		z.refused(z.from, len(z.rcpts), "the message is too large")
		z.reset()
		_ = z.say(552, fmt.Sprintf("5.3.4 The message is larger than %d MB", z.max>>20))
		return errors.New("the message is too large")
	}
	code, text := z.send(raw)
	z.reset()
	return z.say(code, text)
}

// send checks and queues one message.
func (z *relaySession) send(raw []byte) (int, string) {
	p, err := prepare(Request{Rcpts: z.rcpts}, raw, z.host, z.s.now())
	if err != nil {
		z.refused(z.from, len(z.rcpts), err.Error())
		if !IsPermanent(err) {
			return 451, "4.3.0 " + err.Error()
		}
		return 550, "5.6.0 " + err.Error()
	}
	// The From address must use the sender's domain: Rspamd signs with the
	// key of the From domain, and a website may not write another
	// customer's address into From.
	if !strings.EqualFold(domainOf(p.from), domainOf(z.from)) {
		z.refused(z.from, len(p.rcpts), "the From address uses another domain: "+p.from)
		return 550, "5.7.1 The From address must use the domain of the sender " + z.from
	}
	weight := fanout(z.ctx, z.s.Store, z.s.Log, p.rcpts)
	if code, text := z.overLimit(len(p.rcpts), "", 0, weight); code != 0 {
		z.refused(z.from, len(p.rcpts), text)
		return code, text
	}
	id, err := injectAs(z.ctx, z.s.Dial, z.host, "relay", z.from, p)
	if err != nil {
		z.s.Log.Warn("relay: Postfix refused", "from", z.from, "err", err)
		z.refused(z.from, len(p.rcpts), err.Error())
		if IsPermanent(err) {
			return 550, "5.7.1 " + err.Error()
		}
		return 451, "4.3.0 " + err.Error()
	}
	// send_log counts a known customer, relay_log a domain without one;
	// once that is written the hold is no longer needed
	errCount := z.s.Store.LogRelaySent(z.ctx, z.cust, weight)
	if errCount != nil {
		z.s.Log.Error("relay: count", "err", errCount)
	}
	// for a domain without a customer relay_log is what its hourly limit
	// counts, so it holds the recipients with the aliases expanded
	logged := len(p.rcpts)
	if z.unknown {
		logged = weight
	}
	errLog := z.s.Store.LogRelay(z.ctx, store.RelayMail{CustomerID: z.cust, Sender: z.from,
		Rcpts: logged, QueueID: id, Status: "sent", ClientIP: z.ip})
	if errLog != nil {
		z.s.Log.Error("relay: log", "err", errLog)
	}
	if (z.unknown && errLog == nil) || (!z.unknown && errCount == nil) {
		z.hold.Logged()
	}
	z.s.Log.Info("relay: queued", "id", id, "from", z.from, "rcpts", len(p.rcpts), "ip", z.ip)
	return 250, "2.0.0 Ok: queued as " + id
}

// refused records a refused message, so the customer sees it.
func (z *relaySession) refused(sender string, rcpts int, reason string) {
	if err := z.s.Store.LogRelay(z.ctx, store.RelayMail{CustomerID: z.cust, Sender: sender,
		Rcpts: rcpts, Status: "refused", Reason: reason, ClientIP: z.ip}); err != nil {
		z.s.Log.Error("relay: log", "err", err)
	}
}

// envelope reads "FROM:<address> PARAM=…" of MAIL and RCPT.
func envelope(arg, want string) (addr string, params []string, ok bool) {
	key, rest, ok := strings.Cut(arg, ":")
	if !ok || !strings.EqualFold(strings.TrimSpace(key), want) {
		return "", nil, false
	}
	rest = strings.TrimSpace(rest)
	if !strings.HasPrefix(rest, "<") {
		return "", nil, false
	}
	end := strings.Index(rest, ">")
	if end < 0 {
		return "", nil, false
	}
	addr = strings.TrimSpace(rest[1:end])
	// nothing that could be a line of its own in the session with Postfix,
	// and no second pair of brackets
	if strings.ContainsAny(addr, "<>") || strings.ContainsFunc(addr, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "", nil, false
	}
	params = append(params, strings.Fields(rest[end+1:])...)
	if i := strings.LastIndex(addr, ":"); i >= 0 { // source route @a:user@b
		addr = addr[i+1:]
	}
	return addr, params, true
}

func decode64(s string) ([]byte, error) {
	if len(s) > 1000 {
		return nil, errors.New("too long")
	}
	return base64.StdEncoding.DecodeString(s)
}

// errWrongAddress: the relay login belongs to another link than the
// HostZit that is calling (E8).
var errWrongAddress = errors.New("the relay login does not belong to this address")
