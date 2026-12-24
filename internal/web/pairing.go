package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
	"github.com/max-zit/emailzit/internal/netacl"
	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/submit"
)

// Linking EmailZit and HostZit with ONE pairing code (INTEGRATION.md,
// "Pairing protocol"). The administrator asks EmailZit for a code and
// pastes it into HostZit; the two servers then make each other's tokens
// themselves, with the least rights and with the addresses of the other
// server, so nobody copies a token or an address list by hand.
//
// The code is shown once, lives ten minutes and works once. EmailZit keeps
// only its hash, and the code never reaches a log or the audit entry.

const (
	settingPairing = "hostzit_pairing"
	// PairingLife is how long a pairing code works.
	PairingLife = 10 * time.Minute
	// pairingPrefix marks our codes.
	pairingPrefix = "ezlink_"
	// linkTokenName is the name of the API token EmailZit gives HostZit.
	linkTokenName = "HostZit (paired)" // #nosec G101 -- a name shown on the token page, not a secret
	// pairingBy marks the tokens the pairing made; they stop working when
	// their link is gone.
	pairingBy = "pairing"
	// relayUser is the local part of the relay login of the link.
	relayUser = "hostzit-relay"
)

// pairing is what EmailZit remembers of an open pairing code. The scope
// belongs to the code, not to the link that comes out of it: a HostZit
// must never see more than the administrator meant it to see, not even in
// the seconds between the pairing and a change on the settings page (E13,
// HostZit's security review of 2026-11-14).
type pairing struct {
	Hash      string    `json:"hash"` // sha256 of the secret, hex
	Expires   time.Time `json:"expires"`
	By        string    `json:"by"`
	ScopeAll  bool      `json:"scope_all"` // serve every customer
	Customers []string  `json:"customers"` // the customers it serves otherwise
	// LinkID is set when the code pairs ONE existing link again ("Pair
	// again" at that link). Only such a code may touch a link that exists;
	// a code for a new link that names the address of a linked HostZit is
	// refused, or a code made for one client's HostZit could take over the
	// link that serves everybody.
	LinkID int64 `json:"link_id,omitempty"`
}

// NewPairingCode makes a code for the administrator to paste into HostZit.
// Only the hash is kept; an older code stops working. The scope the
// administrator chose is kept with the code and the new link has it from
// its first second.
func (s *Server) NewPairingCode(ctx context.Context, by string, scopeAll bool, customers []string) (string, time.Time, error) {
	return s.newPairingCode(ctx, pairing{By: by, ScopeAll: scopeAll, Customers: customers})
}

// NewRepairCode makes a code that pairs the link id again and nothing
// else: the same HostZit gets a new token and relay login, and the link
// keeps the customers the administrator set for it.
func (s *Server) NewRepairCode(ctx context.Context, by string, linkID int64) (string, time.Time, error) {
	return s.newPairingCode(ctx, pairing{By: by, LinkID: linkID})
}

func (s *Server) newPairingCode(ctx context.Context, p pairing) (string, time.Time, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	until := s.now().Add(PairingLife)
	sum := sha256.Sum256([]byte(secret))
	p.Hash, p.Expires = base64.RawURLEncoding.EncodeToString(sum[:]), until
	if err := s.store.SetSetting(ctx, settingPairing, p); err != nil {
		return "", time.Time{}, err
	}
	body := map[string]any{"v": 1, "url": s.PublicPanelURL(ctx), "secret": secret}
	if pin := s.certPin(); pin != "" {
		body["pin"] = pin
	}
	b, err := json.Marshal(body)
	if err != nil {
		return "", time.Time{}, err
	}
	return pairingPrefix + base64.RawURLEncoding.EncodeToString(b), until, nil
}

// usePairingCode checks the secret HostZit sends and uses the code up.
// A wrong secret leaves the code alone: anyone who reaches the endpoint
// could otherwise spoil the administrator's code with any header, and a
// secret of 256 bits behind five attempts a minute cannot be guessed. A
// right secret uses the code up even when the rest of the pairing fails,
// so it is never tried twice; checking and using up are one step, so two
// requests at once never both get it.
func (s *Server) usePairingCode(ctx context.Context, secret string) (*pairing, error) {
	s.pairMu.Lock()
	defer s.pairMu.Unlock()
	var p pairing
	if err := s.store.GetSetting(ctx, settingPairing, &p); err != nil || p.Hash == "" {
		return nil, errors.New("no pairing code is open")
	}
	if s.now().After(p.Expires) {
		_ = s.store.SetSetting(ctx, settingPairing, pairing{})
		return nil, errors.New("the pairing code has expired")
	}
	sum := sha256.Sum256([]byte(secret))
	want, err := base64.RawURLEncoding.DecodeString(p.Hash)
	if err != nil || subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return nil, errors.New("wrong pairing code")
	}
	if err := s.store.SetSetting(ctx, settingPairing, pairing{}); err != nil {
		// a code that cannot be used up must not work: it would work again
		return nil, fmt.Errorf("the pairing code cannot be used up: %w", err)
	}
	return &p, nil
}

// pairingLimiter counts the attempts of an address, at most five a minute
// (the protocol asks for it).
//
// There is no bucket for the code as a whole any more: one stranger with
// five requests a minute kept every HostZit from pairing (review of
// 2026-12-24, E-R11), and the secret of a code is 256 random bits, which
// no number of attempts can guess. An IPv6 sender counts per /64, the
// network one machine usually has. Addresses nothing was heard from for a
// minute are forgotten, so a flood from many addresses cannot fill memory.
type pairingLimiter struct {
	mu    sync.Mutex
	hits  map[string][]time.Time
	swept time.Time
}

// pairingLimiterMax is the most addresses the limiter keeps; past it, after
// the stale ones are gone, it starts afresh (the limit is a courtesy to
// the endpoint, not what keeps the code safe).
const pairingLimiterMax = 10000

// pairingKey is the bucket of an address: the address, or its /64.
func pairingKey(ip string) string {
	a, ok := netacl.AddrOf(ip)
	if !ok {
		return "ip:" + ip
	}
	if a.Is6() {
		p, _ := a.Prefix(64)
		return "net:" + p.String()
	}
	return "ip:" + a.String()
}

func (l *pairingLimiter) allow(now time.Time, keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits == nil {
		l.hits = map[string][]time.Time{}
	}
	if len(l.hits) > 256 && now.Sub(l.swept) > time.Minute {
		l.swept = now
		for k, ts := range l.hits {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Minute {
				delete(l.hits, k)
			}
		}
	}
	if len(l.hits) >= pairingLimiterMax {
		l.hits = map[string][]time.Time{}
	}
	ok := true
	for _, k := range keys {
		var keep []time.Time
		for _, t := range l.hits[k] {
			if now.Sub(t) < time.Minute {
				keep = append(keep, t)
			}
		}
		if len(keep) >= 5 {
			ok = false
		}
		l.hits[k] = append(keep, now)
	}
	return ok
}

// handleLinkHostZit is step 1 of the pairing: HostZit sends the code and
// its own data and gets an API token for EmailZit.
func (s *Server) handleLinkHostZit(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.pairLimit.allow(s.now(), pairingKey(ip)) {
		apiError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts; try again in a minute", "")
		return
	}
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Pairing ")
	if !ok || strings.TrimSpace(secret) == "" {
		apiError(w, http.StatusUnauthorized, "invalid_code", "the pairing code is not valid", "")
		return
	}
	var in struct {
		URL       string   `json:"hostzit_url"`
		Name      string   `json:"server_name"`
		Addresses []string `json:"addresses"`
		Pin       string   `json:"pin"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	code, err := s.usePairingCode(r.Context(), strings.TrimSpace(secret))
	if err != nil {
		s.log.Warn("pairing refused", "ip", ip, "err", err)
		apiError(w, http.StatusUnauthorized, "invalid_code", "the pairing code is not valid", "")
		return
	}
	u, err := validLinkURL(in.URL)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_url", err.Error(), "hostzit_url")
		return
	}
	addrs, err := validAddresses(in.Addresses)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid_address", err.Error(), "addresses")
		return
	}
	// A code for a NEW link makes only a new link, with the scope of the
	// code. The address HostZit sends is its own word, so it never picks
	// an existing link: a code made for one client's HostZit naming the
	// address of the link that serves everybody would otherwise get that
	// link's scope, its relay login and its token, and lock the real
	// HostZit out. Only a code made with "Pair again" at a link replaces
	// that link: its old token and relay login go, everything of the other
	// links stays (E7), and it keeps the customers it has.
	link, fresh := &store.HostZitLink{URL: u, ScopeAll: code.ScopeAll}, true
	old, err := s.store.HostZitLinkByURL(r.Context(), u)
	switch {
	case err == nil && code.LinkID != old.ID:
		s.log.Warn("pairing refused: the address is already linked", "ip", ip, "hostzit", u)
		apiError(w, http.StatusConflict, "already_linked",
			"this HostZit is already linked; pair it again with a code made by \"Pair again\" at its link in EmailZit, or unlink it first", "hostzit_url")
		return
	case err == nil:
		link, fresh = old, false
		if old.TokenID != "" {
			_ = s.store.DeleteAPIToken(r.Context(), old.TokenID)
		}
	case !errors.Is(err, store.ErrNotFound):
		s.apiInternal(w, r, err)
		return
	case code.LinkID != 0:
		s.log.Warn("pairing refused: the code is for another link", "ip", ip, "hostzit", u)
		apiError(w, http.StatusConflict, "wrong_server",
			"this code pairs another HostZit again; make a new pairing code in EmailZit", "hostzit_url")
		return
	}
	tok, rec, err := s.store.CreateAPIToken(r.Context(), linkTokenName,
		[]string{store.ScopeCustomersRead, store.ScopeCustomersWrite, store.ScopeSSO}, addrs, 0, pairingBy)
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	link.ServerName, link.Addresses, link.Pin, link.TokenID = strings.TrimSpace(in.Name), addrs, strings.TrimSpace(in.Pin), rec.ID
	if err := s.store.SaveHostZitLink(r.Context(), link); err != nil {
		_ = s.store.DeleteAPIToken(r.Context(), rec.ID)
		s.apiInternal(w, r, err)
		return
	}
	scope := "all customers"
	if fresh {
		if err := s.store.SetLinkScope(r.Context(), link.ID, code.ScopeAll, code.Customers); err != nil {
			s.log.Error("the scope of the new link cannot be set", "hostzit", u, "err", err)
		}
		link.ScopeAll = code.ScopeAll
	}
	if !link.ScopeAll {
		ids, _ := s.store.LinkCustomerIDs(r.Context(), link.ID)
		scope = fmt.Sprintf("%d assigned customers", len(ids))
	}
	s.ForgetHostedDomains()
	_ = s.store.Audit(r.Context(), "-", ip, "hostzit.paired", "settings",
		"paired with "+u+" (token for "+strings.Join(addrs, ", ")+", serves "+scope+")")
	writeJSON(w, http.StatusCreated, map[string]any{
		"api_token":          tok,
		"scopes":             []string{store.ScopeCustomersRead, store.ScopeCustomersWrite, store.ScopeSSO},
		"emailzit_addresses": s.ownAddresses(r.Context(), r),
		"emailzit_url":       s.PublicPanelURL(r.Context()),
		"emailzit_mail_host": s.MailConfig(r.Context()).Hostname,
		"relay":              s.newRelay(r.Context(), link.ID, ip),
	})
}

// handleLinkDNSToken is step 2: HostZit hands over its own token for the
// DNS of the mail domains.
func (s *Server) handleLinkDNSToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	t := strings.TrimSpace(in.Token)
	if !strings.HasPrefix(t, "hzt_") || len(t) < 20 {
		apiError(w, http.StatusBadRequest, "invalid_token", "a HostZit API token starts with hzt_", "token")
		return
	}
	l := s.apiLink(r) // the link of the token this call carries
	if l == nil {
		apiError(w, http.StatusConflict, "not_paired", "pair the servers first", "")
		return
	}
	// The new token is tried before it is kept: a token HostZit refuses
	// leaves the one that works in place (review of 2026-12-24, E-R8).
	try := *l
	try.Token = s.store.SealSecret("hostzit.token", t)
	if st, _, err := s.hostzitCall(r.Context(), &try, http.MethodGet, "/api/v1/zit/info", nil); err != nil || st >= 300 {
		apiError(w, http.StatusBadGateway, "token_refused", "HostZit did not accept the token", "token")
		return
	}
	l.Token = try.Token
	if err := s.store.SaveHostZitLink(r.Context(), l); err != nil {
		s.apiInternal(w, r, err)
		return
	}
	_ = s.store.Audit(r.Context(), "-", clientIP(r), "hostzit.dns_token", "settings", "DNS token of "+l.URL+" stored")
	go s.publishAllDNS(context.WithoutCancel(r.Context()))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleLinkDelete ends ONE link from HostZit's side: the link of the
// token this call carries (E9). Every other link stays as it is.
func (s *Server) handleLinkDelete(w http.ResponseWriter, r *http.Request) {
	l := s.apiLink(r)
	if l == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	s.linkTransports.drop(l.ID)
	if err := s.store.DeleteHostZitLink(r.Context(), l.ID); err != nil {
		s.apiInternal(w, r, err)
		return
	}
	if l.TokenID != "" {
		_ = s.store.DeleteAPIToken(r.Context(), l.TokenID)
	}
	s.ForgetHostedDomains()
	_ = s.store.Audit(r.Context(), "-", clientIP(r), "hostzit.unlinked", "settings", "unlinked by HostZit ("+l.URL+")")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ownAddresses are the addresses of this server HostZit should allow for
// EmailZit's token: the addresses of the mail host name, or the addresses
// of this machine when the name says nothing.
func (s *Server) ownAddresses(ctx context.Context, r *http.Request) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ip string) {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	// The address HostZit reached us on. It is always one that works, and
	// it needs no netlink socket: the service may not open one, so asking
	// the interfaces of this machine is not an option.
	if r != nil {
		if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			if h, _, err := net.SplitHostPort(a.String()); err == nil {
				add(h)
			}
		}
	}
	// The addresses of the names HostZit knows us by: the mail host name
	// and the host name of the panel from the pairing code. HostZit keeps
	// only addresses one of those names really points at, and it also
	// allows the other family this way (it reaches us over one of the two).
	names := []string{s.MailConfig(ctx).Hostname}
	if u, err := url.Parse(s.PublicPanelURL(ctx)); err == nil {
		names = append(names, u.Hostname())
	}
	for _, h := range names {
		if h == "" {
			continue
		}
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", h)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				add(ip.String())
			}
		}
	}
	return out
}

// validAddresses keeps the addresses and networks of the other server. A
// network is at most a /24 (IPv4) or a /48 (IPv6): these addresses become
// the only places the link's token and relay login work from, and a
// HostZit that sent 0.0.0.0/0 would make both work from anywhere (review
// of 2026-12-24, E-R6).
func validAddresses(list []string) ([]string, error) {
	var out []string
	for _, a := range list {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		p, err := netacl.ParsePrefix(a)
		if err != nil {
			return nil, errors.New("one of the addresses is not an address or network")
		}
		if (p.Addr().Is4() && p.Bits() < 24) || (p.Addr().Is6() && p.Bits() < 48) {
			return nil, errors.New("a network of the other server may be at most a /24 (IPv4) or a /48 (IPv6)")
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, errors.New("name at least one address of the other server")
	}
	if len(out) > 20 {
		return nil, errors.New("at most 20 addresses")
	}
	return out, nil
}

// validLinkURL checks the address of the other server.
func validLinkURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err == nil && strings.EqualFold(u.Scheme, "http") {
		//lint:ignore ST1005 a message for the page, translated as written
		return "", errors.New("A link must use https://: over http:// the token would travel in plain text.")
	}
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || len(raw) > 200 {
		// the settings page shows this message to the administrator, in
		// their language, so it is a sentence and not an error fragment
		//lint:ignore ST1005 a message for the page, translated as written
		return "", errors.New("The address must look like https://host.example.com:8442")
	}
	return raw, nil
}

// PublicPanelURL is how the other server reaches this panel.
func (s *Server) PublicPanelURL(ctx context.Context) string {
	host := s.MailConfig(ctx).Hostname
	if host == "" {
		host, _ = os.Hostname()
	}
	port := "8444"
	if _, p, err := net.SplitHostPort(s.RunningMgmt); err == nil && p != "" {
		port = p
	}
	return "https://" + net.JoinHostPort(strings.ToLower(host), port)
}

// certPin is the SHA-256 of the public key of the panel's certificate,
// for a HostZit that cannot check the certificate the usual way. Empty
// when the panel has no certificate of its own yet.
func (s *Server) certPin() string {
	b, err := os.ReadFile(filepath.Join(s.DataDir, "tls", "panel.crt")) // #nosec G304 -- our own data directory
	if err != nil {
		return ""
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return ""
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// handleHostZitCode makes a pairing code and shows it once. The scope
// belongs to the code: the administrator says here what the HostZit that
// uses it may see, and its link has that from the first second (E13).
func (s *Server) handleHostZitCode(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	// "Pair again" at a link: a code for that link alone, it keeps its
	// customers
	if id, _ := strconv.ParseInt(r.FormValue("link"), 10, 64); id > 0 {
		l, err := s.store.HostZitLinkByID(r.Context(), id)
		if err != nil {
			s.redirectErr(w, r, "/settings/hostzit", "Not linked.")
			return
		}
		code, until, err := s.NewRepairCode(r.Context(), userFrom(r).Username, l.ID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "hostzit.code", "settings", "pairing code to pair %s again (valid until %s)", l.URL, until.UTC().Format(time.RFC3339))
		d := s.hostzitPage(r.Context())
		d.Code, d.CodeFor = code, l.URL
		s.render(w, r, http.StatusOK, "hostzit", &Page{Title: "HostZit", Nav: "settings", Data: d})
		return
	}
	// "all customers" has to be said; a form that says nothing serves
	// nobody until the customers are chosen
	all := r.FormValue("scope") == "all"
	var customers []string
	if !all {
		customers = r.Form["customer"]
	}
	code, until, err := s.NewPairingCode(r.Context(), userFrom(r).Username, all, customers)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// the code itself never goes into the audit log
	scope := "all customers"
	if !all {
		scope = fmt.Sprintf("%d chosen customers", len(customers))
	}
	s.audit(r, "hostzit.code", "settings", "pairing code created for %s (valid until %s)", scope, until.UTC().Format(time.RFC3339))
	d := s.hostzitPage(r.Context())
	d.Code = code
	s.render(w, r, http.StatusOK, "hostzit", &Page{Title: "HostZit", Nav: "settings", Data: d})
}

// handleHostZitUnlink ends ONE link from this side: EmailZit tells that
// HostZit to drop its token, then forgets everything of that link (E9).
func (s *Server) handleHostZitUnlink(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.FormValue("link"), 10, 64)
	l, err := s.store.HostZitLinkByID(r.Context(), id)
	if err != nil {
		s.redirect(w, r, "/settings/hostzit", "Not linked.")
		return
	}
	msg := "The link is ended."
	if l.Token != "" {
		if st, _, err := s.hostzitCall(r.Context(), l, http.MethodDelete, "/api/v1/link/emailzit", nil); err != nil || (st >= 300 && st != 404) {
			msg = "The link is ended here; HostZit could not be reached, so remove the link there as well."
		}
	}
	s.linkTransports.drop(l.ID)
	if err := s.store.DeleteHostZitLink(r.Context(), l.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if l.TokenID != "" {
		_ = s.store.DeleteAPIToken(r.Context(), l.TokenID)
	}
	s.ForgetHostedDomains()
	s.audit(r, "hostzit.unlink", "settings", "link with %s ended", l.URL)
	s.redirect(w, r, "/settings/hostzit", msg)
}

// newRelay makes the relay login of one link and returns it for the
// pairing answer: the websites of that HostZit send their mail with it
// (INTEGRATION.md E3, E8). Every link has its own user name, allowed only
// from its own addresses. nil when this server takes no mail.
func (s *Server) newRelay(ctx context.Context, linkID int64, ip string) any {
	if s.Mail == nil {
		return nil
	}
	host := s.MailConfig(ctx).Hostname
	if host == "" {
		s.log.Warn("no relay login for HostZit: the mail host name is not set yet")
		return nil
	}
	user := fmt.Sprintf("%s-%d@%s", relayUser, linkID, strings.ToLower(host))
	pass := auth.RandomToken(24)
	if _, err := s.store.SetRelayLogin(ctx, linkID, user, pass); err != nil {
		s.log.Error("relay login", "err", err)
		return nil
	}
	_ = s.store.Audit(ctx, "-", ip, "hostzit.relay", "settings", "relay login "+user+" created for the websites of HostZit")
	return map[string]any{
		"host":     strings.ToLower(host),
		"port":     submit.RelayPort,
		"username": user,
		"password": pass,
		"starttls": true,
	}
}
