package web

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/max-zit/emailzit/internal/acmecert"
	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/store"
)

// The certificate of the mail services can come from Let's Encrypt (ACME,
// HTTP-01) instead of being pasted. The panel runs the protocol itself,
// unprivileged; the root helper only installs what came back, through the
// same "cert" action a pasted certificate uses.

const (
	settingACME = "acme"
	sealACMEKey = "acme.account"
	// acmeCheckEvery is how often the panel looks whether a certificate is due.
	acmeCheckEvery = time.Hour
	// acmeWarnDays: below this many days left, a failing renewal is told
	// to the administrators (once per failure streak).
	acmeWarnDays = 10
	// acmeTimeout bounds one whole order.
	acmeTimeout = 5 * time.Minute
	// acmeRefusedHold is how long a name the authority refused is left out
	// of the orders ("Fetch now" tries it again at once).
	acmeRefusedHold = 7 * 24 * time.Hour
	// acmeAddedEvery: a certificate that lacks names which were added is
	// renewed for them at most this often.
	acmeAddedEvery = 24 * time.Hour
	// acmeRefusedText is shown for a name that waits after a refusal.
	acmeRefusedText = "The certificate authority refused this name. It is left out for a week; Fetch now tries it again at once."
)

// Why refused names are held back (review of 2026-12-24, E-R3): when the
// authority refused some names but not the mail host, the order went
// through without them, yet the next round still WANTED them, saw a
// certificate without them as "the names changed" and ordered again —
// every hour, a new certificate each time, with failed checks that the
// authority counts against the account. The failures were reset by every
// success, so the back-off of a failing order never came into play.

// acmeRefused is a name the certificate authority refused, and when.
type acmeRefused struct {
	Name string    `json:"name"`
	At   time.Time `json:"at"`
}

// ACMESettings is the stored state of the automatic certificate.
type ACMESettings struct {
	On        bool   `json:"on,omitempty"`
	Email     string `json:"email,omitempty"`
	Agreed    bool   `json:"agreed,omitempty"`    // the administrator agreed to the CA's terms
	Directory string `json:"directory,omitempty"` // "", "staging" or an https URL ("" = Let's Encrypt)

	AccountKey string `json:"account_key,omitempty"` // sealed PEM
	AccountURL string `json:"account_url,omitempty"`
	AccountDir string `json:"account_dir,omitempty"`

	LastTry  time.Time          `json:"last_try,omitempty"`
	LastOK   time.Time          `json:"last_ok,omitempty"`
	LastErr  string             `json:"last_err,omitempty"`
	Failures int                `json:"failures,omitempty"`
	NextTry  time.Time          `json:"next_try,omitempty"`
	Names    []string           `json:"names,omitempty"`   // in the last certificate we got
	Skipped  []acmecert.Skipped `json:"skipped,omitempty"` // left out, with the reason
	Warned   bool               `json:"warned,omitempty"`  // the administrators were told of this streak
	// Refused are names the authority refused; each is left out for
	// acmeRefusedHold from its refusal.
	Refused []acmeRefused `json:"refused,omitempty"`
}

// held reports whether a name waits after a refusal.
func (a ACMESettings) held(name string, now time.Time) bool {
	for _, r := range a.Refused {
		if strings.EqualFold(r.Name, name) && now.Sub(r.At) < acmeRefusedHold {
			return true
		}
	}
	return false
}

// refuse notes names the authority refused (the mail host is never held:
// without it there is no certificate, and its failure backs off anyway),
// and drops the notes whose week is over.
func (a *ACMESettings) refuse(host string, failed []acmecert.Skipped, now time.Time) {
	keep := a.Refused[:0]
	for _, r := range a.Refused {
		if now.Sub(r.At) < acmeRefusedHold && !failedIn(failed, r.Name) {
			keep = append(keep, r)
		}
	}
	for _, f := range failed {
		if !strings.EqualFold(f.Name, host) {
			keep = append(keep, acmeRefused{Name: strings.ToLower(f.Name), At: now})
		}
	}
	a.Refused = keep
}

func failedIn(f []acmecert.Skipped, name string) bool {
	for _, s := range f {
		if strings.EqualFold(s.Name, name) {
			return true
		}
	}
	return false
}

// DirectoryURL is the ACME directory to use.
func (a ACMESettings) DirectoryURL() string {
	switch a.Directory {
	case "":
		return acmecert.Production
	case "staging":
		return acmecert.Staging
	}
	return a.Directory
}

// acmeState is the panel's running part of the automatic certificate.
type acmeState struct {
	challenges acmecert.Challenges
	running    atomic.Bool
	mu         sync.Mutex // one order at a time, also for "Fetch now"
	// HTTPClient, Lookup and Mine replace the network in tests.
	HTTPClient *http.Client
	Lookup     acmecert.LookupFunc
	Mine       func() []netip.Addr
	// Install replaces the root helper's "cert" action (tests).
	Install func(ctx context.Context, chain, key string) error
	// Port80 replaces the look at who holds port 80 (tests).
	Port80 func() (holder string, viaNginx bool)
	// public80 is set while the panel itself listens on port 80.
	public80 atomic.Bool
}

func (s *Server) acmeSettings(ctx context.Context) ACMESettings {
	var a ACMESettings
	_ = s.store.GetSetting(ctx, settingACME, &a)
	return a
}

// acmeChallenge answers the certificate authority's HTTP-01 requests on
// port 80 (directly, or through HostZit's nginx for EmailZit's names).
func (s *Server) acmeChallenge() http.Handler { return &s.acme.challenges }

// port80Holder tells who answers on port 80 for the mail names: "" when
// this panel does (or HostZit's nginx, which passes the challenges on),
// otherwise the program that holds the port and cannot be asked.
func (s *Server) port80Holder() (holder string, viaNginx bool) {
	if s.acme.Port80 != nil {
		return s.acme.Port80()
	}
	if s.PublicWeb == "off" {
		return "nobody (public web ports are switched off)", false
	}
	for _, p := range []string{"/usr/sbin/nginx", "/usr/sbin/apache2", "/usr/bin/caddy", "/usr/sbin/lighttpd"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if p == "/usr/sbin/nginx" {
			// HostZit's nginx includes EmailZit's drop-in, which passes
			// /.well-known/acme-challenge/ on to this panel
			if st, err := os.Stat("/etc/nginx/zit.d/emailzit"); err == nil && st.IsDir() {
				return "", true
			}
		}
		return p, false
	}
	if !s.acme.public80.Load() {
		return "nobody (EmailZit could not open port 80; the server log says why)", false
	}
	return "", false
}

// SetPublic80 tells whether the panel itself listens on port 80 now.
func (s *Server) SetPublic80(on bool) { s.acme.public80.Store(on) }

// acmeWanted works out the names the certificate should hold now.
// Names the authority refused within the last week are left out with the
// reason.
func (s *Server) acmeWanted(ctx context.Context, a ACMESettings) (names []string, skipped []acmecert.Skipped, err error) {
	host := s.MailConfig(ctx).Hostname
	if host == "" {
		return nil, nil, errors.New("the mail server has no host name yet (Settings → Mail server)")
	}
	doms, err := s.store.Domains(ctx, store.Staff, "")
	if err != nil {
		return nil, nil, err
	}
	// oldest first, so a domain added today is the one left out at the cap
	sortDomainsByAge(doms)
	var list []string
	for _, d := range doms {
		if d.Verified && !d.Disabled {
			list = append(list, d.Name)
		}
	}
	all, capped := acmecert.Wanted(host, list)
	now := s.now()
	var held []acmecert.Skipped
	if len(a.Refused) > 0 && len(all) > 1 {
		keep := all[:1] // the mail host is never held back
		for _, n := range all[1:] {
			if a.held(n, now) {
				held = append(held, acmecert.Skipped{Name: n, Reason: acmeRefusedText})
				continue
			}
			keep = append(keep, n)
		}
		all = keep
	}
	lookup := s.acme.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, n string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", n)
		}
	}
	mine := publicAddrsAll()
	if s.acme.Mine != nil {
		mine = s.acme.Mine()
	}
	in, notHere := acmecert.Check(ctx, lookup, mine, all)
	// "mail.<domain>" is taken where it exists; most domains have none, and
	// that is not worth a line on the page
	shown := notHere[:0]
	for _, sk := range notHere {
		if strings.HasPrefix(sk.Name, "mail.") && sk.Name != strings.ToLower(host) && sk.Reason == "the name does not resolve" {
			continue
		}
		shown = append(shown, sk)
	}
	notHere = shown
	return in, append(append(notHere, held...), capped...), nil
}

func sortDomainsByAge(d []*store.Domain) {
	for i := 1; i < len(d); i++ {
		for j := i; j > 0 && d[j].CreatedAt.Before(d[j-1].CreatedAt); j-- {
			d[j], d[j-1] = d[j-1], d[j]
		}
	}
}

// publicAddrsAll are the server's public IPv4 and IPv6 addresses.
func publicAddrsAll() []netip.Addr {
	out := publicAddrs()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := p.Addr()
		if ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			out = append(out, ip)
		}
	}
	return out
}

// installedCert reads the certificate the mail services use now.
var installedCert = func() (*x509.Certificate, error) {
	b, err := os.ReadFile("/etc/emailzit/tls/mail.crt")
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// acmeDue says whether a new certificate should be asked for now, and why.
func acmeDue(a ACMESettings, cur *x509.Certificate, want []string, now time.Time) (bool, string) {
	if !a.On || !a.Agreed || len(want) == 0 {
		return false, ""
	}
	if now.Before(a.NextTry) {
		return false, ""
	}
	switch {
	case cur == nil:
		return true, "no certificate yet"
	case cur.Issuer.String() == cur.Subject.String():
		return true, "the certificate is self-signed"
	case cur.NotAfter.Sub(now) < acmecert.RenewBefore:
		return true, "the certificate ends in less than 30 days"
	case !acmecert.SameNames(cur.DNSNames, want):
		// Names that were added are worth a new certificate at most once
		// a day (a name that comes and goes, or one the authority keeps
		// refusing, must not cost an order every hour); names that are
		// only gone are dropped at once. "Fetch now" does not wait.
		// The mail host itself (want[0]) is never held back: a renamed
		// server must not run a day on a certificate for another name.
		if namesAdded(cur.DNSNames, want) && !namesAdded(cur.DNSNames, want[:1]) && !a.LastOK.IsZero() && now.Sub(a.LastOK) < acmeAddedEvery {
			return false, ""
		}
		return true, "the names changed"
	}
	return false, ""
}

// namesAdded reports whether want holds a name the certificate has not.
func namesAdded(have, want []string) bool {
	in := map[string]bool{}
	for _, n := range have {
		in[strings.ToLower(n)] = true
	}
	for _, n := range want {
		if !in[strings.ToLower(n)] {
			return true
		}
	}
	return false
}

// RunACME keeps the certificate current while the panel runs: once an hour
// it looks whether one is due and asks for it.
func (s *Server) RunACME(ctx context.Context) {
	t := time.NewTicker(acmeCheckEvery)
	defer t.Stop()
	for {
		if _, err := s.acmeOnce(ctx, false); err != nil {
			s.log.Warn("automatic certificate", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// acmeOnce runs one round: decides and, when due (or forced), orders and
// installs. It returns whether a new certificate was installed.
func (s *Server) acmeOnce(ctx context.Context, force bool) (bool, error) {
	return s.acmeRound(ctx, force, false)
}

// acmeRound is one round. With wait it queues behind a running round (a
// save on the page must not be lost); without, a busy round answers at once.
// The settings are read only once the round holds the lock, so it always
// works with what the administrator saved last.
func (s *Server) acmeRound(ctx context.Context, force, wait bool) (bool, error) {
	if wait {
		s.acme.mu.Lock()
	} else if !s.acme.mu.TryLock() {
		return false, errors.New("an order is already running")
	}
	defer s.acme.mu.Unlock()
	s.acme.running.Store(true)
	defer s.acme.running.Store(false)
	a := s.acmeSettings(ctx)
	if !a.On || !a.Agreed {
		return false, nil
	}

	if holder, _ := s.port80Holder(); holder != "" {
		return false, s.acmeFailed(ctx, a, "port 80 is held by "+holder+"; EmailZit cannot answer the certificate authority there", false)
	}
	if force {
		// "Fetch now" tries the names the authority refused again
		a.Refused = nil
	}
	want, skipped, err := s.acmeWanted(ctx, a)
	if err != nil {
		return false, s.acmeFailed(ctx, a, err.Error(), false)
	}
	a.Skipped = skipped
	if len(want) == 0 {
		return false, s.acmeFailed(ctx, a, "the mail host name does not point at this server", false)
	}
	cur, _ := installedCert()
	now := s.now()
	if force {
		a.NextTry = time.Time{}
	}
	due, _ := acmeDue(a, cur, want, now)
	if !due && !force {
		// keep the names that are left out up to date for the page; an
		// old error that was not a real try (port 80, DNS) is over now
		if a.Failures == 0 {
			a.LastErr = ""
		}
		return false, s.acmeStore(ctx, a)
	}
	acct := acmecert.Account{URL: a.AccountURL, Directory: a.AccountDir}
	if a.AccountKey != "" {
		if k, err := s.store.OpenSecret(sealACMEKey, a.AccountKey); err == nil {
			acct.Key = k
		}
	}
	if acct.Key == "" {
		acct = acmecert.Account{}
	}
	octx, cancel := context.WithTimeout(ctx, acmeTimeout)
	defer cancel()
	a.LastTry = now
	res, err := acmecert.Run(octx, acmecert.Order{Directory: a.DirectoryURL(), Email: a.Email, Agreed: a.Agreed, Account: acct,
		Names: want, Challenges: &s.acme.challenges, HTTPClient: s.acmeHTTP(), UserAgent: "EmailZit/" + s.Version})
	if res != nil && res.Account.Key != "" {
		a.AccountKey = s.store.SealSecret(sealACMEKey, res.Account.Key)
		a.AccountURL, a.AccountDir = res.Account.URL, res.Account.Directory
	}
	if res != nil {
		for _, f := range res.Failed {
			a.Skipped = append(a.Skipped, acmecert.Skipped{Name: f.Name, Reason: "the certificate authority refused it: " + f.Reason})
		}
		a.refuse(want[0], res.Failed, now)
	}
	if err != nil {
		if d := acmecert.RetryAfter(err); d > 0 {
			a.NextTry = now.Add(d)
		}
		return false, s.acmeFailed(ctx, a, acmecert.ErrText(err), true)
	}
	if err := s.acmeInstall(ctx, res.ChainPEM, res.KeyPEM); err != nil {
		return false, s.acmeFailed(ctx, a, err.Error(), true)
	}
	a.LastOK, a.LastErr, a.Failures, a.NextTry, a.Warned = now, "", 0, time.Time{}, false
	a.Names = res.Names
	if err := s.acmeStore(ctx, a); err != nil {
		return true, err
	}
	_ = s.store.Audit(ctx, "-", "local", "settings.certificate", "settings", fmt.Sprintf("certificate from %s installed for %d names, valid until %s",
		acmeCAName(a), len(res.Names), res.NotAfter.UTC().Format("2006-01-02")))
	s.log.Info("automatic certificate installed", "names", len(res.Names), "until", res.NotAfter)
	return true, nil
}

// acmeFailed keeps the error for the page, schedules the next try (counted
// as a failure only when the authority was asked) and tells the
// administrators once when the current certificate is about to end.
func (s *Server) acmeFailed(ctx context.Context, a ACMESettings, msg string, asked bool) error {
	now := s.now()
	a.LastErr = msg
	if asked {
		a.Failures++
		if next := now.Add(acmecert.Backoff(a.Failures)); next.After(a.NextTry) {
			a.NextTry = next
		}
	}
	if cur, err := installedCert(); err == nil && !a.Warned && cur.NotAfter.Sub(now) < acmeWarnDays*24*time.Hour {
		a.Warned = true
		days := int(cur.NotAfter.Sub(now).Hours() / 24)
		s.notifyAdmins(ctx, "acme", "the mail certificate ends in "+fmt.Sprint(days)+" days",
			"The certificate of the mail services ends on "+cur.NotAfter.UTC().Format("2006-01-02")+" and the automatic renewal fails:\n\n"+msg+
				"\n\nSettings → Certificate shows the details.")
	}
	if err := s.acmeStore(ctx, a); err != nil {
		return err
	}
	return errors.New(msg)
}

func acmeCAName(a ACMESettings) string {
	switch a.Directory {
	case "":
		return "Let's Encrypt"
	case "staging":
		return "Let's Encrypt (staging)"
	}
	if u, err := url.Parse(a.Directory); err == nil {
		return u.Host
	}
	return "the certificate authority"
}

// ---- the page

type acmePage struct {
	ACMESettings
	CA        string
	Terms     string
	Holder    string
	ViaNginx  bool
	NextRenew time.Time
	Running   bool
	CustomURL string
}

func (s *Server) acmePageData(ctx context.Context) acmePage {
	a := s.acmeSettings(ctx)
	p := acmePage{ACMESettings: a, CA: acmeCAName(a), Running: s.acme.running.Load()}
	p.Holder, p.ViaNginx = s.port80Holder()
	if a.Directory != "" && a.Directory != "staging" {
		p.CustomURL = a.Directory
	}
	// the terms the administrator agrees to are the ones of the chosen CA
	if a.Directory == "" || a.Directory == "staging" {
		p.Terms = "https://letsencrypt.org/repository/"
	}
	if cur, err := installedCert(); err == nil && a.On {
		p.NextRenew = cur.NotAfter.Add(-acmecert.RenewBefore)
		if !a.NextTry.IsZero() && a.NextTry.After(s.now()) {
			p.NextRenew = a.NextTry
		}
	}
	return p
}

func (s *Server) handleACMESave(w http.ResponseWriter, r *http.Request) {
	old := s.acmeSettings(r.Context())
	a := old
	a.On = r.FormValue("on") == "on"
	a.Email = strings.TrimSpace(r.FormValue("email"))
	a.Agreed = r.FormValue("agreed") == "on"
	switch d := strings.TrimSpace(r.FormValue("directory")); d {
	case "", "production":
		a.Directory = ""
	case "staging":
		a.Directory = "staging"
	default:
		u, err := url.Parse(strings.TrimSpace(r.FormValue("custom_url")))
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			s.redirectErr(w, r, "/settings/certificate", "The address of the certificate authority must be an https URL.")
			return
		}
		a.Directory = u.String()
	}
	if a.Email != "" {
		if _, err := store.ParseAddress(a.Email); err != nil {
			s.redirectErr(w, r, "/settings/certificate", "This is not an e-mail address.")
			return
		}
	}
	if a.On && !a.Agreed {
		s.redirectErr(w, r, "/settings/certificate", "Without your agreement to the terms of the certificate authority no certificate can be asked for.")
		return
	}
	if a.Directory != old.Directory {
		// another authority: its own account, and a fresh start
		a.AccountKey, a.AccountURL, a.AccountDir = "", "", ""
		a.Failures, a.NextTry, a.LastErr, a.Warned = 0, time.Time{}, "", false
		a.Refused = nil
	}
	if !a.On {
		a.NextTry, a.Failures, a.Warned = time.Time{}, 0, false
	}
	if err := s.store.SetSetting(r.Context(), settingACME, a); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.acme", "settings", "automatic certificate %t (%s), terms agreed %t", a.On, acmeCAName(a), a.Agreed)
	if a.On {
		go func() {
			// the first certificate does not have to wait for the next hour
			if _, err := s.acmeRound(context.WithoutCancel(r.Context()), false, true); err != nil {
				s.log.Warn("automatic certificate", "err", err)
			}
		}()
		s.redirect(w, r, "/settings/certificate", "Saved. The certificate is asked for now; reload this page in a minute.")
		return
	}
	s.redirect(w, r, "/settings/certificate", "Saved.")
}

func (s *Server) handleACMEFetch(w http.ResponseWriter, r *http.Request) {
	a := s.acmeSettings(r.Context())
	if !a.On || !a.Agreed {
		s.redirectErr(w, r, "/settings/certificate", "Switch the automatic certificate on first.")
		return
	}
	if s.acme.running.Load() {
		s.redirectErr(w, r, "/settings/certificate", "A certificate is being asked for already.")
		return
	}
	// "Fetch now" skips the wait after failures, so it is kept to one try
	// in five minutes: the authority counts failed checks per name
	if s.now().Sub(a.LastTry) < 5*time.Minute {
		s.redirectErr(w, r, "/settings/certificate", "The last try was less than five minutes ago; please wait a little.")
		return
	}
	s.audit(r, "settings.acme", "settings", "certificate asked for now")
	go func() {
		if _, err := s.acmeOnce(context.WithoutCancel(r.Context()), true); err != nil {
			s.log.Warn("automatic certificate", "err", err)
		}
	}()
	s.redirect(w, r, "/settings/certificate", "The certificate is asked for now; reload this page in a minute.")
}

// acmeInstall hands the new certificate to the root helper's "cert" action,
// the same one a pasted certificate goes through (it checks the pair, writes
// both files, reloads the mail services and rolls back when one refuses).
func (s *Server) acmeInstall(ctx context.Context, chain, key string) error {
	if s.acme.Install != nil {
		return s.acme.Install(ctx, chain, key)
	}
	if s.Mail == nil {
		return errors.New("this installation has no mail helper")
	}
	req := mailhelper.Request{Action: mailhelper.ActionCert, Chain: chain, Key: key, By: "acme"}
	if err := req.Validate(); err != nil {
		return fmt.Errorf("the new certificate was refused: %w", err)
	}
	if err := s.helperClient().CallData(ctx, req, nil); err != nil {
		return fmt.Errorf("the new certificate could not be installed: %w", err)
	}
	return nil
}

// acmeStore writes back what a round found, onto the settings as they are
// NOW: the administrator may have switched the certificate off or chosen
// another authority while the order ran, and that choice wins. The account
// is kept only while the authority is still the same.
func (s *Server) acmeStore(ctx context.Context, run ACMESettings) error {
	cur := s.acmeSettings(ctx)
	cur.LastTry, cur.LastOK, cur.LastErr = run.LastTry, run.LastOK, run.LastErr
	cur.Failures, cur.NextTry, cur.Names, cur.Skipped, cur.Warned = run.Failures, run.NextTry, run.Names, run.Skipped, run.Warned
	cur.Refused = run.Refused
	if cur.Directory == run.Directory {
		cur.AccountKey, cur.AccountURL, cur.AccountDir = run.AccountKey, run.AccountURL, run.AccountDir
	}
	if !cur.On {
		cur.NextTry, cur.Failures, cur.Warned = time.Time{}, 0, false
	}
	return s.store.SetSetting(ctx, settingACME, cur)
}

func (s *Server) acmeHTTP() *http.Client {
	if s.acme.HTTPClient != nil {
		return s.acme.HTTPClient
	}
	return acmecert.SafeHTTPClient()
}
