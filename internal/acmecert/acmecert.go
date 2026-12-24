// Package acmecert gets the certificate of the mail services from an ACME
// certificate authority (Let's Encrypt) with the HTTP-01 challenge.
//
// The protocol itself is golang.org/x/crypto/acme; this package decides
// which names go into the certificate, answers the challenges from memory
// and hands back the chain and a fresh key. Installing them is the caller's
// work (the root helper's existing "cert" action), so nothing here needs
// root.
package acmecert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
)

// Directory URLs of Let's Encrypt.
const (
	Production = "https://acme-v02.api.letsencrypt.org/directory"
	Staging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// MaxNames is the most names Let's Encrypt puts into one certificate.
const MaxNames = 100

// HostPrefixes are the names of every mail domain that mail programs and
// MTA-STS checkers ask for over HTTPS; "mail." is what many customers type
// into their mail programs (taken only where it points at this server).
var HostPrefixes = []string{"mail", "autoconfig", "autodiscover", "mta-sts"}

// ChallengePrefix is the path the certificate authority asks on port 80.
const ChallengePrefix = "/.well-known/acme-challenge/"

// Challenges holds the answers of the order being run, in memory only.
// The certificate authority asks for them on port 80, either directly (the
// panel owns the port) or through HostZit's nginx, which passes the path on
// for EmailZit's names.
type Challenges struct {
	mu sync.Mutex
	m  map[string]string // token -> key authorization
}

// Set remembers the answer for a token.
func (c *Challenges) Set(token, keyAuth string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]string{}
	}
	c.m[token] = keyAuth
}

// Clear forgets all answers (the order is over).
func (c *Challenges) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m = nil
}

// ServeHTTP answers GET /.well-known/acme-challenge/<token>; anything else
// and an unknown token are 404, so nothing is told while no order runs.
func (c *Challenges) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.URL.Path, ChallengePrefix)
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || tok == "" || strings.Contains(tok, "/") {
		http.NotFound(w, r)
		return
	}
	c.mu.Lock()
	ans, ok := c.m[tok]
	c.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(ans))
}

// Skipped is a name left out of the certificate, with the reason.
type Skipped struct {
	Name   string
	Reason string
}

// Wanted lists the names for a certificate: the mail host first, then the
// HostPrefixes of every domain in the order given (the caller passes the
// oldest domains first). Duplicates are dropped; past MaxNames the rest is
// returned as skipped, so one more domain never breaks the order.
func Wanted(host string, domains []string) (names []string, skipped []Skipped) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	seen := map[string]bool{}
	add := func(n string) {
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		if len(names) >= MaxNames {
			skipped = append(skipped, Skipped{Name: n, Reason: fmt.Sprintf("more than %d names in one certificate", MaxNames)})
			return
		}
		names = append(names, n)
	}
	add(host)
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		if d == "" {
			continue
		}
		for _, p := range HostPrefixes {
			add(p + "." + d)
		}
	}
	return names, skipped
}

// LookupFunc resolves a name to its addresses.
type LookupFunc func(ctx context.Context, name string) ([]netip.Addr, error)

// Check keeps the names that point at this server. The mail host has to
// resolve to one of mine (when mine is known: behind NAT the server does
// not see its public address, then any answer counts); every other name has
// to point only at this server: each of its addresses one of mine or, for a
// family the server knows none of, one of the mail host's. A
// name that does not would only fail at the certificate authority and take
// the whole order with it, so it is left out with the reason.
func Check(ctx context.Context, lookup LookupFunc, mine []netip.Addr, names []string) (in []string, skipped []Skipped) {
	if len(names) == 0 {
		return nil, nil
	}
	known := map[netip.Addr]bool{}
	for _, a := range mine {
		known[a.Unmap()] = true
	}
	resolve := func(n string) ([]netip.Addr, string) {
		lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		ips, err := lookup(lctx, n)
		if err != nil || len(ips) == 0 {
			return nil, "the name does not resolve"
		}
		return ips, ""
	}
	match := func(ips []netip.Addr, set map[netip.Addr]bool) bool {
		for _, ip := range ips {
			if set[ip.Unmap()] {
				return true
			}
		}
		return false
	}
	hostIPs, why := resolve(names[0])
	if why == "" && len(known) > 0 && !match(hostIPs, known) {
		why = "the name points at another server"
	}
	if why != "" {
		// without the mail host there is no certificate worth having
		skipped = append(skipped, Skipped{Name: names[0], Reason: why})
		for _, n := range names[1:] {
			skipped = append(skipped, Skipped{Name: n, Reason: "the mail host is not ready"})
		}
		return nil, skipped
	}
	in = append(in, names[0])
	// Every address of every other name has to be ours: one of mine for a
	// family whose addresses the server knows, else one of the mail host's
	// (behind NAT the server sees no public IPv4 of its own). A name with
	// one address here and one elsewhere fails at the authority whenever
	// it asks the other one, and every such failure counts against the
	// account (review of 2026-12-24, E-R3).
	hostSet := map[netip.Addr]bool{}
	for _, ip := range hostIPs {
		hostSet[ip.Unmap()] = true
	}
	knownFamily := map[bool]bool{} // Is4 → known
	for a := range known {
		knownFamily[a.Is4()] = true
	}
	ours := func(ips []netip.Addr) bool {
		for _, ip := range ips {
			ip = ip.Unmap()
			if knownFamily[ip.Is4()] {
				if !known[ip] {
					return false
				}
			} else if !hostSet[ip] {
				return false
			}
		}
		return true
	}
	for _, n := range names[1:] {
		ips, why := resolve(n)
		if why == "" && !ours(ips) {
			why = "the name points at another server"
		}
		if why != "" {
			skipped = append(skipped, Skipped{Name: n, Reason: why})
			continue
		}
		in = append(in, n)
	}
	return in, skipped
}

// SameNames reports whether a certificate holds exactly these names.
func SameNames(have, want []string) bool {
	if len(have) != len(want) {
		return false
	}
	a := append([]string(nil), have...)
	b := append([]string(nil), want...)
	for i := range a {
		a[i] = strings.ToLower(a[i])
		b[i] = strings.ToLower(b[i])
	}
	sort.Strings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RenewBefore is how long before the end a certificate is renewed.
const RenewBefore = 30 * 24 * time.Hour

// Backoff is the wait after the n-th failure in a row: 1 h, 2 h, 4 h, ...
// up to a day, so a broken set-up asks the certificate authority a handful
// of times a day at most.
func Backoff(failures int) time.Duration {
	if failures < 1 {
		return 0
	}
	d := time.Hour
	for i := 1; i < failures && d < 24*time.Hour; i++ {
		d *= 2
	}
	if d > 24*time.Hour {
		d = 24 * time.Hour
	}
	return d
}

// NewAccountKey makes the account key (P-256) as PEM.
func NewAccountKey() (string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// ParseKey reads a PEM private key.
func ParseKey(p string) (crypto.Signer, error) {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil {
		return nil, errors.New("no key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a signing key")
	}
	return s, nil
}

// Account is what the caller keeps of the account between orders.
type Account struct {
	Key       string // PEM; the caller keeps it sealed
	URL       string
	Directory string // the directory the account belongs to
}

// Order asks for a certificate.
type Order struct {
	Directory  string
	Email      string
	Agreed     bool // the administrator agreed to the authority's terms
	Account    Account
	Names      []string // the mail host first
	Challenges *Challenges
	HTTPClient *http.Client // nil = default
	UserAgent  string
}

// Result is a new certificate.
type Result struct {
	ChainPEM string
	KeyPEM   string
	NotAfter time.Time
	Names    []string
	Account  Account // possibly new (first order, other directory)
	// Failed are names whose authorization the authority refused; the
	// caller leaves them out of the next try.
	Failed []Skipped
}

// ErrNoAgreement means the terms were not agreed to.
var ErrNoAgreement = errors.New("the terms of the certificate authority are not agreed to")

// Run registers the account when needed, orders the certificate for the
// names, answers the HTTP-01 challenges and returns the chain with a new key.
// When the authority refuses some names but not the mail host, the order is
// tried once more without them.
func Run(ctx context.Context, o Order) (*Result, error) {
	if !o.Agreed {
		return nil, ErrNoAgreement
	}
	if len(o.Names) == 0 {
		return nil, errors.New("no names to ask for")
	}
	if o.Challenges == nil {
		return nil, errors.New("no challenge responder")
	}
	defer o.Challenges.Clear()
	acct := o.Account
	if acct.Key == "" || acct.Directory != o.Directory {
		k, err := NewAccountKey()
		if err != nil {
			return nil, err
		}
		acct = Account{Key: k, Directory: o.Directory}
	}
	key, err := ParseKey(acct.Key)
	if err != nil {
		return nil, fmt.Errorf("account key: %w", err)
	}
	ua := o.UserAgent
	if ua == "" {
		ua = "EmailZit"
	}
	c := &acme.Client{Key: key, DirectoryURL: o.Directory, HTTPClient: o.HTTPClient, UserAgent: ua}
	if acct.URL != "" {
		c.KID = acme.KeyID(acct.URL)
	} else {
		a := &acme.Account{}
		if o.Email != "" {
			a.Contact = []string{"mailto:" + o.Email}
		}
		got, err := c.Register(ctx, a, func(string) bool { return o.Agreed })
		if errors.Is(err, acme.ErrAccountAlreadyExists) {
			got, err = c.GetReg(ctx, "")
		}
		if err != nil {
			return nil, fmt.Errorf("account: %w", err)
		}
		acct.URL = got.URI
		c.KID = acme.KeyID(got.URI)
	}
	res, err := order(ctx, c, o.Challenges, o.Names)
	if err != nil && res != nil && len(res.Failed) > 0 && len(res.Failed) < len(o.Names) && !failedName(res.Failed, o.Names[0]) {
		rest := withoutFailed(o.Names, res.Failed)
		failed := res.Failed
		res, err = order(ctx, c, o.Challenges, rest)
		if res != nil {
			res.Failed = append(failed, res.Failed...)
		}
	}
	if res == nil {
		res = &Result{}
	}
	res.Account = acct
	return res, err
}

func failedName(f []Skipped, n string) bool {
	for _, s := range f {
		if strings.EqualFold(s.Name, n) {
			return true
		}
	}
	return false
}

func withoutFailed(names []string, f []Skipped) []string {
	var out []string
	for _, n := range names {
		if !failedName(f, n) {
			out = append(out, n)
		}
	}
	return out
}

// order runs one order. On a refused authorization the result carries the
// names that failed (with the authority's reason) next to the error.
func order(ctx context.Context, c *acme.Client, ch *Challenges, names []string) (*Result, error) {
	ord, err := c.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}
	res := &Result{}
	for _, u := range ord.AuthzURLs {
		z, err := c.GetAuthorization(ctx, u)
		if err != nil {
			return res, fmt.Errorf("authorization: %w", err)
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, x := range z.Challenges {
			if x.Type == "http-01" {
				chal = x
				break
			}
		}
		if chal == nil {
			res.Failed = append(res.Failed, Skipped{Name: z.Identifier.Value, Reason: "the authority offers no HTTP-01 challenge"})
			continue
		}
		ka, err := c.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return res, err
		}
		ch.Set(chal.Token, ka)
		if _, err := c.Accept(ctx, chal); err != nil {
			res.Failed = append(res.Failed, Skipped{Name: z.Identifier.Value, Reason: shortErr(err)})
			continue
		}
		if _, err := c.WaitAuthorization(ctx, z.URI); err != nil {
			res.Failed = append(res.Failed, Skipped{Name: z.Identifier.Value, Reason: shortErr(err)})
		}
	}
	if len(res.Failed) > 0 {
		return res, fmt.Errorf("the certificate authority could not check %d of %d names", len(res.Failed), len(names))
	}
	if _, err := c.WaitOrder(ctx, ord.URI); err != nil {
		return res, fmt.Errorf("order: %w", err)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return res, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, k)
	if err != nil {
		return res, err
	}
	der, _, err := c.CreateOrderCert(ctx, ord.FinalizeURL, csr, true)
	if err != nil {
		return res, fmt.Errorf("certificate: %w", err)
	}
	leaf, err := Verify(der, k, names[0])
	if err != nil {
		return res, err
	}
	var chain strings.Builder
	for _, b := range der {
		_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: b})
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return res, err
	}
	res.ChainPEM = chain.String()
	res.KeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	res.NotAfter = leaf.NotAfter
	res.Names = leaf.DNSNames
	return res, nil
}

// Verify checks that the first certificate belongs to the key, holds the
// mail host, is valid now and chains to the rest of the bundle.
func Verify(der [][]byte, key *ecdsa.PrivateKey, host string) (*x509.Certificate, error) {
	if len(der) == 0 {
		return nil, errors.New("the authority sent no certificate")
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the certificate does not belong to the key")
	}
	if err := leaf.VerifyHostname(host); err != nil {
		return nil, fmt.Errorf("the certificate does not hold the mail host: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore.Add(-time.Hour)) || now.After(leaf.NotAfter) {
		return nil, errors.New("the certificate is not valid now")
	}
	inter := x509.NewCertPool()
	for _, b := range der[1:] {
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return nil, err
		}
		inter.AddCert(c)
	}
	if len(der) > 1 {
		roots := x509.NewCertPool()
		// the last one of the bundle signed the rest; whether the world
		// trusts it is the mail programs' question, not ours
		last, _ := x509.ParseCertificate(der[len(der)-1])
		roots.AddCert(last)
		if _, err := leaf.Verify(x509.VerifyOptions{Intermediates: inter, Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			return nil, fmt.Errorf("the chain does not verify: %w", err)
		}
	}
	return leaf, nil
}

// shortErr turns an ACME problem into one line for the page.
func shortErr(err error) string {
	var ae *acme.AuthorizationError
	if errors.As(err, &ae) && len(ae.Errors) > 0 {
		var p *acme.Error
		if errors.As(ae.Errors[0], &p) && p.Detail != "" {
			return clip(p.Detail)
		}
		return clip(ae.Errors[0].Error())
	}
	var p *acme.Error
	if errors.As(err, &p) && p.Detail != "" {
		return clip(p.Detail)
	}
	return clip(err.Error())
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// RetryAfter returns how long the authority asked to wait, if it did.
func RetryAfter(err error) time.Duration {
	var p *acme.Error
	if errors.As(err, &p) && p.StatusCode == http.StatusTooManyRequests && p.Header != nil {
		if s := p.Header.Get("Retry-After"); s != "" {
			if d, err := time.ParseDuration(s + "s"); err == nil && d > 0 {
				return d
			}
			if t, err := http.ParseTime(s); err == nil {
				return time.Until(t)
			}
		}
	}
	return 0
}

// ErrText is the error as shown on the page.
func ErrText(err error) string {
	if err == nil {
		return ""
	}
	return shortErr(err)
}

// SafeHTTPClient talks only to public addresses and follows no redirects.
// The directory URL can be chosen by an administrator, and the directory
// names further URLs itself: without this check the panel could be made to
// ask the server's own or the local network's services and show their
// answers as errors. The address is checked at connect time, after DNS, so
// a name that resolves differently later is caught as well.
func SafeHTTPClient() *http.Client {
	d := &net.Dialer{Timeout: 15 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return err
		}
		if !PublicAddr(ip) {
			return fmt.Errorf("refusing to connect to %s: not a public address", ip)
		}
		return nil
	}}
	tr := &http.Transport{Proxy: nil, DialContext: d.DialContext, TLSHandshakeTimeout: 15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("the certificate authority redirected; not followed")
		}}
}

// PublicAddr reports whether an address is on the public internet.
func PublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !netip.MustParsePrefix("fc00::/7").Contains(ip)
}
