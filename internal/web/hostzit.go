package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/emailzit/internal/netacl"
	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/submit"
)

// The links to HostZit (INTEGRATION.md P3, P6, P7 and E7–E13): when both
// products run for the same customers, the DNS records of a mail domain
// are written into HostZit's DNS (only the names EmailZit owns, as one
// desired set per zone), a domain whose zone HostZit hosts for the same
// customer counts as verified, HostZit tells EmailZit the user IDs of the
// hosting accounts, and the sidebar shows a switch to HostZit.
//
// EmailZit keeps a LIST of links, one per HostZit server. Every call says
// by its token which link it belongs to, and a link serves either all
// customers or only the ones assigned to it (E13).

// links are the linked HostZit servers.
func (s *Server) links(ctx context.Context) []*store.HostZitLink {
	l, err := s.store.HostZitLinks(ctx)
	if err != nil {
		s.log.Error("the HostZit links cannot be read", "err", err)
		return nil
	}
	return l
}

// linked reports whether at least one HostZit is linked.
func (s *Server) linked(ctx context.Context) bool { return len(s.links(ctx)) > 0 }

// switchURL is the HostZit the header's product switcher points at: the
// link that serves this customer, or the first link for staff.
func (s *Server) switchURL(ctx context.Context, customerID string) string {
	for _, l := range s.links(ctx) {
		if customerID == "" || s.store.LinkServes(ctx, l, customerID) {
			return l.URL
		}
	}
	return ""
}

// errNoZone: HostZit does not host the zone (the records are set elsewhere).
var errNoZone = errors.New("the zone is not in HostZit's DNS")

// hostzitCall sends one API call to the HostZit of a link. The
// certificate must be trusted the usual way or match the pin of the
// pairing; only an administrator who says so explicitly gets a link
// without any check.
func (s *Server) hostzitCall(ctx context.Context, l *store.HostZitLink, method, path string, body any) (int, []byte, error) {
	if l == nil || l.URL == "" {
		return 0, nil, nil
	}
	// A link saved before the address had to be https (validLinkURL)
	// never sends its token in plain text; the page says so (E-R5).
	if !linkHTTPS(l.URL) {
		return 0, nil, fmt.Errorf("the address of the link %s is not https; the token is not sent", l.URL)
	}
	tok, err := s.store.OpenSecret("hostzit.token", l.Token)
	if err != nil {
		return 0, nil, err
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(l.URL, "/")+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.linkClient(l).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		s.log.Warn("HostZit answered with a redirect, which a link does not follow", "hostzit", l.URL, "status", resp.StatusCode, "location", resp.Header.Get("Location"))
	}
	s.linkRedirects.note(l.ID, resp.StatusCode, resp.Header.Get("Location"), s.now())
	s.store.TouchHostZitLink(ctx, l.ID)
	return resp.StatusCode, b, nil
}

// linkClient is the HTTP client for one link. It follows no redirect: the
// token goes only to the address of the link, never to wherever an answer
// points (a HostZit, or whoever answers in its name, could otherwise send
// it on to plain http or to a service on this machine); a 3xx is an answer
// like any other refusal. The transport is kept per link, with an idle
// timeout, instead of a new one per call whose connections stay open.
func (s *Server) linkClient(l *store.HostZitLink) *http.Client {
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: s.linkTransports.get(l),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// linkTransports keeps one transport per link. A link whose address or
// certificate settings change gets a new one, and the old one closes its
// idle connections.
type linkTransports struct {
	mu sync.Mutex
	m  map[int64]linkTransport
}

type linkTransport struct {
	key string
	t   *http.Transport
}

func (lt *linkTransports) get(l *store.HostZitLink) *http.Transport {
	key := fmt.Sprintf("%s|%s|%t", l.URL, l.Pin, l.Insecure)
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if lt.m == nil {
		lt.m = map[int64]linkTransport{}
	}
	if cur, ok := lt.m[l.ID]; ok {
		if cur.key == key {
			return cur.t
		}
		cur.t.CloseIdleConnections()
	}
	t := &http.Transport{
		Proxy:               nil, // the link goes straight to its HostZit
		TLSClientConfig:     linkTLS(l),
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
	lt.m[l.ID] = linkTransport{key: key, t: t}
	return t
}

// drop forgets the transport of a link that is gone.
func (lt *linkTransports) drop(id int64) {
	lt.mu.Lock()
	defer lt.mu.Unlock()
	if cur, ok := lt.m[id]; ok {
		cur.t.CloseIdleConnections()
		delete(lt.m, id)
	}
}

// linkTLS is how EmailZit checks the certificate of a HostZit: the usual
// way, or against the public key the pairing code carried (a HostZit with
// a self-signed certificate), or — only when the administrator allows it
// — not at all.
func linkTLS(l *store.HostZitLink) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if l.Pin == "" {
		// #nosec G402 -- only when the administrator allows a self-signed HostZit without a pin
		cfg.InsecureSkipVerify = l.Insecure
		return cfg
	}
	want, err := base64.StdEncoding.DecodeString(l.Pin)
	if err != nil || len(want) != sha256.Size {
		// #nosec G402 -- a broken pin falls back to the administrator's choice
		cfg.InsecureSkipVerify = l.Insecure
		return cfg
	}
	// The pin replaces the chain check (the certificate is usually
	// self-signed), so the name is not checked either: the pin is the
	// stronger statement, and it is checked on resumed sessions too.
	cfg.InsecureSkipVerify = true // #nosec G402 -- VerifyConnection checks the pinned key below
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("HostZit sent no certificate")
		}
		sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
		if subtle.ConstantTimeCompare(sum[:], want) != 1 {
			return errors.New("the certificate of HostZit does not match the key of the pairing")
		}
		return nil
	}
	return cfg
}

// hzRecord is a record in HostZit's API.
type hzRecord struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	TTL     int    `json:"ttl"`
	Content string `json:"content"`
}

// publishDNS writes the mail records of a domain into the DNS of the
// HostZit that hosts the zone for the domain's customer (E10: every link
// is asked, and a link that does not serve the customer is skipped). With
// remove the records EmailZit owns are removed from every such link.
func (s *Server) publishDNS(ctx context.Context, domainID string, remove bool, d *store.Domain) {
	links := s.links(ctx)
	if len(links) == 0 {
		return
	}
	var err error
	if d == nil {
		if d, err = s.store.DomainByID(ctx, store.Staff, domainID); err != nil {
			return
		}
	}
	path := "/api/v1/dns/zones/" + url.PathEscape(d.Name) + "/owned/emailzit"
	if remove {
		for _, l := range links {
			if !s.store.LinkServes(ctx, l, d.CustomerID) {
				continue
			}
			if st, _, err := s.hostzitCall(ctx, l, http.MethodDelete, path, nil); err != nil || (st >= 300 && st != 404) {
				s.log.Warn("removing the mail records from HostZit", "hostzit", l.URL, "domain", d.Name, "status", st, "err", err)
			}
		}
		return
	}
	m := s.MailConfig(ctx)
	k, _ := s.store.DKIM(ctx, d.ID)
	var recs []hzRecord
	all := mailRecords(d, m, k)
	if c, err := s.store.CustomerByID(ctx, d.CustomerID); err == nil {
		all = withOutboundSPF(all, c.OutboundIP)
	}
	for _, r := range all {
		// The proof record of the domain goes along: a HostZit that really
		// holds the delegated zone makes it public in seconds, and the
		// check then verifies the domain in the PUBLIC DNS.
		name := strings.TrimSuffix(strings.TrimSuffix(r.Name, d.Name), ".")
		if name == "" {
			name = "@"
		}
		recs = append(recs, hzRecord{Name: name, Type: r.Type, TTL: 3600, Content: strings.TrimSuffix(r.Value, ".")})
	}
	note, managed, asked := errNoZone.Error(), false, false
	for _, l := range links {
		if l.Token == "" || !s.store.LinkServes(ctx, l, d.CustomerID) {
			continue
		}
		asked = true
		st, body, old, err := s.putOwnedRecords(ctx, l, path, d.CustomerID, recs)
		switch {
		case err != nil || st == 0:
			// A HostZit that cannot be reached must not keep the records
			// of the other links out of their DNS: the next link is asked,
			// and the note of a link that did not answer only stays while
			// no link took the records (HostZit's lab retest, 2026-11-15).
			note = unreachableNote
			if err != nil {
				note = noteWith(unreachableNote, err.Error())
			}
			continue
		case st == http.StatusNotFound:
			continue // that HostZit does not host the zone: ask the next one
		case st == http.StatusConflict:
			managed, note = true, noteWith(conflictNote, conflictNames(body, apiMessage(body)))
		case st >= 300:
			note = noteWith(refusedNote, fmt.Sprintf("(%d) %s", st, apiMessage(body)))
			continue
		case old:
			managed, note = true, oldHostZitNote
		default:
			managed, note = true, ""
		}
		break
	}
	if !asked {
		note = errNoZone.Error()
	}
	_ = s.store.SetDomainDNS(ctx, d.ID, managed, note)
	if !managed || (d.Verified && d.DKIMPublished) {
		return
	}
	// The records are in HostZit's DNS now, which is NOT a proof of the
	// domain: every hosting account may create a zone for any name, and a
	// zone that is not delegated does nothing in the public DNS. So the
	// verification and the signing follow the public DNS, asked right
	// away because the name servers of the zone answer at once.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s.verifyInDNS(ctx, d)
	s.checkDKIM(ctx, d)
}

// The notes of a domain that another server wrote: every one of them is a
// sentence of the console, so it is shown in the language of the user, and
// what HostZit said (record names, its message) follows the sentence as
// data (noteWith). Before, the message was glued to the sentence, which
// left the whole note in English (HostZit's proposal of 2026-11-16).
const (
	unreachableNote = "HostZit is not reachable."
	conflictNote    = "HostZit kept some own records of the customer with the same names:"
	refusedNote     = "HostZit refused the records:"
)

// conflictNames lists the records HostZit kept, from the list it sends with
// a 409 (record_conflict). Its message is used when there is no list.
func conflictNames(b []byte, fallback string) string {
	var e struct {
		Error struct {
			Conflicts []json.RawMessage `json:"conflicts"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &e) != nil {
		return fallback
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range e.Error.Conflicts {
		var rec struct {
			Name string `json:"name"`
			Type string `json:"type"`
		}
		var name string
		if json.Unmarshal(c, &rec) == nil && rec.Name != "" {
			name = strings.TrimSpace(rec.Name + " " + rec.Type)
		} else if json.Unmarshal(c, &name) != nil {
			name = ""
		}
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if len(out) == 8 { // a long list is cut: the note is one line
			out = append(out, "…")
			break
		}
		out = append(out, name)
	}
	if len(out) == 0 {
		return fallback
	}
	return strings.Join(out, ", ")
}

// oldHostZitNote is shown for a HostZit that does not know the name
// _emailzit yet (before HostZit 0.10.1): its mail records are written
// without the proof record, so the domain keeps working and only its
// verification waits for the record set by hand.
const oldHostZitNote = "This HostZit is older than 0.10.1 and refuses the record _emailzit, so the mail records were written without it. Update that HostZit, or set that record at the DNS provider of the domain: a domain is verified only from the public DNS."

// putOwnedRecords writes the records EmailZit owns into the zone of one
// link. A HostZit before 0.10.1 does not know the name _emailzit and
// refuses the whole set because of it (400), which would leave the domain
// without MX, SPF, DKIM and DMARC after an upgrade of EmailZit alone; then
// the records are written once more without the proof record and old says
// so (HostZit's question 1 of 2026-11-15).
func (s *Server) putOwnedRecords(ctx context.Context, l *store.HostZitLink, path, customerID string, recs []hzRecord) (int, []byte, bool, error) {
	body := func(list []hzRecord) map[string]any {
		return map[string]any{"customer_id": customerID, "records": list}
	}
	st, resp, err := s.hostzitCall(ctx, l, http.MethodPut, path, body(recs))
	if err != nil || st != http.StatusBadRequest {
		return st, resp, false, err
	}
	plain := withoutProof(recs)
	if len(plain) == 0 || len(plain) == len(recs) {
		// nothing to write without the proof record, or it was not in the
		// set at all: that 400 is about something else
		return st, resp, false, nil
	}
	s.log.Warn("HostZit refuses the record _emailzit: the mail records are written without it",
		"hostzit", l.URL, "message", apiMessage(resp))
	st, resp, err = s.hostzitCall(ctx, l, http.MethodPut, path, body(plain))
	return st, resp, err == nil && st < 300, err
}

// withoutProof is the records without the _emailzit record of the domain
// (the name itself, or the name inside a zone above it).
func withoutProof(recs []hzRecord) []hzRecord {
	out := make([]hzRecord, 0, len(recs))
	for _, r := range recs {
		if r.Name == "_emailzit" || strings.HasPrefix(r.Name, "_emailzit.") {
			continue
		}
		out = append(out, r)
	}
	return out
}

func apiMessage(b []byte) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &e) == nil && e.Error.Message != "" {
		return e.Error.Message
	}
	if len(b) > 200 {
		b = b[:200]
	}
	return string(b)
}

// publishAllDNS writes the records of every domain (host name changed, a
// link saved).
func (s *Server) publishAllDNS(ctx context.Context) {
	if !s.linked(ctx) {
		return
	}
	doms, err := s.store.Domains(ctx, store.Staff, "")
	if err != nil {
		return
	}
	for _, d := range doms {
		s.publishDNS(ctx, d.ID, false, d)
	}
}

// linkView is one link on the HostZit page, with its relay login.
type linkView struct {
	L         *store.HostZitLink
	Customers []*store.Customer    // the customers of an assigned link
	Assigned  map[string]bool      // their IDs, for the list of customers
	Proofs    []proofView          // the website domains its relay asked about
	PlainHTTP bool                 // the address is http: no call is made
	Redirect  *linkRedirect        // the last answer was a redirect
	Signin    *store.HostZitSignin // what its HostZit said about Sign in with HostZit
}

// proofView is one website domain of a link that has no mail on this
// server, with the record that proves the domain. The record is shown so
// an administrator can read it out to a customer whose DNS is not on
// HostZit, and so a refused website is easy to explain (HostZit's question
// 2 of 2026-11-15).
type proofView struct {
	Domain string
	Name   string
	Value  string
	State  string    // ok, waiting, missing
	When   time.Time // proven at, or last looked up
}

// relayProofs are the website domains one link asked about.
func (s *Server) relayProofs(ctx context.Context, linkID int64) []proofView {
	list, err := s.store.RelayDomainsOfLink(ctx, linkID, 50)
	if err != nil {
		s.log.Error("the proofs of the relay domains cannot be read", "err", err)
		return nil
	}
	now := s.now()
	out := make([]proofView, 0, len(list))
	for _, p := range list {
		v := proofView{Domain: p.Domain, Name: relayProofRecord(p.Domain),
			Value: relayProofPrefix + p.Token, State: "missing", When: p.CheckedAt}
		switch {
		case !p.ProvenAt.IsZero() && now.Sub(p.ProvenAt) < relayProofLife:
			v.State, v.When = "ok", p.ProvenAt
		case now.Sub(p.FirstSeen) < relayProofGrace:
			v.State = "waiting"
		}
		out = append(out, v)
	}
	return out
}

type hostzitData struct {
	Links     []linkView
	All       []*store.Customer // every customer, to assign
	Code      string            // a fresh pairing code, shown once
	CodeFor   string            // the link it pairs again ("" = a new link)
	RelayHost string
	RelayPort int
}

// hostzitPage is what the HostZit page shows (the pairing code is added
// by the handler that made it).
func (s *Server) hostzitPage(ctx context.Context) *hostzitData {
	d := &hostzitData{RelayPort: submit.RelayPort, RelayHost: s.MailConfig(ctx).Hostname}
	signins, _ := s.store.HostZitSignins(ctx)
	for _, l := range s.links(ctx) {
		v := linkView{L: l, Assigned: map[string]bool{}, Proofs: s.relayProofs(ctx, l.ID),
			PlainHTTP: !linkHTTPS(l.URL), Redirect: s.linkRedirects.get(l.ID)}
		v.Signin = signins[l.ID]
		if v.Signin != nil && v.Signin.OK && !signinCertChecked(l) {
			// the stored answer is older than the switch to an unchecked
			// certificate: the button is gone already, the page says why
			v.Signin = &store.HostZitSignin{LinkID: l.ID, Note: signinNoteInsecure, CheckedAt: v.Signin.CheckedAt}
		}
		s.refreshSigninSoon(ctx, l, v.Signin)
		if ids, err := s.store.LinkCustomerIDs(ctx, l.ID); err == nil {
			for _, id := range ids {
				v.Assigned[id] = true
				if c, err := s.store.CustomerByID(ctx, id); err == nil {
					v.Customers = append(v.Customers, c)
				}
			}
		}
		d.Links = append(d.Links, v)
	}
	if list, err := s.store.Customers(ctx, store.CustomerFilter{Limit: 500}); err == nil {
		d.All = list
	}
	return d
}

func (s *Server) handleHostZit(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "hostzit", &Page{Title: "HostZit", Nav: "settings", Data: s.hostzitPage(r.Context())})
}

// handleHostZitSave adds or changes a link by hand (URL and token typed
// in). A link made with a pairing code keeps what the pairing settled.
func (s *Server) handleHostZitSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// The first link of a server serves all customers: that is the usual
	// case, both products for the same customers. A further link starts
	// with nobody until the administrator chooses its customers, so a
	// client's own HostZit never sees everyone by accident (E13).
	l := &store.HostZitLink{ScopeAll: !s.linked(ctx)}
	if id, _ := strconv.ParseInt(r.FormValue("link"), 10, 64); id > 0 {
		old, err := s.store.HostZitLinkByID(ctx, id)
		if err != nil {
			s.notFound(w, r)
			return
		}
		l = old
	}
	u, err := validLinkURL(strings.TrimSpace(r.FormValue("url")))
	if err != nil {
		s.redirectErr(w, r, "/settings/hostzit", err.Error())
		return
	}
	// A new link by hand never lands on a link that exists: saving it
	// would replace that link's token, pin and addresses and leave its
	// paired token without a link.
	if other, err := s.store.HostZitLinkByURL(ctx, u); err == nil && other.ID != l.ID {
		s.redirectErr(w, r, "/settings/hostzit", "This HostZit is already linked; change that link instead.")
		return
	}
	t := strings.TrimSpace(r.FormValue("token"))
	if t != "" && (!strings.HasPrefix(t, "hzt_") || len(t) > 200 || strings.ContainsAny(t, " \r\n")) {
		s.redirectErr(w, r, "/settings/hostzit", "A HostZit API token starts with hzt_")
		return
	}
	// Another address is another server: nothing of the old one goes
	// there. Its token (ours and HostZit's own), relay login, pin and
	// the proofs of its website domains end, so the new server never gets
	// the old one's token sent to it and never sends with its proofs.
	// Without a new token the link is saved without one: it then writes
	// no DNS and vouches for no website until the token is typed in.
	if l.ID != 0 && u != l.URL {
		if l.TokenID != "" {
			_ = s.store.DeleteAPIToken(ctx, l.TokenID)
		}
		_ = s.store.DeleteRelayLoginsOfLink(ctx, l.ID)
		_ = s.store.DeleteRelayDomainProofsOfLink(ctx, l.ID)
		l.TokenID, l.Addresses, l.Pin, l.ServerName, l.Token = "", nil, "", "", ""
	}
	l.URL, l.Insecure = u, r.FormValue("insecure") == "1"
	if t != "" {
		l.Token = s.store.SealSecret("hostzit.token", t)
	}
	if err := s.store.SaveHostZitLink(ctx, l); err != nil {
		s.redirectErr(w, r, "/settings/hostzit", storeErr(err))
		return
	}
	s.ForgetHostedDomains()
	s.audit(r, "settings.hostzit", "settings", "HostZit link %q (self-signed allowed %v)", l.URL, l.Insecure)
	go s.publishAllDNS(context.WithoutCancel(ctx))
	s.redirect(w, r, "/settings/hostzit", "Saved. The DNS records of all domains are being written into HostZit's DNS.")
}

// handleHostZitScope sets whether a link serves all customers or only the
// ones chosen (E13).
func (s *Server) handleHostZitScope(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.FormValue("link"), 10, 64)
	l, err := s.store.HostZitLinkByID(r.Context(), id)
	if err != nil {
		s.notFound(w, r)
		return
	}
	all := r.FormValue("scope") != "assigned"
	var list []string
	if !all {
		_ = r.ParseForm()
		list = r.Form["customer"]
	}
	if err := s.store.SetLinkScope(r.Context(), l.ID, all, list); err != nil {
		s.redirectErr(w, r, "/settings/hostzit", storeErr(err))
		return
	}
	s.ForgetHostedDomains()
	if all {
		s.audit(r, "hostzit.scope", "settings", "%s serves all customers", l.URL)
	} else {
		s.audit(r, "hostzit.scope", "settings", "%s serves %d assigned customers", l.URL, len(list))
	}
	s.redirect(w, r, "/settings/hostzit", "Saved.")
}

// apiWebUIDs stores the user IDs of a customer's hosting accounts (HostZit
// calls it when accounts are created, suspended or removed).
//
// The user IDs only mean something on this machine: they are the hosting
// accounts whose websites hand their mail to emailzit-sendmail through the
// submit socket. So only a HostZit on the same server may set them
// (INTEGRATION.md point 6); a HostZit on another server could otherwise
// claim the IDs of the local accounts for its own customer and send their
// websites' mail under that customer (review of 2026-12-24, E-R4).
func (s *Server) apiWebUIDs(w http.ResponseWriter, r *http.Request) {
	if !s.sameMachine(r) {
		s.log.Warn("web-uids refused: the call does not come from this server", "ip", clientIP(r))
		apiError(w, http.StatusForbidden, "forbidden", "hosting user IDs are taken only from a HostZit on this server", "")
		return
	}
	c := s.apiLoadCustomer(w, r)
	if c == nil {
		return
	}
	var in struct {
		UIDs []int `json:"uids"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if err := s.store.SetWebUIDs(r.Context(), c.ID, in.UIDs); err != nil {
		storeAPIError(w, err)
		return
	}
	s.apiAudit(r, "customer.web-uids", "customer:"+c.ID, "hosting user IDs %v", in.UIDs)
	writeJSON(w, http.StatusOK, map[string]any{"customer_id": c.ID, "uids": in.UIDs})
}

// handleWebSend blocks or allows mail from a hosting account (a hacked
// website sending spam is blocked automatically).
func (s *Server) handleWebSend(w http.ResponseWriter, r *http.Request) {
	c := s.loadCustomer(w, r)
	if c == nil {
		return
	}
	uid, err := strconv.Atoi(r.FormValue("uid"))
	blocked := r.FormValue("blocked") == "1"
	back := "/customers/" + c.ID
	if err != nil || s.store.SetWebSendBlocked(r.Context(), store.Scope{CustomerID: c.ID}, uid, blocked) != nil {
		s.redirectErr(w, r, back, "Unknown hosting account.")
		return
	}
	if blocked {
		s.audit(r, "web.send.block", fmt.Sprintf("webuid:%d", uid), "mail from the hosting account blocked (customer %s)", c.Name)
		s.redirect(w, r, back, "Mail from the hosting account is blocked.")
		return
	}
	s.audit(r, "web.send.unblock", fmt.Sprintf("webuid:%d", uid), "mail from the hosting account allowed again (customer %s)", c.Name)
	s.redirect(w, r, back, "Mail from the hosting account is allowed again.")
}

// ---- "does HostZit host this domain?" (the relay asks for every message)

// HostedLife is how long an answer of HostZit about a domain is used
// before it is asked again.
const HostedLife = 10 * time.Minute

// hostedCache remembers HostZit's answers about domains, per link.
type hostedCache struct {
	mu sync.Mutex
	m  map[string]hostedAnswer
}

type hostedAnswer struct {
	customer string
	ok       bool
	until    time.Time
}

// HostedDomain tells whether the HostZit of a link hosts the domain for
// one of its customers, and which customer that is here (empty when the
// customer is not in EmailZit). A Waiting other than NotWaiting means
// nothing is decided yet — the caller lets the sender try again later and
// tells it what is being waited for.
//
// The relay asks with the link of the login the message came in on (E8),
// so a HostZit only ever vouches for its own websites. HostZit answers
// GET /api/v1/domains/{domain} with the domain's customer (customer_id,
// or customer.id) and its state; 404 means it does not host the domain.
// The answer is remembered for HostedLife, in both directions.
func (s *Server) HostedDomain(ctx context.Context, linkID int64, domain string) (string, bool, submit.Waiting) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	l, err := s.store.HostZitLinkByID(ctx, linkID)
	if domain == "" || err != nil || l.Token == "" {
		return "", false, submit.NotWaiting
	}
	key := strconv.FormatInt(linkID, 10) + "|" + domain
	now := s.now()
	s.hosted.mu.Lock()
	a, found := s.hosted.m[key]
	s.hosted.mu.Unlock()
	if found && now.Before(a.until) {
		return a.customer, a.ok, submit.NotWaiting
	}
	st, body, err := s.hostzitCall(ctx, l, http.MethodGet, "/api/v1/domains/"+url.PathEscape(domain), nil)
	switch {
	case err != nil || st == 0:
		s.log.Warn("HostZit cannot be asked about a domain", "hostzit", l.URL, "domain", domain, "err", err)
		return "", false, submit.WaitingForHostZit
	case st == http.StatusNotFound:
		a = hostedAnswer{until: now.Add(HostedLife)}
	case st >= 300:
		s.log.Warn("HostZit refused the question about a domain", "hostzit", l.URL, "domain", domain, "status", st, "message", apiMessage(body))
		return "", false, submit.WaitingForHostZit
	default:
		var in struct {
			CustomerID string `json:"customer_id"`
			Customer   struct {
				ID string `json:"id"`
			} `json:"customer"`
			Status    string `json:"status"`
			Suspended bool   `json:"suspended"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			s.log.Warn("HostZit's answer about a domain is not understood", "domain", domain, "err", err)
			return "", false, submit.WaitingForHostZit
		}
		hzCust := in.CustomerID
		if hzCust == "" {
			hzCust = in.Customer.ID
		}
		// kept for good: a link that serves only its own customers may not
		// later bring this UUID as a new customer of its own (E-R9)
		if hzCust != "" {
			if err := s.store.NoteNamedCustomer(ctx, l.ID, hzCust); err != nil {
				s.log.Warn("the customer a HostZit named is not recorded", "hostzit", l.URL, "err", err)
			}
		}
		live := !in.Suspended && (in.Status == "" || in.Status == "active")
		// the customer counts only when it is the same customer here (P1)
		// and when this link may serve it (E13)
		cust := hzCust
		if cust != "" {
			if _, err := s.store.CustomerByID(ctx, cust); err != nil || !s.store.LinkServes(ctx, l, cust) {
				cust = ""
			}
		}
		if live {
			// HostZit's word about the CUSTOMER is not a proof of the
			// DOMAIN: every hosting account may create a site or a zone
			// for any name, and naming a customer this EmailZit knows
			// does not change that (review of 2026-12-24, E-R1).
			if owner, err := s.store.DomainCustomer(ctx, domain); err == nil {
				// A verified, enabled mail domain of this server (the
				// relay asks for it to learn whether this HostZit holds
				// it): it counts only for that very customer.
				if cust != owner {
					live = false
				}
			} else if _, err := s.store.DomainByName(ctx, store.Staff, domain); err == nil {
				// A mail domain of this server that may not send (not
				// verified, switched off, or its customer is not active):
				// its records are ours, so nothing is published into that
				// zone and the mail is refused.
				s.log.Warn("the relay of a HostZit asks for a mail domain here that may not send", "hostzit", l.URL, "domain", domain)
				live = false
			} else if cust == "" || !s.RelayAssigned(ctx, l.ID, cust) {
				// A domain without mail here: the public DNS of the domain
				// has to show that this HostZit holds it. Only a customer
				// an administrator assigned to a link that serves only its
				// own customers is taken on that HostZit's word: the
				// assignment is the administrator's own (same rule as for
				// the mail domains of the relay).
				proven, wait := s.relayProven(ctx, l, domain, hzCust)
				if wait != submit.NotWaiting {
					return "", false, wait
				}
				live = proven
			}
		}
		if !live {
			cust = ""
		}
		a = hostedAnswer{customer: cust, ok: live, until: now.Add(HostedLife)}
	}
	s.hosted.mu.Lock()
	if s.hosted.m == nil {
		s.hosted.m = map[string]hostedAnswer{}
	}
	if len(s.hosted.m) > 5000 {
		s.hosted.m = map[string]hostedAnswer{} // a flood of unknown domains
	}
	s.hosted.m[key] = a
	s.hosted.mu.Unlock()
	return a.customer, a.ok, submit.NotWaiting
}

// RelayCustomer tells the relay whether the customer of a mail domain may
// send over the login of this link: an assigned link only ever carries the
// mail of its own customers (E13).
func (s *Server) RelayCustomer(ctx context.Context, linkID int64, customerID string) bool {
	l, err := s.store.HostZitLinkByID(ctx, linkID)
	if err != nil {
		return false
	}
	return s.store.LinkServes(ctx, l, customerID)
}

// ForgetHostedDomains drops what HostZit said about domains (a link
// changed).
func (s *Server) ForgetHostedDomains() {
	s.hosted.mu.Lock()
	s.hosted.m = nil
	s.hosted.mu.Unlock()
}

// HostZitAddresses are the addresses of every linked HostZit, for the
// allow-list of the relay port.
func (s *Server) HostZitAddresses(ctx context.Context) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range s.links(ctx) {
		for _, a := range l.Addresses {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// sameMachine reports whether a call comes from this server itself: over
// loopback, or from the very address it came in on (a program on this
// machine that calls the public name or address of the server). A packet
// from another machine cannot carry one of our own addresses through a TCP
// handshake, and the panel has no proxy in front of its API, so the direct
// peer is the caller. The interfaces of the machine are asked as well, when
// the service may (a call to one address of the server from another one).
//
// Behind 1:1 NAT the public address is on no interface of the machine: a
// HostZit on this server that calls the public name comes back through
// the router's hairpin with the PUBLIC address as its source. So the
// server's own public addresses count too - the same ones ACME checks the
// names against (publicAddrsAll) and the addresses the mail host name
// resolves to, which is this server by definition. A HostZit on another
// machine still has an address of its own and stays refused.
func (s *Server) sameMachine(r *http.Request) bool {
	peer, ok := netacl.AddrOf(r.RemoteAddr)
	if !ok {
		return false
	}
	if peer.IsLoopback() {
		return true
	}
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if local, ok := netacl.AddrOf(a.String()); ok && local == peer {
			return true
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == peer {
				return true
			}
		}
	}
	return slices.Contains(s.ownPublicAddrs(r.Context()), peer)
}

// ownPublicAddrs are the public addresses of this server: those of its
// interfaces and those its mail host name resolves to (1:1 NAT).
func (s *Server) ownPublicAddrs(ctx context.Context) []netip.Addr {
	mine := publicAddrsAll()
	if s.acme.Mine != nil {
		mine = s.acme.Mine()
	}
	host := strings.ToLower(s.MailConfig(ctx).Hostname)
	if host == "" {
		return mine
	}
	lookup := s.acme.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, n string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", n)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if ips, err := lookup(ctx, host); err == nil {
		for _, ip := range ips {
			if ip = ip.Unmap(); ip.IsGlobalUnicast() && !ip.IsPrivate() {
				mine = append(mine, ip)
			}
		}
	}
	return mine
}

// linkHTTPS tells whether a link's address is https (the only kind the
// token is sent to).
func linkHTTPS(u string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://")
}

// linkRedirects remembers, per link, the redirect its HostZit answered the
// last call with. A link follows no redirect (the token goes only to the
// link's own address), so such a call simply fails; without a line on the
// page the administrator would only see mail and DNS quietly not working.
// Any answer that is not a redirect clears it.
type linkRedirects struct {
	mu sync.Mutex
	m  map[int64]linkRedirect
}

// linkRedirect is one redirect a HostZit answered with.
type linkRedirect struct {
	Status   int
	Location string
	At       time.Time
}

func (lr *linkRedirects) note(id int64, status int, location string, now time.Time) {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	if status < 300 || status >= 400 {
		delete(lr.m, id)
		return
	}
	if lr.m == nil {
		lr.m = map[int64]linkRedirect{}
	}
	if len(location) > 200 {
		location = location[:200]
	}
	lr.m[id] = linkRedirect{Status: status, Location: location, At: now}
}

func (lr *linkRedirects) get(id int64) *linkRedirect {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	if r, ok := lr.m[id]; ok {
		return &r
	}
	return nil
}
