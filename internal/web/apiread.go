package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// What a central console (FullZit) reads over the API: the domains of a
// customer with what the public DNS says about them, and the mailboxes and
// aliases of a domain. All of it is reading - nothing here changes
// anything, and no password, no hash, no app password and no second
// factor secret is ever part of an answer.

// dnsWord translates a saved check into the word the API answers with.
// "different" becomes "wrong": a record is there but says something else.
func dnsWord(s string) string {
	switch s {
	case CheckOK:
		return "ok"
	case CheckMissing:
		return "missing"
	case CheckDifferent:
		return "wrong"
	default:
		return "unknown" // not checked yet
	}
}

type apiDomain struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Unicode    string            `json:"unicode_name"`
	Verified   bool              `json:"verified"`
	Disabled   bool              `json:"disabled"`
	DNS        map[string]string `json:"dns"`
	DNSChecked *time.Time        `json:"dns_checked_at"`
	// DNSError is empty when the last round could ask the DNS; otherwise
	// "resolver", "timeout" or "refused", and the states above are those of
	// the last round that worked. So "missing" always means missing.
	DNSError  string `json:"dns_error,omitempty"`
	Selector  string `json:"dkim_selector"`
	Mailboxes int    `json:"mailboxes_count"`
	Aliases   int    `json:"aliases_count"`
}

// apiCustomerDomains lists the mail domains of one customer.
func (s *Server) apiCustomerDomains(w http.ResponseWriter, r *http.Request) {
	c := s.apiLoadCustomer(w, r)
	if c == nil {
		return
	}
	list, err := s.store.Domains(r.Context(), store.Staff, c.ID)
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	out := []apiDomain{}
	for _, d := range list {
		item := apiDomain{ID: d.ID, Name: d.Name, Unicode: d.Unicode(), Verified: d.Verified, Disabled: d.Disabled,
			Mailboxes: d.Mailboxes, Aliases: d.Aliases}
		if k, err := s.store.DKIM(r.Context(), d.ID); err == nil {
			item.Selector = k.Selector
		}
		st, err := s.store.DomainDNSStateOf(r.Context(), d.ID)
		if err != nil {
			s.apiInternal(w, r, err)
			return
		}
		item.DNS = map[string]string{"mx": dnsWord(st.MX), "spf": dnsWord(st.SPF), "dkim": dnsWord(st.DKIM),
			"dmarc": dnsWord(st.DMARC), "mta_sts": dnsWord(st.MTASTS), "tlsrpt": dnsWord(st.TLSRPT)}
		if !st.CheckedAt.IsZero() {
			t := st.CheckedAt.UTC()
			item.DNSChecked = &t
		}
		item.DNSError = st.Error
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// apiLoadDomain finds the domain of {id} and refuses it when the token may
// not see its customer. A link that serves only its own customers is told
// nothing about the others: their domains answer as if they did not exist.
func (s *Server) apiLoadDomain(w http.ResponseWriter, r *http.Request) *store.Domain {
	d, err := s.store.DomainByID(r.Context(), store.Staff, strings.ToLower(r.PathValue("id")))
	if err != nil || !s.apiServes(r, d.CustomerID) {
		apiError(w, http.StatusNotFound, "domain_not_found", "no such domain", "")
		return nil
	}
	return d
}

// apiPageLimit reads ?limit= (default 100, at most 500).
func apiPageLimit(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	switch {
	case n <= 0:
		return 100
	case n > 500:
		return 500
	}
	return n
}

type apiMailbox struct {
	ID        string     `json:"id"`
	Address   string     `json:"address"`
	Name      string     `json:"name"`
	Package   string     `json:"package,omitempty"`
	Quota     int64      `json:"quota_bytes"`
	Used      int64      `json:"used_bytes"`
	Status    string     `json:"status"`
	Forward   []string   `json:"forward_to"`
	LastLogin *time.Time `json:"last_login_at"`
}

// apiDomainMailboxes lists the mailboxes of a domain, in cursor pages.
// quota_bytes 0 means the mailbox has no limit of its own.
func (s *Server) apiDomainMailboxes(w http.ResponseWriter, r *http.Request) {
	d := s.apiLoadDomain(w, r)
	if d == nil {
		return
	}
	limit := apiPageLimit(r)
	list, err := s.store.Mailboxes(r.Context(), store.Staff, store.MailboxFilter{DomainID: d.ID, Limit: limit,
		After: r.URL.Query().Get("cursor")})
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	// Forwarding is an alias whose address is the mailbox's own address,
	// so the aliases of the domain are read once and looked up here.
	fwd := map[string][]string{}
	if al, err := s.store.Aliases(r.Context(), store.Staff, "", d.ID); err == nil {
		for _, a := range al {
			fwd[a.Address] = a.Destinations
		}
	}
	out := []apiMailbox{}
	for _, m := range list {
		item := apiMailbox{ID: m.ID, Address: m.Address, Name: m.DisplayName, Package: m.PackageName,
			Quota: int64(m.QuotaMB) << 20, Used: m.UsedBytes, Status: "active", Forward: []string{}}
		if m.Disabled {
			item.Status = "disabled"
		}
		if f, ok := fwd[m.Address]; ok {
			item.Forward = f
		}
		if m.LastLoginAt != nil {
			t := m.LastLoginAt.UTC()
			item.LastLogin = &t
		}
		out = append(out, item)
	}
	res := map[string]any{"items": out}
	if len(out) == limit {
		res["next_cursor"] = out[len(out)-1].Address
	}
	writeJSON(w, http.StatusOK, res)
}

type apiAlias struct {
	ID           string   `json:"id"`
	Address      string   `json:"address"`
	Destinations []string `json:"destinations"`
	SendAs       bool     `json:"send_as"`
}

// apiDomainAliases lists the aliases and forwarders of a domain, in cursor
// pages.
func (s *Server) apiDomainAliases(w http.ResponseWriter, r *http.Request) {
	d := s.apiLoadDomain(w, r)
	if d == nil {
		return
	}
	limit := apiPageLimit(r)
	list, err := s.store.AliasesPage(r.Context(), store.Staff, d.ID, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		s.apiInternal(w, r, err)
		return
	}
	out := []apiAlias{}
	for _, a := range list {
		dest := a.Destinations
		if dest == nil {
			dest = []string{}
		}
		out = append(out, apiAlias{ID: a.ID, Address: a.Address, Destinations: dest, SendAs: a.SendAs})
	}
	res := map[string]any{"items": out}
	if len(out) == limit {
		res["next_cursor"] = out[len(out)-1].Address
	}
	writeJSON(w, http.StatusOK, res)
}
