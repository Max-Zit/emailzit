package web

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/max-zit/emailzit/internal/store"
)

// A name a customer parked without ever proving it blocks everybody else
// from adding it, the real owner included: the unique index on the name
// is what keeps it unambiguous for every view and map that looks a domain
// up, so two customers holding one name is not an option - mail reaching
// the wrong customer is far worse than the squatting (review of
// 2026-12-23). The way out is that an UNVERIFIED domain carries no mail
// and no sign-in at all, so a bare reservation can move to whoever proves
// control by a TXT record. A VERIFIED domain never moves this way, and
// neither does a parked one that already has mailboxes or aliases.

// handleDomainClaim starts a claim and shows the record to publish.
func (s *Server) handleDomainClaim(w http.ResponseWriter, r *http.Request) {
	sc := scopeOf(r)
	customerID := r.FormValue("customer")
	if sc.IsCustomer() {
		customerID = sc.CustomerID
	}
	name := strings.TrimSpace(r.FormValue("name"))
	c, err := s.store.ClaimDomain(r.Context(), customerID, name)
	if err != nil {
		s.redirectErr(w, r, "/domains", claimErr(err))
		return
	}
	s.auditFor(r, customerID, actorOf(r), "domain.claim", "domain:"+c.Name,
		"a claim to the parked name %s was started", c.Name)
	// The record itself is shown on the page, not in this message: a
	// message is carried in a cookie and cut at 300 characters, which
	// would cut the token in half.
	s.redirect(w, r, "/domains?claim="+c.Name+claimCustomer(r), "The claim is open: publish the record shown and press Prove it.")
}

// handleDomainTakeOver moves the name when the record is really published.
func (s *Server) handleDomainTakeOver(w http.ResponseWriter, r *http.Request) {
	sc := scopeOf(r)
	customerID := r.FormValue("customer")
	if sc.IsCustomer() {
		customerID = sc.CustomerID
	}
	name := strings.TrimSpace(r.FormValue("name"))
	// The same question the hourly check asks: the name servers of the
	// zone, so an answer remembered before the record existed cannot keep
	// saying "not found".
	txt, _ := s.lookupTXT(r.Context(), name, "_emailzit."+name)
	d, oldHolder, err := s.store.TakeOverDomain(r.Context(), customerID, name, func(token string) bool {
		for _, t := range txt {
			if strings.TrimSpace(t) == "emailzit-verify="+token {
				return true
			}
		}
		return false
	})
	if err != nil {
		s.redirectErr(w, r, "/domains", claimErr(err))
		return
	}
	s.auditFor(r, customerID, actorOf(r), "domain.takeover", "domain:"+d.Name,
		"the parked name %s was taken over with a TXT record (it was held by customer %s)", d.Name, oldHolder)
	s.auditFor(r, oldHolder, actorOf(r), "domain.taken", "domain:"+d.Name,
		"%s was taken over by the customer that proved control; it was never verified here", d.Name)
	s.notifyAdmins(r.Context(), "domain-taken", "A parked domain was taken over",
		"The name "+d.Name+" was added by one customer and never verified, and another customer has now proved control of it with a TXT record, "+
			"so it moved to them. It carried no mail: a domain that is not verified receives none. Nothing has to be done; this is a note so nobody is surprised.")
	s.republishVerified(r.Context(), d)
	s.redirect(w, r, "/domains/"+d.ID, "The domain is yours and verified.")
}

// claimErr says what went wrong in words a person can act on.
func claimErr(err error) string {
	switch {
	case errors.Is(err, store.ErrParked):
		return "The name is on this server but was never verified by whoever added it. Press Claim it to prove it is yours."
	case errors.Is(err, store.ErrClaimNotProven):
		return "The record of the claim is not in the DNS yet. DNS changes can take a while; try again later."
	case errors.Is(err, store.ErrConflict):
		return "This name cannot be taken over: it is verified, it already has mailboxes or aliases, or it is already this customer's. Ask your provider."
	case errors.Is(err, store.ErrLimit):
		return "The package has no room for another domain."
	}
	return mailErr(err)
}

// actorOf names who is doing something, for the audit log.
func actorOf(r *http.Request) string {
	if u := userFrom(r); u != nil {
		return u.Username
	}
	return "staff"
}

// claimCustomer keeps staff on the same customer when the page is opened
// again, so the claim they just made is the one shown.
func claimCustomer(r *http.Request) string {
	if c := r.FormValue("customer"); c != "" {
		return "&customer=" + url.QueryEscape(c)
	}
	return ""
}
