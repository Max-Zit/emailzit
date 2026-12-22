package web

import (
	"net/http"

	"github.com/max-zit/emailzit/internal/netacl"
	"github.com/max-zit/emailzit/internal/store"
)

type apiTokensData struct {
	List   []*store.APIToken
	Scopes []string
	// Ticked are the permissions a new token gets by default. The ones
	// that CHANGE mailboxes are not among them: a write has to be chosen
	// on purpose, so an update never hands anybody a token that can
	// switch mailboxes off.
	Ticked   map[string]bool
	NewToken string
	NewName  string
	// TwoAdmins: the server has the two active administrators that an
	// approval needs. Without them the approval setting cannot be ticked,
	// because every write of such a token would wait for ever.
	TwoAdmins bool
}

func (s *Server) handleAPITokens(w http.ResponseWriter, r *http.Request) {
	s.showAPITokens(w, r, &apiTokensData{}, "")
}

func (s *Server) showAPITokens(w http.ResponseWriter, r *http.Request, d *apiTokensData, errMsg string) {
	var err error
	if d.List, err = s.store.APITokens(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Scopes = store.Scopes
	d.Ticked = map[string]bool{store.ScopeRead: true, store.ScopeCustomersRead: true,
		store.ScopeCustomersWrite: true, store.ScopeUsage: true, store.ScopeSSO: true}
	if n, err := s.store.ActiveAdmins(r.Context()); err == nil {
		d.TwoAdmins = n >= 2
	}
	p := &Page{Title: "REST API", Nav: "settings", Data: d}
	status := http.StatusOK
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "apitokens", p)
}

func (s *Server) handleAPITokenCreate(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	n := store.NewAPIToken{Name: r.FormValue("name"), Scopes: r.Form["scope"], IPs: netacl.Split(r.FormValue("ips")),
		Days: formInt(r, "days"), By: userFrom(r).Username,
		Approvals:                  r.FormValue("approvals") == "1",
		ApprovalsExceptContainment: r.FormValue("approvals_except_containment") == "1"}
	if n.Approvals {
		// Four eyes needs two administrators who can sign in; without them
		// nobody could ever approve and every write of this token would
		// hang. Say so instead of making such a token.
		if a, err := s.store.ActiveAdmins(r.Context()); err != nil || a < 2 {
			s.showAPITokens(w, r, &apiTokensData{},
				"Approval for API changes needs at least two active administrators on this server.")
			return
		}
	}
	tok, t, err := s.store.CreateAPITokenFull(r.Context(), n)
	if err != nil {
		s.showAPITokens(w, r, &apiTokensData{}, err.Error())
		return
	}
	s.audit(r, "api.token.create", "token:"+t.ID, "%s with %v (approval %v, containment exempt %v)",
		t.Name, t.Scopes, t.Approvals, t.ApprovalsExceptContainment)
	s.showAPITokens(w, r, &apiTokensData{NewToken: tok, NewName: t.Name}, "")
}

func (s *Server) handleAPITokenDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteAPIToken(r.Context(), r.PathValue("id")); err != nil {
		s.redirectErr(w, r, "/settings/api", mailErr(err))
		return
	}
	s.audit(r, "api.token.delete", "token:"+r.PathValue("id"), "revoked")
	s.redirect(w, r, "/settings/api", "Token revoked.")
}
