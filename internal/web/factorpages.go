package web

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/webauthn"
)

// Managing the second factors of one's own account: the list, adding an
// authenticator app or a security key, renaming and removing. The panel
// user's page (/account) and the mail user's page (/mail) use the same
// handlers; the owner comes from the request (0.19, finding N8).
//
// Every change asks for the password AND for a factor the account already
// has - a code of one of its apps, or a touch of one of its keys. An open
// session alone is not enough: whoever took one over would otherwise add a
// factor of their own and keep the account for good. Only the very first
// factor is made without that proof, right after the password at the first
// sign-in (there is nothing to prove with yet).

// pending secrets and challenges live in short-lived signed cookies, so a
// restart of the server only means starting the step again.
const (
	factorAppCookie = "ezfactorapp"
	// The challenge of a NEW key and the challenge that proves a change
	// with a key the account already has live in COOKIES OF THEIR OWN. An
	// account whose only factor is a key needs both at the same time to add
	// a second key - two touches, the old key proving and the new one
	// registering - and one cookie for both would wipe the other.
	factorRegCookie       = "ezfactorreg" // "create|<challenge>"
	factorChallengeCookie = "ezfactorch"  // "get|<challenge>"
	factorStepLife        = 10 * time.Minute
)

// owner is whose factors a request is about.
type owner struct {
	Kind  string // store.OwnerUser or store.OwnerMailbox
	ID    string
	Label string // username or mail address: the name in the authenticator app
	Back  string // the page to go back to
	Audit string // the object of an audit line
	By    string // who did it, for the audit
}

// ownerOf reads the owner out of the request: a mail user's session makes
// it the mailbox, a panel session the user.
func (s *Server) ownerOf(r *http.Request) *owner {
	if m := mailboxFrom(r); m != nil {
		return &owner{Kind: store.OwnerMailbox, ID: m.ID, Label: m.Address, Back: "/mail",
			Audit: "mailbox:" + m.Address, By: m.Address}
	}
	if u := userFrom(r); u != nil {
		return &owner{Kind: store.OwnerUser, ID: userOwnerID(u), Label: u.Username, Back: "/account",
			Audit: "user:" + u.Username, By: u.Username}
	}
	return nil
}

// checkOwnerPassword verifies the account's own password.
func (s *Server) checkOwnerPassword(r *http.Request, o *owner, password string) bool {
	if password == "" {
		return false
	}
	var err error
	if o.Kind == store.OwnerMailbox {
		_, err = s.store.CheckMailboxPassword(r.Context(), o.Label, password)
	} else {
		_, err = s.store.CheckPassword(r.Context(), o.Label, password)
	}
	return err == nil
}

// guardKey is what the brute-force guard counts the account under.
func (o *owner) guardKey() string {
	if o.Kind == store.OwnerMailbox {
		return "mail:" + o.Label
	}
	return o.Label
}

// errFactorProof is what the person reads when the proof was not good.
const errFactorProof = "The password or the code is wrong. Both are needed to change the second factors."

// provenByExistingFactor checks the password and a factor the account
// already has. The try is counted before anything is compared.
func (s *Server) provenByExistingFactor(w http.ResponseWriter, r *http.Request, o *owner) bool {
	if !s.guard.attempt(r.Context(), clientIP(r), o.guardKey(), "second-factor change") {
		s.factorError(w, r, o, http.StatusTooManyRequests, "Too many failed attempts. Try again later.")
		return false
	}
	if !s.checkOwnerPassword(r, o, r.FormValue("password")) {
		s.factorError(w, r, o, http.StatusBadRequest, errFactorProof)
		return false
	}
	if !s.sessionAlive(r) {
		s.factorError(w, r, o, http.StatusUnauthorized, "Your sign-in ended in the meantime. Sign in again.")
		return false
	}
	code := strings.TrimSpace(r.FormValue("code"))
	if _, ok := s.checkAppCode(r.Context(), o.Kind, o.ID, code); ok {
		s.guard.success(clientIP(r), o.guardKey())
		return true
	}
	// An account whose only factor is a key proves it with the key itself.
	if raw := r.FormValue("assertion"); raw != "" {
		if f, err := s.assertRegisteredKey(r, o, raw); err == nil {
			// The challenge is spent: it must not prove a second change.
			s.clearFactorCookie(w, r, factorChallengeCookie)
			s.guard.success(clientIP(r), o.guardKey())
			s.log.Info("a security key proved a change of the second factors", "owner", o.Audit, "key", f.Name)
			return true
		}
	}
	s.factorError(w, r, o, http.StatusBadRequest, errFactorProof)
	return false
}

// sessionAlive reports whether the session this request came with is still
// there. The request may have been on its way while somebody signed the
// session out or changed the password, and a factor must not be added by a
// session that no longer exists.
func (s *Server) sessionAlive(r *http.Request) bool {
	if x := mailSessionFrom(r); x != nil {
		return s.store.MailSessionAlive(r.Context(), x.Hash)
	}
	if x := sessionFrom(r); x != nil {
		return s.store.SessionAlive(r.Context(), x.Hash)
	}
	return false
}

// factorError shows the message on the page the owner came from.
func (s *Server) factorError(w http.ResponseWriter, r *http.Request, o *owner, status int, msg string) {
	if o.Kind == store.OwnerMailbox {
		s.showMailHome(w, r, status, &mailHomeData{}, msg)
		return
	}
	s.showAccount(w, r, status, &accountData{}, msg)
}

// ---- authenticator apps

// handleFactorAppStart makes a secret for a new app and shows its QR code.
// The secret waits in a signed cookie until the code confirms it, so an app
// that is set up but never confirmed leaves nothing behind.
func (s *Server) handleFactorAppStart(w http.ResponseWriter, r *http.Request) {
	o := s.ownerOf(r)
	if o == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if acting(r) {
		s.factorError(w, r, o, http.StatusForbidden, actingRefused)
		return
	}
	n, err := s.store.CountFactors(r.Context(), o.Kind, o.ID, store.FactorTOTP)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n >= store.MaxTOTPFactors {
		// Spelled out, like every other limit in the panel: the message is
		// translated as it stands, so a verb for the number would reach the
		// person unfilled (TestTheTextOfTheAppLimit keeps it in step with
		// store.MaxTOTPFactors).
		s.factorError(w, r, o, http.StatusBadRequest, "An account can have at most five authenticator apps. Remove one first.")
		return
	}
	secret := auth.NewTOTPSecret()
	s.setFactorCookie(w, r, factorAppCookie, secret)
	d := &factorSetupData{Secret: secret, Name: suggestFactorName(r.Context(), s, o)}
	d.QR, _ = auth.QRFor(auth.TOTPURI(secret, o.Label))
	s.showFactorSetup(w, r, o, d)
}

// factorSetupData is the page that shows the QR code and the key as text.
type factorSetupData struct {
	Secret string
	QR     *auth.QR
	Name   string
}

// suggestFactorName offers a name that is not taken yet ("Phone", "Phone
// 2" …), so the person does not have to think of one.
func suggestFactorName(ctx context.Context, s *Server, o *owner) string {
	list, err := s.store.Factors(ctx, o.Kind, o.ID)
	if err != nil {
		return "Phone"
	}
	taken := map[string]bool{}
	for _, f := range list {
		taken[strings.ToLower(f.Name)] = true
	}
	for i := 1; i <= store.MaxTOTPFactors+1; i++ {
		name := "Phone"
		if i > 1 {
			name = "Phone " + strconv.Itoa(i)
		}
		if !taken[strings.ToLower(name)] {
			return name
		}
	}
	return ""
}

// handleFactorAppAdd confirms the new app with a code it produced and with
// the proof the account already has.
func (s *Server) handleFactorAppAdd(w http.ResponseWriter, r *http.Request) {
	o := s.ownerOf(r)
	if o == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if acting(r) {
		s.factorError(w, r, o, http.StatusForbidden, actingRefused)
		return
	}
	secret, ok := s.factorCookie(r, factorAppCookie)
	if !ok {
		s.factorError(w, r, o, http.StatusBadRequest, "The set-up took too long. Start again.")
		return
	}
	if !s.provenByExistingFactor(w, r, o) {
		return
	}
	step, good := auth.TOTPVerify(secret, r.FormValue("new_code"), s.now(), 0)
	if !good {
		d := &factorSetupData{Secret: secret, Name: strings.TrimSpace(r.FormValue("name"))}
		d.QR, _ = auth.QRFor(auth.TOTPURI(secret, o.Label))
		s.showFactorSetupErr(w, r, o, d, "The code of the new app is wrong. Check that the time of the phone is correct and try again.")
		return
	}
	f, err := s.store.AddTOTPFactor(r.Context(), o.Kind, o.ID, r.FormValue("name"), secret, step)
	if err != nil {
		s.factorError(w, r, o, http.StatusBadRequest, s.factorErrText(err))
		return
	}
	s.clearFactorCookie(w, r, factorAppCookie)
	s.factorChanged(r, o, f, true)
	s.redirect(w, r, o.Back, "The authenticator app was added.")
}

// ---- security keys and passkeys

// handleFactorKeyStart answers the browser with a challenge for
// navigator.credentials.create.
func (s *Server) handleFactorKeyStart(w http.ResponseWriter, r *http.Request) {
	o := s.ownerOf(r)
	if o == nil {
		apiError(w, http.StatusUnauthorized, "no_session", "sign in again", "")
		return
	}
	rpID, _, ok := s.webauthnParty(r)
	if !ok {
		apiError(w, http.StatusBadRequest, "no_host_name",
			"a security key needs an address with a host name, not a bare IP address", "")
		return
	}
	list, err := s.store.Factors(r.Context(), o.Kind, o.ID)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "error", "could not read the second factors", "")
		return
	}
	keys := 0
	var exclude []string
	for _, f := range list {
		if f.Kind == store.FactorKey {
			keys++
			exclude = append(exclude, webauthn.B64.EncodeToString(f.CredID))
		}
	}
	if keys >= store.MaxKeyFactors {
		apiError(w, http.StatusBadRequest, "too_many", "the limit of security keys is reached", "")
		return
	}
	ch := auth.RandomToken(24)
	s.setFactorCookie(w, r, factorRegCookie, "create|"+ch)
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge":  webauthn.B64.EncodeToString([]byte(ch)),
		"rp_id":      rpID,
		"user_id":    webauthn.B64.EncodeToString([]byte(o.Kind + ":" + o.ID)),
		"user_name":  o.Label,
		"algorithms": webauthn.Algorithms,
		"exclude":    exclude,
	})
}

// handleFactorKeyAdd verifies the new credential and stores it.
func (s *Server) handleFactorKeyAdd(w http.ResponseWriter, r *http.Request) {
	o := s.ownerOf(r)
	if o == nil {
		apiError(w, http.StatusUnauthorized, "no_session", "sign in again", "")
		return
	}
	if acting(r) {
		apiError(w, http.StatusForbidden, "acting", actingRefused, "")
		return
	}
	var in struct {
		Name      string                `json:"name"`
		Password  string                `json:"password"`
		Code      string                `json:"code"`
		Assertion string                `json:"assertion"`
		Reg       webauthn.Registration `json:"registration"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if !s.provenByJSON(w, r, o, in.Password, in.Code, in.Assertion) {
		return
	}
	rpID, origins, ok := s.webauthnParty(r)
	if !ok {
		apiError(w, http.StatusBadRequest, "no_host_name", "a security key needs an address with a host name", "")
		return
	}
	ch, ok := s.factorChallenge(r, factorRegCookie, "create")
	if !ok {
		apiError(w, http.StatusBadRequest, "expired", "the set-up took too long; start again", "")
		return
	}
	cred, err := webauthn.VerifyRegistration(in.Reg, ch, rpID, origins)
	if err != nil {
		s.log.Warn("a security key was refused", "owner", o.Audit, "err", err)
		apiError(w, http.StatusBadRequest, "key_refused", "the key could not be registered: "+err.Error(), "")
		return
	}
	f, err := s.store.AddKeyFactor(r.Context(), o.Kind, o.ID, in.Name, cred.ID, cred.PublicKey, cred.Alg, int64(cred.SignCount))
	if err != nil {
		apiError(w, http.StatusBadRequest, "key_refused", s.factorErrText(err), "")
		return
	}
	s.clearFactorCookie(w, r, factorRegCookie)
	s.clearFactorCookie(w, r, factorChallengeCookie)
	s.factorChanged(r, o, f, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": f.Name})
}

// provenByJSON is provenByExistingFactor for the calls the browser makes
// with JSON instead of a form.
func (s *Server) provenByJSON(w http.ResponseWriter, r *http.Request, o *owner, password, code, assertion string) bool {
	if !s.guard.attempt(r.Context(), clientIP(r), o.guardKey(), "second-factor change") {
		apiError(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts; try again later", "")
		return false
	}
	if !s.checkOwnerPassword(r, o, password) {
		apiError(w, http.StatusForbidden, "wrong_proof", errFactorProof, "")
		return false
	}
	if !s.sessionAlive(r) {
		apiError(w, http.StatusUnauthorized, "no_session", "your sign-in ended in the meantime; sign in again", "")
		return false
	}
	if _, ok := s.checkAppCode(r.Context(), o.Kind, o.ID, strings.TrimSpace(code)); ok {
		s.guard.success(clientIP(r), o.guardKey())
		return true
	}
	if assertion != "" {
		if _, err := s.assertRegisteredKey(r, o, assertion); err == nil {
			s.guard.success(clientIP(r), o.guardKey())
			return true
		}
	}
	apiError(w, http.StatusForbidden, "wrong_proof", errFactorProof, "")
	return false
}

// assertRegisteredKey checks a signature of one of the account's own keys
// (used as the proof for a change, and by the sign-in).
func (s *Server) assertRegisteredKey(r *http.Request, o *owner, raw string) (*store.Factor, error) {
	var as webauthn.Assertion
	if err := json.Unmarshal([]byte(raw), &as); err != nil {
		return nil, errors.New("unreadable answer of the key")
	}
	return s.assertKey(r, o, as, "get")
}

// assertKey verifies an assertion against the key it names and records its
// counter. The challenge comes out of the signed cookie of the step.
func (s *Server) assertKey(r *http.Request, o *owner, as webauthn.Assertion, purpose string) (*store.Factor, error) {
	rpID, origins, ok := s.webauthnParty(r)
	if !ok {
		return nil, errors.New("a security key needs an address with a host name")
	}
	ch, ok := s.factorChallenge(r, factorChallengeCookie, purpose)
	if !ok {
		return nil, errors.New("the step took too long; start again")
	}
	id, err := webauthn.B64.DecodeString(as.ID)
	if err != nil {
		return nil, errors.New("unreadable credential id")
	}
	f, err := s.store.FactorByCredID(r.Context(), id)
	if err != nil {
		return nil, errors.New("this key is not registered")
	}
	if o != nil && (f.OwnerKind != o.Kind || f.OwnerID != o.ID) {
		return nil, errors.New("this key belongs to another account")
	}
	// sign_count is a bigint in the table but only ever holds the uint32
	// the key sent. A value outside that range could only come from a
	// damaged row; the high end refuses every further signature, which is
	// the safe direction.
	var sign uint32
	switch {
	case f.SignCount >= math.MaxUint32:
		sign = math.MaxUint32
	case f.SignCount > 0:
		sign = uint32(f.SignCount)
	}
	count, err := webauthn.VerifyAssertion(as, webauthn.Credential{ID: f.CredID, PublicKey: f.PublicKey,
		Alg: f.Alg, SignCount: sign}, ch, rpID, origins)
	if err != nil {
		return nil, err
	}
	if err := s.store.UseFactorKey(r.Context(), f.ID, int64(count)); err != nil {
		return nil, err
	}
	return f, nil
}

// ---- rename and remove

func (s *Server) handleFactorRename(w http.ResponseWriter, r *http.Request) {
	o := s.ownerOf(r)
	if o == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if acting(r) {
		s.factorError(w, r, o, http.StatusForbidden, actingRefused)
		return
	}
	// Renaming changes no access, so it does not need the full proof.
	if err := s.store.RenameFactor(r.Context(), o.Kind, o.ID, factorID(r), r.FormValue("name")); err != nil {
		s.factorError(w, r, o, http.StatusBadRequest, s.factorErrText(err))
		return
	}
	s.auditAs(r, o.By, "2fa.rename", o.Audit, "a second factor was renamed to %q", strings.TrimSpace(r.FormValue("name")))
	s.redirect(w, r, o.Back, "Renamed.")
}

func (s *Server) handleFactorDelete(w http.ResponseWriter, r *http.Request) {
	o := s.ownerOf(r)
	if o == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if acting(r) {
		s.factorError(w, r, o, http.StatusForbidden, actingRefused)
		return
	}
	list, err := s.store.Factors(r.Context(), o.Kind, o.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var gone *store.Factor
	for _, f := range list {
		if f.ID == factorID(r) {
			gone = f
		}
	}
	if gone == nil {
		s.factorError(w, r, o, http.StatusNotFound, "Not found.")
		return
	}
	if !s.provenByExistingFactor(w, r, o) {
		return
	}
	if err := s.store.DeleteFactor(r.Context(), o.Kind, o.ID, gone.ID); err != nil {
		s.factorError(w, r, o, http.StatusBadRequest, s.factorErrText(err))
		return
	}
	s.factorChanged(r, o, gone, false)
	s.redirect(w, r, o.Back, "The second factor was removed.")
}

// factorChanged writes the audit line and tells the account itself by mail,
// so a factor added behind somebody's back does not stay quiet.
func (s *Server) factorChanged(r *http.Request, o *owner, f *store.Factor, added bool) {
	word := "added"
	if !added {
		word = "removed"
	}
	s.auditAs(r, o.By, "2fa."+word, o.Audit, "%s %q was %s", factorKindWord(f.Kind), f.Name, word)
	s.noticeOwner(r, o, factorNoticeSubject(added), factorNoticeBody(factorKindWord(f.Kind), f.Name, added))
}

// noticeOwner sends the account a short mail about the change. A mail user
// gets it in their own mailbox through the helper; a panel user gets it at
// the address of their login where there is one.
func (s *Server) noticeOwner(r *http.Request, o *owner, subject, body string) {
	ctx := r.Context()
	if o.Kind == store.OwnerMailbox {
		if s.Mail == nil {
			return
		}
		if err := s.Mail.Notice(ctx, o.Label, subject, body); err != nil {
			s.log.Warn("notice about a second factor", "mailbox", o.Label, "err", err)
		}
		return
	}
	u := userFrom(r)
	if u == nil {
		return
	}
	// A customer's login belongs to a customer with an address; a staff
	// login has none of its own, so the administrators hear about it
	// instead - somewhere it has to show besides the audit log.
	to := ""
	if u.CustomerID != "" {
		if cst, err := s.store.CustomerByID(ctx, u.CustomerID); err == nil {
			to = cst.Email
		}
	}
	if to == "" {
		s.notifyAdmins(ctx, "factor-change", subject+" ("+u.Username+")", body)
		return
	}
	if s.SystemMail == nil {
		return
	}
	if err := s.SystemMail(ctx, "", []string{to}, "EmailZit: "+subject, body); err != nil {
		s.log.Warn("notice about a second factor", "user", u.Username, "err", err)
	}
}

// ---- the signed cookies of a step

func (s *Server) setFactorCookie(w http.ResponseWriter, r *http.Request, base, value string) {
	v := strconv.FormatInt(s.now().Add(factorStepLife).Unix(), 10) + "|" + value
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: flowCookieName(r, base), Value: url.QueryEscape(v + "|" + stateMAC("factor|"+v)),
		Path: "/", MaxAge: int(factorStepLife.Seconds()), HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearFactorCookie(w http.ResponseWriter, r *http.Request, base string) {
	// #nosec G124 -- same as above
	http.SetCookie(w, &http.Cookie{Name: flowCookieName(r, base), Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

// factorCookie reads back what setFactorCookie stored, if the signature and
// the time still hold.
func (s *Server) factorCookie(r *http.Request, base string) (string, bool) {
	c, err := r.Cookie(flowCookieName(r, base))
	if err != nil {
		return "", false
	}
	raw, err := url.QueryUnescape(c.Value)
	if err != nil {
		return "", false
	}
	i := strings.LastIndexByte(raw, '|')
	if i < 0 || !hmac.Equal([]byte(raw[i+1:]), []byte(stateMAC("factor|"+raw[:i]))) {
		return "", false
	}
	body := raw[:i]
	j := strings.IndexByte(body, '|')
	if j < 0 {
		return "", false
	}
	until, err := strconv.ParseInt(body[:j], 10, 64)
	if err != nil || s.now().Unix() > until {
		return "", false
	}
	return body[j+1:], true
}

// factorChallenge reads the challenge of a step out of its own cookie and
// insists that the cookie was written for this purpose.
func (s *Server) factorChallenge(r *http.Request, base, purpose string) ([]byte, bool) {
	v, ok := s.factorCookie(r, base)
	if !ok {
		return nil, false
	}
	p, ch, found := strings.Cut(v, "|")
	if !found || p != purpose || ch == "" {
		return nil, false
	}
	return []byte(ch), true
}

// showFactorSetup shows the QR code and the key as text, on the page of
// the account it belongs to.
func (s *Server) showFactorSetup(w http.ResponseWriter, r *http.Request, o *owner, d *factorSetupData) {
	s.showFactorSetupErr(w, r, o, d, "")
}

func (s *Server) showFactorSetupErr(w http.ResponseWriter, r *http.Request, o *owner, d *factorSetupData, errMsg string) {
	if o.Kind == store.OwnerMailbox {
		s.showMailHome(w, r, statusOf(errMsg), &mailHomeData{Setup: d}, errMsg)
		return
	}
	s.showAccount(w, r, statusOf(errMsg), &accountData{Setup: d}, errMsg)
}

// statusOf is 200 for a page without a message, 400 with one.
func statusOf(errMsg string) int {
	if errMsg == "" {
		return http.StatusOK
	}
	return http.StatusBadRequest
}

// fillFactors puts the list of second factors into a page's data. Both
// pages call it, so the list looks the same in the panel and in the mail
// user's pages.
func (s *Server) fillFactors(r *http.Request, o *owner) (list []factorView, apps, keys int, keysOK bool) {
	if o == nil {
		return nil, 0, 0, false
	}
	fs, err := s.store.Factors(r.Context(), o.Kind, o.ID)
	if err != nil {
		s.log.Error("reading the second factors", "owner", o.Audit, "err", err)
		return nil, 0, 0, false
	}
	for _, x := range fs {
		if x.Kind == store.FactorKey {
			keys++
		} else {
			apps++
		}
	}
	_, _, keysOK = s.webauthnParty(r)
	return viewFactors(fs), apps, keys, keysOK
}

// ---- signing in with a security key
//
// The password was already right at this point (the session waits in the
// MFA stage), so the key stands in for the code. The challenge is bound to
// this step by the same signed cookie as everywhere else, and the counter
// of the key is written, so a cloned key is caught.

// mfaOwner is the account waiting for its second factor, panel or mail.
func (s *Server) mfaOwner(r *http.Request) (*owner, func(w http.ResponseWriter, how string) bool) {
	if strings.HasPrefix(r.URL.Path, "/mail/") {
		x, m := s.pendingMailbox(r, store.StageMFA)
		if m == nil {
			return nil, nil
		}
		return &owner{Kind: store.OwnerMailbox, ID: m.ID, Label: m.Address, Back: "/mail",
				Audit: "mailbox:" + m.Address, By: m.Address},
			func(w http.ResponseWriter, how string) bool { return s.finishMailLogin(w, r, x, m, how) }
	}
	x, u := s.mfaUser(r)
	if u == nil {
		return nil, nil
	}
	return &owner{Kind: store.OwnerUser, ID: userOwnerID(u), Label: u.Username, Back: "/account",
			Audit: "user:" + u.Username, By: u.Username},
		func(w http.ResponseWriter, how string) bool { return s.finishLogin(w, r, x, u, how) }
}

// handleLoginKeyStart gives the browser a challenge for
// navigator.credentials.get, with the keys of this account to choose from.
func (s *Server) handleLoginKeyStart(w http.ResponseWriter, r *http.Request) {
	o, _ := s.mfaOwner(r)
	if o == nil {
		apiError(w, http.StatusUnauthorized, "no_session", "sign in again", "")
		return
	}
	rpID, _, ok := s.webauthnParty(r)
	if !ok {
		apiError(w, http.StatusBadRequest, "no_host_name", "a security key needs an address with a host name", "")
		return
	}
	list, err := s.store.Factors(r.Context(), o.Kind, o.ID)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "error", "could not read the second factors", "")
		return
	}
	var allow []string
	for _, f := range list {
		if f.Kind == store.FactorKey {
			allow = append(allow, webauthn.B64.EncodeToString(f.CredID))
		}
	}
	if len(allow) == 0 {
		apiError(w, http.StatusBadRequest, "no_key", "this account has no security key", "")
		return
	}
	ch := auth.RandomToken(24)
	s.setFactorCookie(w, r, factorChallengeCookie, "get|"+ch)
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge": webauthn.B64.EncodeToString([]byte(ch)),
		"rp_id":     rpID,
		"allow":     allow,
	})
}

// endPendingLogin throws away the half-finished sign-in (the session that
// waits for its second factor) and its cookie, the way the code page does
// when the guard closes.
func (s *Server) endPendingLogin(w http.ResponseWriter, r *http.Request, o *owner) {
	if o.Kind == store.OwnerMailbox {
		if x := mailSessionFrom(r); x != nil {
			_ = s.store.DeleteMailSession(r.Context(), x.Hash)
		}
		s.clearMailCookie(w, r)
		return
	}
	if x := sessionFrom(r); x != nil {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
	}
	s.clearSessionCookie(w, r)
}

// handleLoginKey finishes the sign-in with a key.
func (s *Server) handleLoginKey(w http.ResponseWriter, r *http.Request) {
	o, finish := s.mfaOwner(r)
	if o == nil {
		apiError(w, http.StatusUnauthorized, "no_session", "sign in again", "")
		return
	}
	var in struct {
		Next      string             `json:"next"`
		Assertion webauthn.Assertion `json:"assertion"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	// An answer to a challenge that is not open any more (the step timed
	// out, or the form was sent twice) is not a guess: it is refused
	// WITHOUT counting, or a double submit would spend the account's tries
	// (the HostZit routine's third point, 2026-12-28).
	if _, ok := s.factorChallenge(r, factorChallengeCookie, "get"); !ok {
		apiError(w, http.StatusBadRequest, "expired", "the step took too long; start again", "")
		return
	}
	// Counted before the signature is checked, like a code.
	if !s.guard.attempt(r.Context(), clientIP(r), o.guardKey(), "second factor") {
		// The code page ends the half-finished sign-in when the guard
		// closes; the key must not leave it open either.
		s.endPendingLogin(w, r, o)
		apiError(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts; sign in again", "")
		return
	}
	f, err := s.assertKey(r, o, in.Assertion, "get")
	if err != nil {
		s.auditAs(r, o.By, "login.failed", o.Audit, "a security key was refused: %s", err.Error())
		apiError(w, http.StatusForbidden, "key_refused", err.Error(), "")
		return
	}
	s.clearFactorCookie(w, r, factorChallengeCookie)
	if !finish(w, "security key "+f.Name) {
		apiError(w, http.StatusInternalServerError, "error", "the sign-in could not be finished", "")
		return
	}
	next := safeNext(in.Next)
	if o.Kind == store.OwnerMailbox {
		next = safeMailNext(in.Next)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "next": next})
}

// factorsCtx passes the page, the list and the base path ("/account" or
// "/mail") to the shared template of the second factors.
type factorsCtx struct {
	P       *Page
	Base    string
	List    []factorView
	Setup   *factorSetupData
	KeysOK  bool
	Apps    int
	Keys    int
	MaxApps int
	MaxKeys int
}

func init() {
	funcs["factorsBlock"] = func(p *Page, base string, list []factorView, setup *factorSetupData, keysOK bool, apps, keys int) factorsCtx {
		return factorsCtx{P: p, Base: base, List: list, Setup: setup, KeysOK: keysOK, Apps: apps, Keys: keys,
			MaxApps: store.MaxTOTPFactors, MaxKeys: store.MaxKeyFactors}
	}
}

// handleFactorKeyProveStart gives a challenge for proving a change with a
// key the account already has. It is its own step, because the challenge
// cookie carries what it is for: a challenge made for registering a new key
// cannot be used to sign with an old one.
func (s *Server) handleFactorKeyProveStart(w http.ResponseWriter, r *http.Request) {
	o := s.ownerOf(r)
	if o == nil {
		apiError(w, http.StatusUnauthorized, "no_session", "sign in again", "")
		return
	}
	rpID, _, ok := s.webauthnParty(r)
	if !ok {
		apiError(w, http.StatusBadRequest, "no_host_name", "a security key needs an address with a host name", "")
		return
	}
	list, err := s.store.Factors(r.Context(), o.Kind, o.ID)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "error", "could not read the second factors", "")
		return
	}
	var allow []string
	for _, f := range list {
		if f.Kind == store.FactorKey {
			allow = append(allow, webauthn.B64.EncodeToString(f.CredID))
		}
	}
	if len(allow) == 0 {
		apiError(w, http.StatusBadRequest, "no_key", "this account has no security key", "")
		return
	}
	ch := auth.RandomToken(24)
	s.setFactorCookie(w, r, factorChallengeCookie, "get|"+ch)
	writeJSON(w, http.StatusOK, map[string]any{
		"challenge": webauthn.B64.EncodeToString([]byte(ch)),
		"rp_id":     rpID,
		"allow":     allow,
	})
}
