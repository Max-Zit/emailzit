package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/sieve"
	"github.com/max-zit/emailzit/internal/store"
)

// writeFixture makes a customer with a domain and two mailboxes, and a
// token that may manage mailboxes.
func writeFixture(t *testing.T, s *Server, st *store.Store, scopes ...string) (*store.Customer, *store.Domain, *store.Mailbox, string) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	p := &store.Package{Slug: "wr", Name: "WR", MaxDomains: 3, MaxMailboxes: 10, MaxAliases: 10, StorageMB: 1000,
		MailboxMB: 10, MaxMailboxMB: 50, SendPerHour: 10, SendPerDay: 50, CustomerPerHour: 20, RcptPerMsg: 10}
	must(st.SavePackage(ctx, p))
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Write C", PackageID: p.ID})
	must(err)
	d, err := st.CreateDomain(ctx, store.Staff, c.ID, "write.test", true)
	must(err)
	m, err := st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d.ID, LocalPart: "ana", Password: "a-long-password-1"})
	must(err)
	_, err = st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d.ID, LocalPart: "bob", Password: "a-long-password-1"})
	must(err)
	if len(scopes) == 0 {
		scopes = []string{store.ScopeMailboxesWrite, store.ScopeMailboxesOffboard, store.ScopeAuditRead}
	}
	tok, _, err := st.CreateAPIToken(ctx, "console-write", scopes, nil, 0, "admin")
	must(err)
	return c, d, m, tok
}

// key makes an Idempotency-Key header pair.
func key(k string) []string { return []string{"Idempotency-Key", k} }

// TestAPIWriteNeedsIdempotencyKey: every write refuses a call without the
// header instead of guessing which call is a retry. A retried create must
// never make a second mailbox.
func TestAPIWriteNeedsIdempotencyKey(t *testing.T) {
	s, st := testServer(t)
	h := s.Handler()
	_, d, m, tok := writeFixture(t, s, st)
	for _, w := range []struct{ method, path, body string }{
		{"POST", "/api/v1/domains/" + d.ID + "/mailboxes", `{"local_part":"nikola","send_link_to":"x@example.org"}`},
		{"POST", "/api/v1/mailboxes/" + m.ID + "/disable", `{}`},
		{"POST", "/api/v1/mailboxes/" + m.ID + "/sessions/revoke", `{}`},
		{"PUT", "/api/v1/mailboxes/" + m.ID + "/forward", `{"to":["x@example.org"]}`},
		{"PUT", "/api/v1/mailboxes/" + m.ID + "/auto_reply", `{"on":true,"body":"away"}`},
		{"POST", "/api/v1/mailboxes/" + m.ID + "/delegate", `{"to_mailbox":"bob@write.test"}`},
	} {
		code, body := call(t, h, w.method, w.path, tok, w.body)
		if code != http.StatusBadRequest {
			t.Errorf("%s %s without a key: %d, want 400", w.method, w.path, code)
		}
		if f := apiErrField(body); f != "Idempotency-Key" {
			t.Errorf("%s %s: the answer does not name the header: %v", w.method, w.path, body)
		}
	}
}

// TestAPIContainment: switching a mailbox off stops the sign-in and leaves
// the mail arriving; signing out ends the sessions and keeps the app
// passwords of mail programs; switching on again needs a person.
func TestAPIContainment(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	_, _, m, tok := writeFixture(t, s, st)
	count := func(q string, args ...any) int {
		var n int
		if err := st.Pool().QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// a session and an app password of a mail program
	if _, _, err := st.CreateMailSession(ctx, m.ID, store.StageFull, time.Hour, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateAppPassword(ctx, m.ID, "phone"); err != nil {
		t.Fatal(err)
	}
	code, body := call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/disable", tok, `{}`, key("d1")...)
	if code != http.StatusOK {
		t.Fatalf("disable: %d %v", code, body)
	}
	if body["status"] != "disabled" {
		t.Errorf("the answer does not say disabled: %v", body)
	}
	// no sign-in, but the mail still arrives
	if n := count(`SELECT count(*) FROM mda_logins WHERE username=$1`, m.Address); n != 0 {
		t.Error("a disabled mailbox can still sign in")
	}
	if n := count(`SELECT count(*) FROM mda_users WHERE username=$1`, m.Address); n != 1 {
		t.Error("a disabled mailbox no longer receives mail")
	}
	// the same key answers the same thing again and changes nothing
	code2, body2 := call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/disable", tok, `{}`, key("d1")...)
	if code2 != http.StatusOK || body2["status"] != "disabled" {
		t.Errorf("the repeated call: %d %v", code2, body2)
	}
	// signing out ends the sessions and keeps the app password
	if _, _, err := st.CreateMailSession(ctx, m.ID, store.StageFull, time.Hour, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/sessions/revoke", tok, `{}`, key("r1")...)
	if code != http.StatusOK {
		t.Fatalf("sessions/revoke: %d %v", code, body)
	}
	if n := count(`SELECT count(*) FROM mail_sessions WHERE mailbox_id=$1`, m.ID); n != 0 {
		t.Error("a session survived sessions/revoke")
	}
	if n := count(`SELECT count(*) FROM app_passwords WHERE mailbox_id=$1 AND kind<>'webmail'`, m.ID); n != 1 {
		t.Error("the app password of a mail program was deleted")
	}
	// switching on again: not on a token without the approval setting
	code, body = call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/enable", tok, `{}`, key("e1")...)
	if code != http.StatusConflict {
		t.Fatalf("enable on a token without approval: %d %v", code, body)
	}
	if apiErrCode(body) != "approval_required" {
		t.Errorf("the answer does not say why: %v", body)
	}
	// and the mailbox really stayed off
	if n := count(`SELECT count(*) FROM mailboxes WHERE id=$1 AND disabled`, m.ID); n != 1 {
		t.Error("the mailbox was switched on anyway")
	}
}

// TestAPIApprovalFlow: with the approval setting on, a write is stored
// instead of done, containment can be exempt, and switching on again is
// never exempt. The approval is run by the administrator in the panel.
func TestAPIApprovalFlow(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	_, _, m, _ := writeFixture(t, s, st)
	tok, _, err := st.CreateAPITokenFull(ctx, store.NewAPIToken{Name: "fullzit", By: "admin",
		Scopes:    []string{store.ScopeMailboxesWrite, store.ScopeMailboxesOffboard},
		Approvals: true, ApprovalsExceptContainment: true})
	if err != nil {
		t.Fatal(err)
	}
	// containment is exempt: it happens at once
	code, body := call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/disable", tok, `{}`, key("c1")...)
	if code != http.StatusOK || body["status"] != "disabled" {
		t.Fatalf("exempt containment: %d %v", code, body)
	}
	// switching on again waits, even on a token whose containment is exempt
	code, body = call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/enable", tok, `{}`, key("c2")...)
	if code != http.StatusAccepted {
		t.Fatalf("enable with approval: %d %v", code, body)
	}
	id, _ := body["approval_id"].(float64)
	if id == 0 || body["status"] != "pending" {
		t.Fatalf("the answer has no approval: %v", body)
	}
	var disabled bool
	if err := st.Pool().QueryRow(ctx, `SELECT disabled FROM mailboxes WHERE id=$1`, m.ID).Scan(&disabled); err != nil {
		t.Fatal(err)
	}
	if !disabled {
		t.Fatal("the mailbox was switched on before anybody approved")
	}
	// the token may ask what became of its own request
	code, body = call(t, h, "GET", fmt.Sprintf("/api/v1/approvals/%d", int64(id)), tok, "")
	if code != http.StatusOK || body["status"] != "pending" {
		t.Fatalf("the state of the approval: %d %v", code, body)
	}
	// another token sees nothing of it
	other, _, err := st.CreateAPIToken(ctx, "other", []string{store.ScopeMailboxesOffboard}, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, h, "GET", fmt.Sprintf("/api/v1/approvals/%d", int64(id)), other, ""); code != http.StatusNotFound {
		t.Errorf("another token sees the approval: %d", code)
	}
	// an administrator approves it: now the mailbox is on
	a, err := st.ApprovalByID(ctx, int64(id))
	if err != nil {
		t.Fatal(err)
	}
	if a.APITokenID == "" {
		t.Fatal("the approval does not belong to the token")
	}
	if err := s.runAPIApproval(ctx, a); err != nil {
		t.Fatalf("running the approved request: %v", err)
	}
	if err := st.Pool().QueryRow(ctx, `SELECT disabled FROM mailboxes WHERE id=$1`, m.ID).Scan(&disabled); err != nil {
		t.Fatal(err)
	}
	if disabled {
		t.Fatal("the approved request did not switch the mailbox on")
	}
	// a write that is not containment waits as well
	code, body = call(t, h, "PUT", "/api/v1/mailboxes/"+m.ID+"/forward", tok, `{"to":["x@example.org"]}`, key("c3")...)
	if code != http.StatusAccepted {
		t.Fatalf("forward with approval: %d %v", code, body)
	}
}

// TestTokenApprovalFlags: the containment exception means nothing without
// the approval itself, so the store never stores it on its own.
func TestTokenApprovalFlags(t *testing.T) {
	ctx := context.Background()
	_, st := testServer(t)
	_, a, err := st.CreateAPITokenFull(ctx, store.NewAPIToken{Name: "a", By: "admin",
		Scopes: []string{store.ScopeMailboxesOffboard}, ApprovalsExceptContainment: true})
	if err != nil {
		t.Fatal(err)
	}
	if a.Approvals || a.ApprovalsExceptContainment {
		t.Errorf("a token without approval carries the exception: %+v", a)
	}
	// and both are off unless they are asked for
	_, b, err := st.CreateAPIToken(ctx, "b", []string{store.ScopeMailboxesWrite}, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if b.Approvals || b.ApprovalsExceptContainment {
		t.Errorf("a new token waits for an approval by itself: %+v", b)
	}
}

// TestAPIMailboxCreateLink: a new mailbox gets no password anybody is
// told; the first one is set through a one-time link sent by mail.
func TestAPIMailboxCreateLink(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	_, d, _, tok := writeFixture(t, s, st)
	var sentTo, sentBody string
	s.SystemMail = func(ctx context.Context, domain string, to []string, subject, body string) error {
		sentTo, sentBody = strings.Join(to, ","), body
		return nil
	}
	// without an address there is no silent fall-back
	code, body := call(t, h, "POST", "/api/v1/domains/"+d.ID+"/mailboxes", tok, `{"local_part":"nikola"}`, key("m0")...)
	if code != http.StatusBadRequest {
		t.Fatalf("create without send_link_to: %d %v", code, body)
	}
	code, body = call(t, h, "POST", "/api/v1/domains/"+d.ID+"/mailboxes", tok,
		`{"local_part":"nikola","display_name":"Nikola","send_link_to":"nikola@example.org"}`, key("m1")...)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, body)
	}
	if body["sent_to"] != "nikola@example.org" || body["expires_at"] == nil {
		t.Errorf("the answer does not say where the link went: %v", body)
	}
	if sentTo != "nikola@example.org" {
		t.Errorf("the link went to %q", sentTo)
	}
	// the link is in the mail and nowhere in the answer
	i := strings.Index(sentBody, setPasswordPath+"?t=")
	if i < 0 {
		t.Fatalf("the mail carries no link: %q", sentBody)
	}
	secret := strings.Fields(sentBody[i+len(setPasswordPath)+3:])[0]
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), secret) {
		t.Error("the answer of the API carries the link")
	}
	// the mailbox exists and has a password nobody knows
	m, err := st.MailboxByAddress(ctx, "nikola@write.test")
	if err != nil {
		t.Fatal(err)
	}
	if !m.HasWebPass {
		t.Error("the new mailbox has no password at all")
	}
	// the link works once
	box, err := st.UsePasswordLink(ctx, secret, "a-brand-new-password-9")
	if err != nil {
		t.Fatalf("using the link: %v", err)
	}
	if box.ID != m.ID {
		t.Error("the link set the password of another mailbox")
	}
	if _, err := st.UsePasswordLink(ctx, secret, "another-password-9999"); err == nil {
		t.Error("the link worked a second time")
	}
	// and the new password really signs in
	if _, err := st.CheckMailboxPassword(ctx, "nikola@write.test", "a-brand-new-password-9"); err != nil {
		t.Errorf("the password set through the link does not work: %v", err)
	}
	// a second link within the hour is refused
	// and a second link within the hour is refused, so a stolen write
	// token cannot flood somebody else's address with link mails
	// a link may follow a USED one at once (a password that went to the
	// wrong address has to be replaced now, not in an hour)
	if _, _, err := st.CreatePasswordLink(ctx, m.ID, "nikola@example.org", "test"); err != nil {
		t.Errorf("a link after a used one: %v", err)
	}
	// but a second UNUSED one within the hour is refused
	if _, _, err := st.CreatePasswordLink(ctx, m.ID, "nikola@example.org", "test"); !errors.Is(err, store.ErrTooSoon) {
		t.Errorf("a second unused link within an hour: %v", err)
	}
}

// TestSetPasswordPage: the public page answers the same for an unknown, a
// used and a run-out link, and a weak password is refused.
func TestSetPasswordPage(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	_, _, m, _ := writeFixture(t, s, st)
	secret, _, err := st.CreatePasswordLink(ctx, m.ID, "ana@example.org", "test")
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) (int, string) {
		code, bodyText := getPage(t, h, path)
		return code, bodyText
	}
	// an unknown link
	if code, _ := get(setPasswordPath + "?t=ezp_nothing"); code != http.StatusNotFound {
		t.Errorf("an unknown link: %d", code)
	}
	// the real one shows the address
	code, text := get(setPasswordPath + "?t=" + secret)
	if code != http.StatusOK || !strings.Contains(text, m.Address) {
		t.Fatalf("the page of a good link: %d", code)
	}
	// a weak password is refused
	code, text = postPage(t, h, setPasswordPath, map[string]string{"t": secret, "password": "short", "password2": "short"})
	if code != http.StatusBadRequest {
		t.Errorf("a short password: %d", code)
	}
	if strings.Contains(text, "Your password is set") {
		t.Error("a short password was accepted")
	}
	// the right one works, once
	if code, _ := postPage(t, h, setPasswordPath, map[string]string{"t": secret, "password": "a-good-long-password-7", "password2": "a-good-long-password-7"}); code != http.StatusOK {
		t.Fatalf("setting the password: %d", code)
	}
	if code, _ := get(setPasswordPath + "?t=" + secret); code != http.StatusNotFound {
		t.Error("the used link still opens the page")
	}
	// and setting a password another way kills an open link
	secret2, _, err := st.CreatePasswordLink(ctx, m.ID, "ana@example.org", "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetMailboxPassword(ctx, store.Staff, m.ID, "set-by-staff-123456", false); err != nil {
		t.Fatal(err)
	}
	if code, _ := get(setPasswordPath + "?t=" + secret2); code != http.StatusNotFound {
		t.Error("a link survived a password set by staff")
	}
}

// TestAPIForwardAndDelegate: forwarding is an alias on the mailbox's own
// address, and a delegate must belong to the same customer.
func TestAPIForwardAndDelegate(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	_, _, m, tok := writeFixture(t, s, st)
	code, body := call(t, h, "PUT", "/api/v1/mailboxes/"+m.ID+"/forward", tok,
		`{"to":["elsewhere@example.org"],"keep_copy":true}`, key("f1")...)
	if code != http.StatusOK {
		t.Fatalf("forward: %d %v", code, body)
	}
	a, err := st.AliasByAddress(ctx, store.Staff, m.Address)
	if err != nil {
		t.Fatalf("the forwarding alias: %v", err)
	}
	if len(a.Destinations) != 2 || a.Destinations[1] != m.Address {
		t.Errorf("keep_copy does not list the mailbox itself: %v", a.Destinations)
	}
	// an empty list takes the forwarding away again
	if code, body := call(t, h, "PUT", "/api/v1/mailboxes/"+m.ID+"/forward", tok, `{"to":[]}`, key("f2")...); code != http.StatusOK {
		t.Fatalf("forward off: %d %v", code, body)
	}
	if _, err := st.AliasByAddress(ctx, store.Staff, m.Address); err == nil {
		t.Error("the forwarding alias stayed")
	}
	// a delegate of another customer is refused
	other, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "Other", PackageID: 0})
	if err == nil {
		d2, err := st.CreateDomain(ctx, store.Staff, other.ID, "other.test", true)
		if err == nil {
			if _, err := st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d2.ID, LocalPart: "x", Password: "a-long-password-1"}); err == nil {
				code, body := call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/delegate", tok,
					`{"to_mailbox":"x@other.test"}`, key("g1")...)
				if code == http.StatusOK {
					t.Errorf("a delegate of another customer was accepted: %v", body)
				}
			}
		}
	}
}

// TestAPIAuditList: the audit over the API, narrowed to one customer.
func TestAPIAuditList(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	c, _, m, tok := writeFixture(t, s, st)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.AuditFor(ctx, c.ID, "api:console-write", "127.0.0.1", "mailbox.disable", "mailbox:"+m.Address, "switched off"))
	must(st.Audit(ctx, "admin", "127.0.0.1", "settings.mail", "settings", "something else"))
	code, body := call(t, h, "GET", "/api/v1/audit?customer="+c.ID, tok, "")
	if code != http.StatusOK {
		t.Fatalf("audit: %d %v", code, body)
	}
	items, _ := body["items"].([]any)
	if len(items) == 0 {
		t.Fatalf("no entries: %v", body)
	}
	first, _ := items[0].(map[string]any)
	if first["actor"] != "console-write" || first["actor_kind"] != "api-token" {
		t.Errorf("the actor of an API entry: %v", first)
	}
	if first["customer_id"] != c.ID {
		t.Errorf("the entry does not carry the customer: %v", first)
	}
	// an id that is not ours is refused instead of matching everything
	if code, _ := call(t, h, "GET", "/api/v1/audit?customer=%25", tok, ""); code != http.StatusBadRequest {
		t.Errorf("a customer filter that is not an id: %d", code)
	}
}

// TestAutoReplyKeepsFilters: setting the auto-reply over the API leaves
// the filters the user made alone.
func TestAutoReplyKeepsFilters(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	_, _, m, _ := writeFixture(t, s, st)
	st0 := sieve.Settings{Rules: []sieve.Rule{{Field: "from", Value: "news@example.org", Action: "folder", Folder: "News"}}}
	raw, _ := json.Marshal(st0)
	if err := st.SetMailboxSieve(ctx, m.ID, raw); err != nil {
		t.Fatal(err)
	}
	// no ManageSieve here: the installation fails and nothing is stored,
	// which is the point - the stored settings must not lose the filters
	// when the mail server refuses.
	err := s.setMailboxAutoReply(ctx, m, sieve.AutoReply{On: true, Subject: "Away", Body: "Back on Monday", Days: 1})
	if err == nil {
		t.Skip("ManageSieve answered on this machine")
	}
	got, err := st.MailboxSieve(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	var after sieve.Settings
	if err := json.Unmarshal(got, &after); err != nil {
		t.Fatal(err)
	}
	if len(after.Rules) != 1 || after.Rules[0].Value != "news@example.org" {
		t.Errorf("the filters were lost: %+v", after)
	}
}

// getPage and postPage drive a page of the panel without a session: only
// the public set-password page is reached this way.
func getPage(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	r.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func postPage(t *testing.T, h http.Handler, path string, form map[string]string) (int, string) {
	t.Helper()
	v := url.Values{}
	for k, x := range form {
		v.Set(k, x)
	}
	r := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// the panel refuses a cross-site POST by its Origin (no CSRF token)
	r.Header.Set("Origin", "http://"+r.Host)
	r.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// apiErrCode and apiErrField read the error object of an API answer.
func apiErrCode(body map[string]any) string {
	e, _ := body["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func apiErrField(body map[string]any) string {
	e, _ := body["error"].(map[string]any)
	f, _ := e["field"].(string)
	return f
}

// TestRevokeTokenWithPendingApproval: revoking a token must always work -
// that is exactly what an administrator does when something is wrong. A
// request the token left waiting must not stand in the way.
func TestRevokeTokenWithPendingApproval(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	_, _, m, _ := writeFixture(t, s, st)
	tok, rec, err := st.CreateAPITokenFull(ctx, store.NewAPIToken{Name: "waiting", By: "admin",
		Scopes: []string{store.ScopeMailboxesOffboard}, Approvals: true})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/disable", tok, `{}`, key("w1")...); code != http.StatusAccepted {
		t.Fatalf("the write did not wait: %d %v", code, body)
	}
	if err := st.DeleteAPIToken(ctx, rec.ID); err != nil {
		t.Fatalf("revoking a token with a waiting request: %v", err)
	}
	// what the revoked token left waiting is refused with it: an
	// administrator must not be able to run a change a compromised token
	// asked for
	var status string
	if err := st.Pool().QueryRow(ctx, `SELECT status FROM approvals ORDER BY id DESC LIMIT 1`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "rejected" {
		t.Errorf("the waiting request of a revoked token is %q", status)
	}
	// and the token really stops working
	if code, _ := call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/disable", tok, `{}`, key("w2")...); code != http.StatusUnauthorized {
		t.Errorf("the revoked token still works: %d", code)
	}
}

// TestEveryWriteRespectsApproval: the token page promises that with
// "API changes need approval in EmailZit" on, no change goes through
// without an administrator. Until the review of 2026-12-23 that was only
// true for the mailbox calls: the gate lived inside those handlers, so a
// stolen token with the setting on could still terminate a customer or
// mint an SSO link straight away. The gate is in the route now, and this
// test walks EVERY API route the server registers.
func TestEveryWriteRespectsApproval(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	// a token that may do everything, and must wait for everything
	tok, _, err := st.CreateAPITokenFull(ctx, store.NewAPIToken{Name: "waits", By: "test",
		Scopes: []string{store.ScopeRead, store.ScopeCustomersRead, store.ScopeCustomersWrite, store.ScopeCustomersSuspend,
			store.ScopeSSO, store.ScopeUsage, store.ScopeMailboxesWrite, store.ScopeMailboxesOffboard, store.ScopeAuditRead},
		Days: 30, Approvals: true})
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, rt := range s.apiRoutes {
		method, pattern, ok := strings.Cut(rt.pattern, " ")
		if !ok || method == http.MethodGet || apiOwnApproval[rt.pattern] || apiTakesAway[rt.pattern] {
			continue
		}
		checked++
		// a path that reaches the handler: the ids need not exist, because
		// the gate runs before the handler looks at them
		path := strings.NewReplacer("{id}", "00000000-0000-0000-0000-000000000000", "{name}", "x.tar.gz").Replace(pattern)
		r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", "k-"+pattern)
		r.RemoteAddr = "127.0.0.1:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusConflict {
			t.Errorf("%s goes through for a token that must wait: %d, want 409. "+
				"Give it an approval procedure (apiOwnApproval) or name it in apiContainmentRoute/apiTakesAway with the reason.",
				rt.pattern, w.Code)
		}
	}
	if checked < 10 {
		t.Errorf("only %d changing routes were walked; the test no longer sees them", checked)
	}
	// containment still runs at once when the administrator ticked it
	tok2, _, err := st.CreateAPITokenFull(ctx, store.NewAPIToken{Name: "contain", By: "test",
		Scopes: []string{store.ScopeRead, store.ScopeCustomersRead, store.ScopeCustomersWrite, store.ScopeCustomersSuspend,
			store.ScopeSSO, store.ScopeUsage, store.ScopeMailboxesWrite, store.ScopeMailboxesOffboard, store.ScopeAuditRead},
		Days: 30, Approvals: true, ApprovalsExceptContainment: true})
	if err != nil {
		t.Fatal(err)
	}
	ask2 := func(method, path, key string) int {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+tok2)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		r.RemoteAddr = "127.0.0.1:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := ask2("POST", "/api/v1/customers/00000000-0000-0000-0000-000000000000/suspend", "contain-1"); c == http.StatusConflict {
		t.Error("suspending a customer waits although the token is exempt for containment")
	}
	// And the exemption reaches NOTHING else: a token ticked "except
	// containment" must still wait for every other change, or the tick
	// would quietly become "no approvals at all".
	for _, rt := range s.apiRoutes {
		method, pattern, ok := strings.Cut(rt.pattern, " ")
		if !ok || method == http.MethodGet || apiOwnApproval[rt.pattern] || apiTakesAway[rt.pattern] || apiContainmentRoute[rt.pattern] {
			continue
		}
		path := strings.NewReplacer("{id}", "00000000-0000-0000-0000-000000000000", "{name}", "x.tar.gz").Replace(pattern)
		if c := ask2(method, path, "x-"+pattern); c != http.StatusConflict {
			t.Errorf("%s runs at once for a token exempt only for containment: %d, want 409", rt.pattern, c)
		}
	}
}

// TestContainmentListStaysNarrow: "except containment" is the one tick
// that lets a change run without an administrator, so what it covers is
// pinned here. Widening the list is a decision, not a detail: this test
// has to be changed with it, and whoever changes it writes down why.
func TestContainmentListStaysNarrow(t *testing.T) {
	want := map[string]bool{
		// A customer that is sending spam has to stop NOW; letting one
		// back in is never containment.
		"POST /api/v1/customers/{id}/suspend": true,
	}
	for p := range apiContainmentRoute {
		if !want[p] {
			t.Errorf("%s was added to the containment exemption: it now runs with no administrator. "+
				"If that is meant, change this test and say why.", p)
		}
	}
	for p := range want {
		if !apiContainmentRoute[p] {
			t.Errorf("%s is no longer exempt for containment", p)
		}
	}
	// The mailbox calls carry their containment flag in the handler, not
	// in this map; those two are disable and sessions/revoke.
	if apiContainmentRoute["POST /api/v1/customers/{id}/unsuspend"] ||
		apiContainmentRoute["POST /api/v1/customers/{id}/terminate"] {
		t.Error("unsuspend or terminate counts as containment")
	}
}

// kickMail remembers which mailboxes were cut loose.
type kickMail struct {
	stubMail
	kicked []string
}

func (m *kickMail) Kick(_ context.Context, address string) error {
	m.kicked = append(m.kicked, address)
	return nil
}

// TestDisableCutsTheOpenConnection: switching a mailbox off, signing it
// out and stopping its customer all used to stop the NEXT sign-in only.
// Somebody already connected over IMAP kept reading new mail - so the
// containment a console was given in 0.16 did not contain (review of
// 2026-12-23).
func TestDisableCutsTheOpenConnection(t *testing.T) {
	s, st := testServer(t)
	mail := &kickMail{}
	s.Mail = mail
	h := s.Handler()
	c, _, m, tok := writeFixture(t, s, st, store.ScopeMailboxesWrite, store.ScopeMailboxesOffboard, store.ScopeCustomersWrite)
	call := func(path string, key string) int {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		r.RemoteAddr = "127.0.0.1:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if code := call("/api/v1/mailboxes/"+m.ID+"/disable", "d1"); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	if len(mail.kicked) != 1 || mail.kicked[0] != m.Address {
		t.Errorf("disabling did not cut the open connections: %v", mail.kicked)
	}
	mail.kicked = nil
	if code := call("/api/v1/mailboxes/"+m.ID+"/sessions/revoke", "r1"); code != 200 {
		t.Fatalf("sessions/revoke: %d", code)
	}
	if len(mail.kicked) != 1 {
		t.Errorf("signing out did not cut the open connections: %v", mail.kicked)
	}
	// stopping the customer reaches every mailbox of it
	mail.kicked = nil
	r := httptest.NewRequest("POST", "/api/v1/customers/"+c.ID+"/suspend", strings.NewReader(`{}`))
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", "s1")
	r.RemoteAddr = "127.0.0.1:5555"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code == 200 && len(mail.kicked) == 0 {
		t.Error("suspending the customer left its open connections alone")
	}
}

// TestPasswordLinkCanBeSentAgain: until 0.17 CreatePasswordLink was
// called from exactly one place - the call that creates a mailbox - so a
// send that failed, or an address a technician mistyped, left nobody able
// to send another link, and the error message pointed at a panel that
// could not do it either.
func TestPasswordLinkCanBeSentAgain(t *testing.T) {
	s, st := testServer(t)
	h := s.Handler()
	_, d, _, tok := writeFixture(t, s, st, store.ScopeMailboxesWrite)
	// a mailbox made the ordinary way, with a password
	m, err := st.CreateMailbox(context.Background(), store.Staff,
		store.NewMailbox{DomainID: d.ID, LocalPart: "nina", Password: "a-long-lab-password-1"})
	if err != nil {
		t.Fatal(err)
	}
	send := func(body, key string) (int, map[string]any) {
		t.Helper()
		return call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/password-link", tok, body, "Idempotency-Key", key)
	}
	// no address: refused, and never a silent fall-back to anything else
	if code, _ := send(`{}`, "l0"); code != http.StatusBadRequest {
		t.Errorf("without send_link_to: %d, want 400", code)
	}
	if code, _ := send(`{"send_link_to":"not an address"}`, "l1"); code != http.StatusBadRequest {
		t.Errorf("with a broken address: %d, want 400", code)
	}
	// With a real address the lab has no way out, so the honest answer is
	// 502 - the same one the create call gives, not a quiet success.
	code, body := send(`{"send_link_to":"someone@example.org"}`, "l2")
	if code != http.StatusBadGateway && code != http.StatusOK {
		t.Fatalf("sending a link: %d (%v)", code, body)
	}
	if code == http.StatusOK {
		if body["sent_to"] != "someone@example.org" {
			t.Errorf("the answer does not say where it went: %v", body)
		}
		if body["expires_at"] == nil {
			t.Error("the answer does not say when the link runs out")
		}
	}
}

// sieveMail remembers which mailboxes had their personal script written.
type sieveMail struct {
	stubMail
	wrote []string
}

func (m *sieveMail) Sieve(_ context.Context, _, address string) error {
	m.wrote = append(m.wrote, address)
	return nil
}

// TestTheAutoReplyOfASwitchedOffMailbox: until 0.19 the script was
// installed over ManageSieve with a webmail token of the mailbox, and
// mda_logins has "AND NOT m.disabled" - so Dovecot refused the sign-in
// and the call failed with 502. Offboarding is exactly the case: the
// person has left, the mailbox is switched off, and NOW the address is
// supposed to say so. The helper writes the file with no sign-in at all.
func TestTheAutoReplyOfASwitchedOffMailbox(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	mail := &sieveMail{}
	s.Mail = mail
	h := s.Handler()
	_, _, m, tok := writeFixture(t, s, st)
	if code, body := call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/disable", tok, `{}`, key("off")...); code != http.StatusOK {
		t.Fatalf("switching it off: %d %v", code, body)
	}
	code, body := call(t, h, "PUT", "/api/v1/mailboxes/"+m.ID+"/auto_reply", tok,
		`{"on":true,"subject":"Ana has left","body":"Write to office@write.test."}`, key("ar")...)
	if code != http.StatusOK {
		t.Fatalf("the auto-reply of a switched-off mailbox: %d %v", code, body)
	}
	if len(mail.wrote) == 0 || mail.wrote[len(mail.wrote)-1] != m.Address {
		t.Errorf("the helper was not asked to write the script: %v", mail.wrote)
	}
	raw, err := st.MailboxSieve(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got sieve.Settings
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.AutoReply.On || got.AutoReply.Subject != "Ana has left" {
		t.Errorf("the auto-reply was not stored: %+v", got.AutoReply)
	}
	// And the script it generates really carries the text, so the person
	// writing to that address reads it.
	if sc := got.Script(m.Address); !strings.Contains(sc, "Ana has left") || !strings.Contains(sc, "vacation") {
		t.Errorf("the script has no vacation reply: %q", sc)
	}
}

// TestTheRestoreRightBelongsToNoOtherRight: mailboxes:restore is off
// until an administrator ticks it and is part of no other permission -
// not of mailboxes:write, not of mailboxes:offboard, not of the wide
// customers:write. It can bring back mail somebody deleted on purpose,
// and the listing hands the caller the FOLDER NAMES of a mailbox, which
// no other right does. A token that has everything else must be refused.
func TestTheRestoreRightBelongsToNoOtherRight(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	_, _, m, _ := writeFixture(t, s, st)
	everythingElse := []string{store.ScopeRead, store.ScopeCustomersRead, store.ScopeCustomersWrite,
		store.ScopeCustomersSuspend, store.ScopeSSO, store.ScopeUsage, store.ScopeMailboxesWrite,
		store.ScopeMailboxesOffboard, store.ScopeAuditRead}
	tok, _, err := st.CreateAPIToken(ctx, "all-but-restore", everythingElse, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/v1/mailboxes/" + m.ID + "/backups", ""},
		{"POST", "/api/v1/mailboxes/" + m.ID + "/restore", `{"backup":"20261229-010000"}`},
	} {
		code, body := call(t, h, c.method, c.path, tok, c.body, key("r-"+c.method)...)
		if code != http.StatusForbidden {
			t.Errorf("%s %s with every other right: %d, want 403 (%v)", c.method, c.path, code, body)
		}
	}
	// And with the right, it is no longer the permission that stands in
	// the way: this server keeps no nightly copy, so it says so.
	ok, _, err := st.CreateAPIToken(ctx, "with-restore", append(everythingElse, store.ScopeMailboxesRestore), nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := call(t, h, "GET", "/api/v1/mailboxes/"+m.ID+"/backups", ok, "")
	if code == http.StatusForbidden {
		t.Error("the right was ticked and the call is still refused")
	}
}
