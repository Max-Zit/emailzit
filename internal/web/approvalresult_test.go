package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// askForOne stores one waiting API request and returns its id.
func askForOne(t *testing.T, s *Server, st *store.Store, scopes ...string) (int64, *store.Mailbox, string) {
	t.Helper()
	ctx := context.Background()
	h := s.Handler()
	_, _, m, _ := writeFixture(t, s, st)
	if len(scopes) == 0 {
		// POST /disable is the offboard right (api.go), so that is the
		// right the stored request records and the one taken away below.
		scopes = []string{store.ScopeMailboxesOffboard, store.ScopeMailboxesWrite}
	}
	tok, _, err := st.CreateAPITokenFull(ctx, store.NewAPIToken{Name: "console", By: "admin",
		Scopes: scopes, Approvals: true})
	if err != nil {
		t.Fatal(err)
	}
	code, body := call(t, h, "POST", "/api/v1/mailboxes/"+m.ID+"/disable", tok, `{}`, key("ask")...)
	if code != http.StatusAccepted {
		t.Fatalf("the request did not wait for an administrator: %d %v", code, body)
	}
	id, _ := body["approval_id"].(float64)
	if id == 0 {
		t.Fatalf("no approval id: %v", body)
	}
	return int64(id), m, tok
}

// TestAnApprovedRequestIsCheckedAgainstTheTokenAgain (R6/R7).
//
// Until 0.21 `runAPIApproval` never looked at the token again - not
// whether it still existed, not whether it had expired, not whether it
// still carried the right the call needed. So a request stored while a
// console had a right was carried out after the right was gone. The
// FullZit routine found it and made it a condition of F1, because
// unticking the restore box on a re-connect is exactly how a right is
// taken away.
//
// Three cases, because they fail in three different ways.
func TestAnApprovedRequestIsCheckedAgainstTheTokenAgain(t *testing.T) {
	ctx := context.Background()

	t.Run("the token is gone", func(t *testing.T) {
		s, st := testServer(t)
		id, m, _ := askForOne(t, s, st)
		a, err := st.ApprovalByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteAPIToken(ctx, a.APITokenID); err != nil {
			t.Fatal(err)
		}
		mustNotRun(t, s, st, a, m)
	})

	t.Run("the right was taken away", func(t *testing.T) {
		s, st := testServer(t)
		id, m, _ := askForOne(t, s, st)
		a, err := st.ApprovalByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if a.NeedScope != store.ScopeMailboxesOffboard {
			t.Fatalf("the request did not record the right it needed: %q", a.NeedScope)
		}
		// The same thing a re-connect without the tick does: the token
		// is replaced by one without that right.
		if _, err := st.Pool().Exec(ctx, `UPDATE api_tokens SET scopes=$2 WHERE id=$1`,
			a.APITokenID, []string{store.ScopeAuditRead}); err != nil {
			t.Fatal(err)
		}
		mustNotRun(t, s, st, a, m)
	})

	t.Run("the token has expired", func(t *testing.T) {
		s, st := testServer(t)
		id, m, _ := askForOne(t, s, st)
		a, err := st.ApprovalByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool().Exec(ctx, `UPDATE api_tokens SET expires_at=$2 WHERE id=$1`,
			a.APITokenID, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		mustNotRun(t, s, st, a, m)
	})
}

// mustNotRun insists the stored request was refused and that the mailbox
// was not touched.
func mustNotRun(t *testing.T, s *Server, st *store.Store, a *store.Approval, m *store.Mailbox) {
	t.Helper()
	ctx := context.Background()
	err := s.runAPIApproval(ctx, a)
	if err == nil {
		t.Fatal("the request was carried out although the console may no longer ask for it")
	}
	if got := s.approvalResultText(err); !strings.Contains(got, "no longer has this right") {
		t.Errorf("the console is told %q, which does not say why", got)
	}
	var disabled bool
	if err := st.Pool().QueryRow(ctx, `SELECT disabled FROM mailboxes WHERE id=$1`, m.ID).Scan(&disabled); err != nil {
		t.Fatal(err)
	}
	if disabled {
		t.Error("the mailbox was switched off by a request whose right is gone")
	}
}

// TestWhatCameOfAnApprovedRequest (F3): the state only ever moves
// forward, and a console can read it.
//
// Before 0.21 a failure called ReopenApproval and the request went back
// to 'pending', so a console polling in between read 'approved' for
// something that never happened. Agreed with FullZit on 2026-12-30:
// approved + running in one step, then done or failed, and a retry is a
// new request.
func TestWhatCameOfAnApprovedRequest(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()
	id, m, tok := askForOne(t, s, st)

	// While it waits there is nothing to say.
	code, body := call(t, h, "GET", fmt.Sprintf("/api/v1/approvals/%d", id), tok, "")
	if code != http.StatusOK || body["status"] != "pending" || body["result"] != nil {
		t.Fatalf("a waiting request: %d %v", code, body)
	}

	// An administrator approves it: approved AND running, in one step, so
	// a console can never read approved with no result at all.
	admin, err := st.CreateUser(ctx, store.NewUser{Username: "ap-admin", Role: store.RoleAdmin,
		Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := st.DecideApproval(ctx, id, admin.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != "approved" || a.Result != store.ResultRunning {
		t.Fatalf("approved but not running: status %q result %q", a.Status, a.Result)
	}
	code, body = call(t, h, "GET", fmt.Sprintf("/api/v1/approvals/%d", id), tok, "")
	if code != http.StatusOK || body["status"] != "approved" || body["result"] != "running" {
		t.Fatalf("a running request: %d %v", code, body)
	}

	// It is carried out and says so, with a time.
	if err := s.runAPIApproval(ctx, a); err != nil {
		t.Fatalf("running it: %v", err)
	}
	if err := st.FinishApproval(ctx, id, store.ResultDone, "", a.ResultFolder, a.ResultMessages); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, h, "GET", fmt.Sprintf("/api/v1/approvals/%d", id), tok, "")
	if code != http.StatusOK || body["result"] != "done" || body["result_at"] == nil {
		t.Fatalf("a finished request: %d %v", code, body)
	}
	var disabled bool
	if err := st.Pool().QueryRow(ctx, `SELECT disabled FROM mailboxes WHERE id=$1`, m.ID).Scan(&disabled); err != nil {
		t.Fatal(err)
	}
	if !disabled {
		t.Error("the request says done and the mailbox is still on")
	}

	// A failure stays approved and never goes back to waiting. A second
	// request of the same console, stored directly: the fixture is
	// already there and making it twice is what "already exists" means.
	a2 := &store.Approval{Action: "api.mailbox.disable", Path: "/api/v1/x", Target: "mailbox:" + m.Address,
		Summary: "s", Form: s.store.SealSecret("approval", "{}"), APITokenID: a.APITokenID,
		NeedScope: store.ScopeMailboxesOffboard}
	if err := st.CreateApproval(ctx, a2); err != nil {
		t.Fatal(err)
	}
	a2, err = st.DecideApproval(ctx, a2.ID, admin.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if a2.Result != store.ResultRunning {
		t.Fatalf("the second request was approved without being marked running: %q", a2.Result)
	}
	if err := st.FinishApproval(ctx, a2.ID, store.ResultFailed, "the mail server did not answer", "", 0); err != nil {
		t.Fatal(err)
	}
	after, err := st.ApprovalByID(ctx, a2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != "approved" || after.Result != store.ResultFailed {
		t.Errorf("a failed request reads status %q result %q; it must stay approved and failed",
			after.Status, after.Result)
	}
	if after.ResultMessage == "" {
		t.Error("a failed request says nothing about why")
	}

	// And nothing is left running after a restart.
	if _, err := st.Pool().Exec(ctx, `UPDATE approvals SET result='running' WHERE id=$1`, a2.ID); err != nil {
		t.Fatal(err)
	}
	s.FailStaleApprovals(ctx)
	stale, err := st.ApprovalByID(ctx, a2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stale.Result != store.ResultFailed || !strings.Contains(stale.ResultMessage, "interrupted") {
		t.Errorf("a request left running by a restart reads %q / %q", stale.Result, stale.ResultMessage)
	}
}
