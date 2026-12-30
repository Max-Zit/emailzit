package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// TestTheBackupPageRendersWithAFinishedMailRun is the test that was
// missing for eight releases.
//
// `/settings/backup` was in no test with a non-zero mail result, so
// nobody ever rendered the one branch that mattered: the template asks
// `{{$.Bytes $b.Mail.LastBytes}}`, the formatter takes a uint64, and the
// field was an int64. A Go template reports that at EXECUTION, so the
// page was fine until the first mail export had written last_bytes > 0
// and from then on answered "internal error" for ever - with no way left
// to open the page and switch the export off again. In the code since
// 9129b2a (v0.12.0), found by the FullZit routine on a running server.
//
// A page rendered only with empty data is a page nobody has rendered.
func TestTheBackupPageRendersWithAFinishedMailRun(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()

	b := s.backupSettings(ctx)
	b.Enabled, b.LastRun, b.LastOK = true, s.now().Add(-3*time.Hour), true
	b.LastFile, b.LastSize, b.LastCopy = "emailzit-backup-20261230-030000.ezb", 25552, "ok"
	// The mail run: everything a finished run writes, the size included.
	b.Mail.Enabled, b.Mail.Keep, b.Mail.Hours = true, 3, 6
	b.Mail.LastRun, b.Mail.LastCustomers, b.Mail.LastSize = s.now().Add(-3*time.Hour), 4, 7<<20
	if err := st.SetSetting(ctx, settingBackup, b); err != nil {
		t.Fatal(err)
	}

	tok := adminSession(t, st)
	ck := &http.Cookie{Name: "ezsession", Value: tok}
	r := httptest.NewRequest(http.MethodGet, "/settings/backup", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Host = "example.com"
	r.AddCookie(ck)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("GET /settings/backup with a finished mail run: %d, want 200", w.Code)
	}
	body := w.Body.String()
	// The size of the mail run really reached the page, and so did the
	// controls the administrator needs to switch the export off again.
	for _, want := range []string{"7.0 MB", "mail_enabled", "mail_keep"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
	if strings.Contains(body, "wrong type for value") || strings.Contains(body, "internal error") {
		t.Error("the page still carries a template error")
	}
}

// TestTheApprovalsPageShowsWhatCameOfARequest is the same lesson as the
// test above, applied at once: 0.21 puts new fields of a request on the
// page (`result`, and with it a folder, a time and a sentence), and a
// page is only "rendered" when it has been rendered with real values in
// those fields. Every state, in one pass.
func TestTheApprovalsPageShowsWhatCameOfARequest(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()

	tok, _, err := st.CreateAPIToken(ctx, "console", []string{store.ScopeMailboxesWrite}, nil, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	_ = tok
	var tokID string
	if err := st.Pool().QueryRow(ctx, `SELECT id::text FROM api_tokens WHERE name='console'`).Scan(&tokID); err != nil {
		t.Fatal(err)
	}
	mk := func(action, result, msg, folder string) {
		t.Helper()
		a := &store.Approval{Action: action, Path: "/api/v1/x", Target: "mailbox:ana@write.test",
			Summary: "s", Form: s.store.SealSecret("approval", "{}"), APITokenID: tokID,
			NeedScope: store.ScopeMailboxesWrite}
		if err := st.CreateApproval(ctx, a); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Pool().Exec(ctx, `UPDATE approvals SET status='approved', decided_at=now(),
				result=$2, result_message=$3, result_folder=$4, result_messages=5, result_at=now() WHERE id=$1`,
			a.ID, result, msg, folder); err != nil {
			t.Fatal(err)
		}
	}
	mk("api.mailbox.restore", store.ResultRunning, "", "")
	mk("api.mailbox.restore", store.ResultDone, "", "Restored 2026-12-29 2")
	mk("api.mailbox.disable", store.ResultFailed, "the mail server did not answer", "")

	ck := &http.Cookie{Name: "ezsession", Value: adminSession(t, st)}
	r := httptest.NewRequest(http.MethodGet, "/approvals", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Host = "example.com"
	r.AddCookie(ck)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /approvals with results on the page: %d, want 200", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{"Being carried out", "Carried out", "Restored 2026-12-29 2",
		"Not carried out", "the mail server did not answer"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
}
