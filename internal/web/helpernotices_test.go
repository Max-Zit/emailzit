package web

import (
	"context"
	"errors"
	"testing"

	"github.com/max-zit/emailzit/internal/mailhelper"
)

// TestHelperNoticeRetry: a notice of the mail helper that reached nobody is
// tried once more with the next delivery (the next poll or apply), then
// given up; one that went out is not sent again.
func TestHelperNoticeRetry(t *testing.T) {
	ctx := context.Background()
	var tries []string
	up := false
	h := &HelperMail{AdminNotice: func(_ context.Context, key, _, _ string) bool {
		tries = append(tries, key)
		return up
	}}
	h.deliver(ctx, []mailhelper.Notice{{Key: "valkey", Subject: "s", Body: "b"}})
	if len(tries) != 1 || len(h.retry) != 1 {
		t.Fatalf("first try %v, kept %d", tries, len(h.retry))
	}
	// the next delivery tries it again (still failing): then it is given up
	h.deliver(ctx, nil)
	if len(tries) != 2 || len(h.retry) != 0 {
		t.Fatalf("second try %v, kept %d", tries, len(h.retry))
	}
	h.deliver(ctx, nil)
	if len(tries) != 2 {
		t.Fatalf("tried a third time: %v", tries)
	}
	// one that goes out the second time is not kept
	h.deliver(ctx, []mailhelper.Notice{{Key: "clamav"}})
	up = true
	h.deliver(ctx, []mailhelper.Notice{{Key: "resolver"}})
	if want := []string{"valkey", "valkey", "clamav", "clamav", "resolver"}; len(tries) != len(want) || tries[3] != "clamav" || tries[4] != "resolver" || len(h.retry) != 0 {
		t.Fatalf("tries %v, kept %d", tries, len(h.retry))
	}
}

// TestNotifyAdminsSent: a notice counts as delivered when one way took it,
// or when there is no way to try; it fails only when every way tried failed.
func TestNotifyAdminsSent(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	if !s.AdminNotice(ctx, "k", "no address", "b") {
		t.Fatal("no way to try counted as a failure")
	}
	m := s.MailConfig(ctx)
	m.NoticeTo = "admin@ours.test"
	if err := st.SetSetting(ctx, settingMail, m); err != nil {
		t.Fatal(err)
	}
	mailErr := errors.New("postfix is away")
	s.SystemMail = func(context.Context, string, []string, string, string) error { return mailErr }
	if s.AdminNotice(ctx, "k", "mail fails", "b") {
		t.Fatal("a notice that reached nobody counted as delivered")
	}
	mailErr = nil
	if !s.AdminNotice(ctx, "k", "mail works", "b") {
		t.Fatal("a mailed notice counted as failed")
	}
}
