package web

import (
	"context"
	"testing"
	"time"
)

type expungeMail struct {
	stubMail
	junk, trash, calls int
}

func (m *expungeMail) Expunge(_ context.Context, junk, trash int) error {
	m.junk, m.trash = junk, trash
	m.calls++
	return nil
}

// Mail that is deleted cannot be brought back, so the clean-up has to be
// switched on by hand, run at most once a day, and ask for exactly the
// spans the administrator set.
func TestCleanupOfOldMail(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	mail := &expungeMail{}
	s.Mail = mail
	// the store stamps the notices with the time of the database, so the
	// clock of the test stays next to the real one and only moves forward
	// The test's clock is pinned to an hour the clean-up runs in and must
	// still be AT OR AFTER the real one, because the store stamps the
	// notices with the database's time. Nudging the real hour forward is
	// not enough: at 23:xx the +3 h and +25 h of the sub-test below both
	// land before cleanupHour, and the second one never runs (it failed
	// for exactly one hour a day until 2026-12-22). The next cleanupHour+1
	// always lands on 03 h and 01 h past it instead.
	real := time.Now()
	now := time.Date(real.Year(), real.Month(), real.Day(), cleanupHour+1, 0, 0, 0, real.Location())
	for !now.After(real) {
		now = now.Add(24 * time.Hour)
	}
	s.SetClock(func() time.Time { return now })
	set := func(junk, trash int) {
		t.Helper()
		m := s.MailConfig(ctx)
		m.JunkDays, m.TrashDays = junk, trash
		if err := st.SetSetting(ctx, settingMail, m); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("nothing is deleted while it is switched off", func(t *testing.T) {
		s.cleanupOldMail(ctx)
		if mail.calls != 0 {
			t.Fatalf("the clean-up ran although it is off: %+v", mail)
		}
	})

	t.Run("the spans of the settings are used", func(t *testing.T) {
		set(30, 14)
		s.cleanupOldMail(ctx)
		if mail.calls != 1 || mail.junk != 30 || mail.trash != 14 {
			t.Fatalf("the helper was asked for %+v", mail)
		}
	})

	t.Run("it runs once a day", func(t *testing.T) {
		// the store stamps the last run with the database's (real) time,
		// which can be up to a day before the test's clock: count from it
		at, _, err := st.AdminNotice(ctx, noticeCleanup)
		if err != nil || at.IsZero() {
			t.Fatalf("no time of the last clean-up: %v", err)
		}
		now = at.Add(3 * time.Hour)
		s.cleanupOldMail(ctx)
		if mail.calls != 1 {
			t.Fatalf("it ran again after three hours: %+v", mail)
		}
		next := time.Date(at.Year(), at.Month(), at.Day(), cleanupHour+1, 0, 0, 0, at.Location())
		for next.Sub(at) < 21*time.Hour {
			next = next.Add(24 * time.Hour)
		}
		now = next
		s.cleanupOldMail(ctx)
		if mail.calls != 2 {
			t.Fatalf("it did not run the next day: %+v", mail)
		}
	})

	t.Run("a span that is no time span is refused", func(t *testing.T) {
		m := s.MailConfig(ctx)
		m.JunkDays = 4000
		if err := m.Validate(); err == nil {
			t.Error("4000 days was accepted")
		}
		m.JunkDays = -1
		if err := m.Validate(); err == nil {
			t.Error("a negative span was accepted")
		}
	})

	t.Run("the routes survive a save of the mail settings", func(t *testing.T) {
		// the form of the mail settings carries no routes; they have their
		// own page and must not be lost when the other settings are saved
		m := s.MailConfig(ctx)
		m.Routes = []MailRoute{{Domain: "hotmail.com", Host: "relay.example.net", Port: 587}}
		if err := st.SetSetting(ctx, settingMail, m); err != nil {
			t.Fatal(err)
		}
		if got := s.MailConfig(ctx); len(got.Routes) != 1 {
			t.Fatalf("the routes were not saved: %+v", got.Routes)
		}
	})
}
