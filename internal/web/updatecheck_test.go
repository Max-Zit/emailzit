package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpdateCheckWait(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	const every = 6 * time.Hour
	cases := []struct {
		name string
		last time.Time
		want time.Duration
	}{
		{"never checked", time.Time{}, 0},                                // long past: due now
		{"checked just now", now, every},                                 // wait the whole time
		{"checked an hour ago", now.Add(-time.Hour), 5 * time.Hour},      // the rest of it
		{"checked six hours ago", now.Add(-every), 0},                    // due now
		{"checked a day ago", now.Add(-24 * time.Hour), -18 * time.Hour}, // long due
		{"clock was set back", now.Add(time.Hour), every},                // never longer than every
	}
	for _, c := range cases {
		got := updateCheckWait(c.last, now, every)
		if c.name == "never checked" {
			if got > 0 {
				t.Errorf("%s: %v", c.name, got)
			}
			continue
		}
		if got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A restart within six hours reads no release source: the time of the last
// check is kept in the database, and the loop waits for the rest of it.
func TestUpdateCheckSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	var reads atomic.Int32
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		http.NotFound(w, r) // the signature can only be made with the release key
	}))
	defer src.Close()
	t.Setenv("EMAILZIT_UPDATE_SOURCE", src.URL)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })

	s.CheckUpdate(ctx)
	if reads.Load() != 1 {
		t.Fatalf("the check read the source %d times", reads.Load())
	}
	var kept updateCheck
	if err := st.GetSetting(ctx, settingUpdateCheck, &kept); err != nil || !kept.Time.Equal(now) || kept.Err == "" {
		t.Fatalf("the check was not kept: %+v (%v)", kept, err)
	}

	// a new server on the same database: it knows when the last check was
	s2, err := New(ctx, st, s.log)
	if err != nil {
		t.Fatal(err)
	}
	s2.SetClock(func() time.Time { return now })
	s2.loadUpdateCheck(ctx)
	if !s2.upd.checked.Equal(now) || s2.upd.err == "" {
		t.Fatalf("the last check was not read back: %v %q", s2.upd.checked, s2.upd.err)
	}

	// and it does not read the source again right away
	loop, stop := context.WithCancel(ctx)
	defer stop()
	go s2.releaseCheckLoop(loop, 0, 10*time.Second)
	time.Sleep(300 * time.Millisecond)
	if reads.Load() != 1 {
		t.Errorf("the source was read again after the restart (%d times in all)", reads.Load())
	}
	stop()

	// once the six hours are up, it is read again
	old := now.Add(-7 * time.Hour)
	s2.upd.mu.Lock()
	s2.upd.checked = old
	s2.upd.mu.Unlock()
	loop2, stop2 := context.WithCancel(ctx)
	defer stop2()
	go s2.releaseCheckLoop(loop2, 0, 6*time.Hour)
	deadline := time.Now().Add(3 * time.Second)
	for reads.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if reads.Load() < 2 {
		t.Error("the source was not read although the last check is older than six hours")
	}
}
