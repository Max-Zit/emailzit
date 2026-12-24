package store

import (
	"strings"
	"testing"
)

// TestLimitTexts: a limit of 0 never tells the sender to use fewer
// recipients (nothing may be sent at all), a recipient above a limit on its
// own is named without that advice either, and only a whole message of the
// websites' sendmail is told to go to fewer recipients.
func TestLimitTexts(t *testing.T) {
	for _, s := range []string{AloneOverText(3, "per hour", 0), RcptAloneOverText("a@b.test", 1, "per day", 0)} {
		if !strings.Contains(s, "may not send") || strings.Contains(s, "fewer") {
			t.Errorf("limit 0: %q", s)
		}
	}
	if s := AloneOverText(1, "customer per hour", 0); !strings.HasPrefix(s, "this account may not send") {
		t.Errorf("account limit 0: %q", s)
	}
	if s := RcptAloneOverText("all@b.test", 60, "per hour", 50); !strings.Contains(s, "all@b.test alone leads to 60 addresses") || strings.Contains(s, "fewer") {
		t.Errorf("alias alone: %q", s)
	}
	if s := AloneOverText(60, "per hour", 50); !strings.Contains(s, "send it to fewer recipients") {
		t.Errorf("whole message: %q", s)
	}
	if s := MessageFullText(40, "customer per hour", 50); !strings.Contains(s, "already reaches 40 recipients") || !strings.Contains(s, "for the whole account") {
		t.Errorf("message full: %q", s)
	}
}
