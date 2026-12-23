package mailhelper

import (
	"os"
	"strings"
	"testing"
)

// TestRspamdIsRestartedNotReloaded: Rspamd keeps the sockets it already
// listens on across a reload. When 0.17 moved its milter and controller
// off 127.0.0.1:11332 and :11334 onto unix sockets, an upgraded server
// went on answering on BOTH until somebody restarted it by hand - so the
// ports this version takes away stayed open to every local process.
// Seen on the live server right after its upgrade on 2026-12-23.
func TestRspamdIsRestartedNotReloaded(t *testing.T) {
	b, err := os.ReadFile("server_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if !strings.Contains(src, `"systemctl", "restart", "rspamd"`) {
		t.Error(`the helper no longer restarts Rspamd; "reload-or-restart" leaves the old listeners open`)
	}
	if strings.Contains(src, `"reload-or-restart", "rspamd"`) {
		t.Error(`the helper reloads Rspamd again: its old sockets would stay open after an upgrade`)
	}
}
