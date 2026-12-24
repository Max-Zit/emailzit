//go:build linux

package mailhelper

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testValkeyUnit = `[Service]
Type=notify
ExecStart=/usr/bin/valkey-server /etc/valkey/valkey.conf --supervised systemd --daemonize no
User=valkey
Group=valkey
RuntimeDirectory=valkey
`

// TestValkeyMovesToItsSocket: the helper writes EmailZit's file and the
// drop-in, lets Rspamd join Valkey's group, restarts Valkey and hands the
// socket on only once it is there; a second apply changes nothing; a
// restart that fails puts everything back and Rspamd keeps the port.
func TestValkeyMovesToItsSocket(t *testing.T) {
	root := t.TempDir()
	keepRoot, keepWait, keepGroup := valkeyRoot, valkeyWait, inGroup
	defer func() { valkeyRoot, valkeyWait, inGroup = keepRoot, keepWait, keepGroup }()
	valkeyRoot, valkeyWait = root, 2*time.Second
	member := false
	inGroup = func(name, group string) bool { return member && name == "_rspamd" && group == "valkey" }
	unitPath := filepath.Join(root, "usr/lib/systemd/system/valkey-server.service")
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unitPath, []byte(testValkeyUnit), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "run/valkey"), 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(root, "run/valkey/emailzit.sock")

	s := quietServer()
	var cmds []string
	failRestart := false
	var ln net.Listener
	defer func() {
		if ln != nil {
			ln.Close()
		}
	}()
	s.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		cmds = append(cmds, cmd)
		switch cmd {
		case "usermod -a -G valkey _rspamd":
			member = true
		case "systemctl restart valkey-server":
			if failRestart {
				return []byte("Job for valkey-server.service failed"), errors.New("exit status 1")
			}
			if ln == nil {
				var err error
				if ln, err = net.Listen("unix", sock); err != nil {
					t.Fatal(err)
				}
			}
		}
		return nil, nil
	}
	ctx := context.Background()

	if got := s.ensureValkey(ctx); got != "/run/valkey/emailzit.sock" {
		t.Fatalf("socket %q, commands %q", got, cmds)
	}
	want := []string{"usermod -a -G valkey _rspamd", "systemctl daemon-reload", "systemctl restart valkey-server"}
	if strings.Join(cmds, "|") != strings.Join(want, "|") {
		t.Fatalf("commands %q", cmds)
	}
	conf, err := os.ReadFile(filepath.Join(root, "etc/valkey/emailzit.conf"))
	if err != nil || !strings.Contains(string(conf), "include /etc/valkey/valkey.conf\nport 0\n") {
		t.Fatalf("configuration %q (%v)", conf, err)
	}
	drop, err := os.ReadFile(filepath.Join(root, "etc/systemd/system/valkey-server.service.d/emailzit-socket.conf"))
	if err != nil || !strings.Contains(string(drop), "ExecStart=/usr/bin/valkey-server /etc/valkey/emailzit.conf --supervised systemd") {
		t.Fatalf("drop-in %q (%v)", drop, err)
	}

	// the next apply finds everything in place
	cmds = nil
	if got := s.ensureValkey(ctx); got == "" || len(cmds) != 0 {
		t.Fatalf("a second apply: %q, commands %q", got, cmds)
	}

	// a server where the restart fails is put back as it was
	ln.Close()
	ln = nil
	_ = os.RemoveAll(filepath.Join(root, "etc"))
	cmds, failRestart = nil, true
	if got := s.ensureValkey(ctx); got != "" {
		t.Fatalf("a failed restart handed on %q", got)
	}
	for _, p := range []string{"etc/valkey/emailzit.conf", "etc/systemd/system/valkey-server.service.d/emailzit-socket.conf"} {
		if _, err := os.Stat(filepath.Join(root, p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was left behind after the failed switch", p)
		}
	}
	if n := strings.Count(strings.Join(cmds, "|"), "systemctl restart valkey-server"); n != 2 {
		t.Errorf("Valkey was not started again with its old configuration: %q", cmds)
	}
}
