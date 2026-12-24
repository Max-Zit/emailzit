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

// valkeyLab is a folder that looks like a server with Valkey, and a
// helper whose commands are recorded.
type valkeyLab struct {
	t           *testing.T
	root, sock  string
	s           *Server
	cmds        []string
	member      bool
	failRestart bool
	enabled     string // answer of systemctl is-enabled
	ln          net.Listener
}

func newValkeyLab(t *testing.T, unit string) *valkeyLab {
	t.Helper()
	l := &valkeyLab{t: t, root: t.TempDir(), enabled: "enabled"}
	keepRoot, keepWait, keepGroup, keepRedis := valkeyRoot, valkeyWait, inGroup, rspamdRedisConf
	t.Cleanup(func() {
		valkeyRoot, valkeyWait, inGroup, rspamdRedisConf = keepRoot, keepWait, keepGroup, keepRedis
		if l.ln != nil {
			l.ln.Close()
		}
	})
	valkeyRoot, valkeyWait = l.root, 2*time.Second
	rspamdRedisConf = filepath.Join(l.root, "etc/rspamd/local.d/redis.conf")
	inGroup = func(name, group string) bool { return l.member && name == "_rspamd" && group == "valkey" }
	l.write("usr/lib/systemd/system/valkey-server.service", unit)
	if err := os.MkdirAll(filepath.Join(l.root, "run/valkey"), 0o755); err != nil {
		t.Fatal(err)
	}
	l.sock = filepath.Join(l.root, "run/valkey/emailzit.sock")
	l.s = quietServer()
	l.s.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		l.cmds = append(l.cmds, cmd)
		switch cmd {
		case "usermod -a -G valkey _rspamd":
			l.member = true
		case "systemctl is-enabled valkey-server":
			if l.enabled != "enabled" {
				return []byte(l.enabled + "\n"), errors.New("exit status 1")
			}
			return []byte("enabled\n"), nil
		case "ss -Htnp state established ( dport = :6379 )":
			return []byte(`ESTAB 0 0 127.0.0.1:40001 127.0.0.1:6379 users:(("rspamd",pid=10,fd=20))` + "\n" +
				`ESTAB 0 0 127.0.0.1:40002 127.0.0.1:6379 users:(("php-fpm8.2",pid=11,fd=9))` + "\n"), nil
		case "systemctl restart valkey-server":
			if l.failRestart {
				return []byte("Job for valkey-server.service failed"), errors.New("exit status 1")
			}
			l.listen()
		}
		return nil, nil
	}
	return l
}

func (l *valkeyLab) write(rel, text string) {
	l.t.Helper()
	p := filepath.Join(l.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		l.t.Fatal(err)
	}
}

func (l *valkeyLab) listen() {
	if l.ln != nil {
		return
	}
	var err error
	if l.ln, err = net.Listen("unix", l.sock); err != nil {
		l.t.Fatal(err)
	}
}

func (l *valkeyLab) stop() {
	if l.ln != nil {
		l.ln.Close()
		l.ln = nil
	}
}

func (l *valkeyLab) exists(rel string) bool {
	_, err := os.Stat(filepath.Join(l.root, rel))
	return err == nil
}

const (
	labConf = "etc/valkey/emailzit.conf"
	labDrop = "etc/systemd/system/valkey-server.service.d/emailzit-socket.conf"
)

// TestValkeyMovesToItsSocket: the helper writes EmailZit's file and the
// drop-in, lets Rspamd join Valkey's group, restarts Valkey and hands the
// socket on only once it is there, with a notice for the administrators
// naming who else used the port; a second apply changes nothing; a
// restart that fails puts everything back and Rspamd keeps the port.
func TestValkeyMovesToItsSocket(t *testing.T) {
	l := newValkeyLab(t, testValkeyUnit)
	ctx := context.Background()

	got, undo := l.s.ensureValkey(ctx)
	if got != "/run/valkey/emailzit.sock" || undo == nil {
		t.Fatalf("socket %q, commands %q", got, l.cmds)
	}
	want := []string{"systemctl is-enabled valkey-server", "systemctl is-active valkey-server", "usermod -a -G valkey _rspamd",
		"ss -Htnp state established ( dport = :6379 )", "systemctl daemon-reload", "systemctl restart valkey-server"}
	if strings.Join(l.cmds, "|") != strings.Join(want, "|") {
		t.Fatalf("commands %q", l.cmds)
	}
	conf, err := os.ReadFile(filepath.Join(l.root, labConf))
	if err != nil || !strings.Contains(string(conf), "include /etc/valkey/valkey.conf\nport 0\n") {
		t.Fatalf("configuration %q (%v)", conf, err)
	}
	drop, err := os.ReadFile(filepath.Join(l.root, labDrop))
	if err != nil || !strings.Contains(string(drop), "ExecStart=/usr/bin/valkey-server /etc/valkey/emailzit.conf --supervised systemd") {
		t.Fatalf("drop-in %q (%v)", drop, err)
	}
	if len(l.s.notices) != 1 || !strings.Contains(l.s.notices[0].Body, "php-fpm8.2") || strings.Contains(l.s.notices[0].Body, "rspamd,") ||
		!strings.Contains(l.s.notices[0].Body, "remove /etc/valkey/emailzit.conf and /etc/systemd/system/valkey-server.service.d/emailzit-socket.conf") {
		t.Fatalf("notice %+v", l.s.notices)
	}

	// the next apply finds everything in place
	l.cmds = nil
	if got, undo := l.s.ensureValkey(ctx); got == "" || undo != nil || len(l.cmds) != 0 {
		t.Fatalf("a second apply: %q, commands %q", got, l.cmds)
	}

	// a server where the restart fails is put back as it was
	l.stop()
	_ = os.RemoveAll(filepath.Join(l.root, "etc"))
	l.s.notices = nil
	l.cmds, l.failRestart = nil, true
	if got, _ := l.s.ensureValkey(ctx); got != "" {
		t.Fatalf("a failed restart handed on %q", got)
	}
	for _, p := range []string{labConf, labDrop} {
		if l.exists(p) {
			t.Errorf("%s was left behind after the failed switch", p)
		}
	}
	if n := strings.Count(strings.Join(l.cmds, "|"), "systemctl restart valkey-server"); n != 2 {
		t.Errorf("Valkey was not started again with its old configuration: %q", l.cmds)
	}
	if len(l.s.notices) != 0 {
		t.Errorf("a notice for a move that did not happen: %+v", l.s.notices)
	}
}

// A Valkey somebody switched off (HostZit disables redis-server on Debian
// 12) is not restarted - that would bring it back to life.
func TestValkeyLeavesADisabledUnitAlone(t *testing.T) {
	for _, state := range []string{"disabled", "masked"} {
		l := newValkeyLab(t, testValkeyUnit)
		l.enabled = state
		if got, undo := l.s.ensureValkey(context.Background()); got != "" || undo != nil {
			t.Fatalf("%s: moved to %q", state, got)
		}
		for _, c := range l.cmds {
			if strings.Contains(c, "restart") || strings.Contains(c, "usermod") {
				t.Fatalf("%s: %q was run", state, c)
			}
		}
		if l.exists(labConf) || l.exists(labDrop) {
			t.Fatalf("%s: files were written", state)
		}
	}
}

// An administrator's own drop-in that sets ExecStart after ours wins over
// it: nothing is moved, nothing restarted, and the reason is logged once,
// not at every apply.
func TestValkeyOverriddenByAnotherDropIn(t *testing.T) {
	l := newValkeyLab(t, testValkeyUnit)
	l.write("etc/systemd/system/valkey-server.service.d/override.conf", "[Service]\nExecStart=\nExecStart=/usr/bin/valkey-server /etc/valkey/mine.conf\n")
	// one that only sorts BEFORE ours does not matter
	l.write("etc/systemd/system/valkey-server.service.d/10-limits.conf", "[Service]\nLimitNOFILE=65536\n")
	for i := 0; i < 2; i++ {
		if got, _ := l.s.ensureValkey(context.Background()); got != "" {
			t.Fatalf("moved to %q", got)
		}
	}
	if len(l.cmds) != 0 {
		t.Fatalf("commands %q", l.cmds)
	}
	if !strings.Contains(l.s.valkeyWhy, "another drop-in") {
		t.Fatalf("reason %q", l.s.valkeyWhy)
	}
	// a drop-in sorting after ours without ExecStart is fine
	_ = os.Remove(filepath.Join(l.root, "etc/systemd/system/valkey-server.service.d/override.conf"))
	l.write("etc/systemd/system/valkey-server.service.d/zz-nice.conf", "[Service]\nNice=5\n")
	if got, _ := l.s.ensureValkey(context.Background()); got == "" {
		t.Fatalf("not moved; commands %q", l.cmds)
	}
	// and an installed socket of ours does not count once it is overridden
	l.write("etc/systemd/system/valkey-server.service.d/zz-nice.conf", "[Service]\nExecStart=\nExecStart=/usr/bin/valkey-server /etc/valkey/valkey.conf\n")
	if got := installedValkeySocket(); got != "" {
		t.Fatalf("an overridden drop-in counted: %q", got)
	}
}

// An apply that refuses the unit AFTER an earlier move (a package update
// changed it) still points Rspamd at the socket that is in place.
func TestValkeyRefusedAfterAnEarlierMove(t *testing.T) {
	l := newValkeyLab(t, testValkeyUnit)
	ctx := context.Background()
	if got, _ := l.s.ensureValkey(ctx); got == "" {
		t.Fatalf("first move failed: %q", l.cmds)
	}
	// the unit is now one PlanValkey refuses
	l.write("usr/lib/systemd/system/valkey-server.service", strings.Replace(testValkeyUnit, "/etc/valkey/valkey.conf", `"/etc/valkey/valkey.conf"`, 1))
	if got, _ := l.s.ensureValkey(ctx); got != "" {
		t.Fatalf("a refused unit handed on %q", got)
	}
	if got, _ := l.s.valkeyTarget(ctx); got != "/run/valkey/emailzit.sock" {
		t.Fatalf("Rspamd would be pointed at %q, Valkey listens on the socket", got)
	}
	// once Valkey is not there (no socket), Rspamd keeps the port
	l.stop()
	_ = os.Remove(l.sock)
	if got, _ := l.s.valkeyTarget(ctx); got != "" {
		t.Fatalf("a socket that is not there: %q", got)
	}
}

// An apply that moved Valkey and then failed, with Rspamd's old file
// (127.0.0.1:6379) put back, takes Valkey back to the port; one whose
// redis.conf names the socket keeps it.
func TestValkeyGoesBackWithAFailedApply(t *testing.T) {
	l := newValkeyLab(t, testValkeyUnit)
	ctx := context.Background()
	socket, undo := l.s.valkeyTarget(ctx)
	if socket == "" || undo == nil {
		t.Fatalf("no move: %q", l.cmds)
	}
	// redis.conf names the socket: the apply failed after writing it
	l.write("etc/rspamd/local.d/redis.conf", `servers = "`+socket+`";`+"\n")
	l.cmds = nil
	l.s.settleValkey(ctx, socket, undo)
	if len(l.cmds) != 0 || !l.exists(labDrop) {
		t.Fatalf("Valkey was taken back although Rspamd names its socket: %q", l.cmds)
	}
	// the old file is back
	l.write("etc/rspamd/local.d/redis.conf", "servers = \"127.0.0.1:6379\";\n")
	l.s.settleValkey(ctx, socket, undo)
	if l.exists(labConf) || l.exists(labDrop) {
		t.Fatal("EmailZit's Valkey files stayed after the apply was put back")
	}
	if !strings.Contains(strings.Join(l.cmds, "|"), "systemctl restart valkey-server") {
		t.Fatalf("Valkey was not restarted on the port: %q", l.cmds)
	}
	if len(l.s.notices) != 0 {
		t.Fatalf("the notice of the move stayed: %+v", l.s.notices)
	}
	// nothing moved now: nothing to take back
	l.cmds = nil
	l.s.settleValkey(ctx, "", nil)
	if len(l.cmds) != 0 {
		t.Fatalf("commands %q", l.cmds)
	}
}
