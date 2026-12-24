//go:build linux

package mailhelper

// Valkey on a unix socket (mailconf/valkey.go says why and what is
// written). The helper does it at every apply, so a server that is
// upgraded is moved at its next start, and a server that is already moved
// costs a few file reads.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/mailconf"
)

// valkeyRoot is put in front of every path (tests use a folder of their
// own); valkeyWait is how long the socket may take to appear.
var (
	valkeyRoot = ""
	valkeyWait = 15 * time.Second
)

// valkeyUnits are the units of the server, newest first.
var valkeyUnits = []string{"valkey-server", "redis-server"}

// unitDirs are where systemd looks for a unit file, in its own order.
var unitDirs = []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// dropInDirs are where systemd looks for drop-ins of a unit, highest
// priority first (a file of the same name in an earlier one hides the
// later one).
var dropInDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// valkeyNoticeKey marks the administrators' notice of a move.
const valkeyNoticeKey = "valkey-socket"

// inGroup tells whether a user is a member of a group (tests replace it).
var inGroup = func(name, group string) bool {
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return false
	}
	ids, err := u.GroupIds()
	return err == nil && slices.Contains(ids, g.Gid)
}

// valkeyUnitFile finds the unit and the text of its file.
func valkeyUnitFile() (string, string, bool) {
	for _, unit := range valkeyUnits {
		for _, dir := range unitDirs {
			// #nosec G304 -- fixed folders and unit names
			b, err := os.ReadFile(valkeyRoot + filepath.Join(dir, unit+".service"))
			if err == nil {
				return unit, string(b), true
			}
		}
	}
	return "", "", false
}

// valkeyTarget is what Rspamd's redis.conf is to name: the socket of a
// move made now, or else the socket that is really in place
// (installedValkeySocket), or "" for 127.0.0.1:6379. undo is set when
// this call moved Valkey (see settleValkey).
func (s *Server) valkeyTarget(ctx context.Context) (string, func()) {
	socket, undo := s.ensureValkey(ctx)
	if socket == "" {
		socket = installedValkeySocket()
	}
	return socket, undo
}

// ensureValkey moves Valkey off the loopback port and returns the socket
// Rspamd is to use; "" means this call hands on no socket (no Valkey, a
// unit this helper does not understand or must not touch, or a switch
// that did not work - then everything is put back as it was and the
// reason is logged). undo is set only when THIS call moved Valkey: it
// puts the previous files back and restarts the server with them. Only
// called when Rspamd is installed.
func (s *Server) ensureValkey(ctx context.Context) (string, func()) {
	unit, text, ok := valkeyUnitFile()
	if !ok {
		return "", nil
	}
	// An administrator's own drop-in that sets ExecStart and is read after
	// ours wins over it: Valkey would come back on its old port at every
	// restart, and every apply would restart it twice, wait for a socket
	// that never comes and put everything back.
	if other := overridingDropIn(unit); other != "" {
		s.valkeyStays("another drop-in of the unit sets ExecStart after EmailZit's", "unit", unit, "drop-in", other)
		return "", nil
	}
	v, err := mailconf.PlanValkey(unit, text)
	if err != nil {
		s.valkeyStays(err.Error(), "unit", unit)
		return "", nil
	}
	conf, dropIn := valkeyRoot+v.ConfPath, valkeyRoot+v.DropInPath
	oldConf, confErr := os.ReadFile(conf)   // #nosec G304 -- path from PlanValkey
	oldDrop, dropErr := os.ReadFile(dropIn) // #nosec G304 -- path from PlanValkey
	if confErr == nil && dropErr == nil && bytes.Equal(oldConf, v.Conf) && bytes.Equal(oldDrop, v.DropIn) {
		return v.Socket, nil // already moved
	}
	// A server somebody switched off stays off: the restart would start
	// it again. HostZit runs "systemctl disable --now redis-server" on
	// Debian 12 when it brings a Valkey of its own; that one must not come
	// back to life.
	if why := s.valkeyIdle(ctx, unit); why != "" {
		s.valkeyStays(why, "unit", unit)
		return "", nil
	}
	// Rspamd has to be in the group that may open the socket. It is
	// restarted after this whenever its configuration changes, and that
	// is when it picks the group up.
	if !inGroup("_rspamd", v.Group) {
		if out, err := s.Run(ctx, "usermod", "-a", "-G", v.Group, "_rspamd"); err != nil {
			s.valkeyStays("Rspamd cannot join the group of the socket", "group", v.Group, "err", firstLine(out, err))
			return "", nil
		}
	}
	// whoever else talks to 127.0.0.1:6379 loses it: named in the notice
	others := s.valkeyOtherClients(ctx)
	// #nosec G306 -- Valkey reads it as its own user; it holds no secret
	if err := writeFile(conf, v.Conf, 0o644); err != nil {
		s.valkeyStays("its file could not be written", "err", err)
		return "", nil
	}
	// #nosec G306 -- a systemd drop-in, readable like every unit file
	if err := writeFile(dropIn, v.DropIn, 0o644); err != nil {
		putBack(conf, oldConf, confErr)
		s.valkeyStays("its drop-in could not be written", "err", err)
		return "", nil
	}
	undo := func() {
		putBack(conf, oldConf, confErr)
		putBack(dropIn, oldDrop, dropErr)
		_, _ = s.Run(ctx, "systemctl", "daemon-reload")
		_, _ = s.Run(ctx, "systemctl", "restart", unit)
	}
	back := func(why string, err error) (string, func()) {
		s.Log.Error("Valkey could not be moved to its socket; it stays on the loopback port", "step", why, "err", err)
		undo()
		return "", nil
	}
	if out, err := s.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return back("daemon-reload", errors.New(firstLine(out, err)))
	}
	// a socket file left from before would look like success below
	_ = os.Remove(valkeyRoot + v.Socket)
	// A restart keeps the data: the server writes it out when it stops
	// (the save points of the distribution's file) and reads it back from
	// the same directory, which the included file still names.
	if out, err := s.Run(ctx, "systemctl", "restart", unit); err != nil {
		return back("restart", errors.New(firstLine(out, err)))
	}
	deadline := time.Now().Add(valkeyWait)
	for !isSocket(valkeyRoot + v.Socket) {
		if time.Now().After(deadline) || ctx.Err() != nil {
			return back("socket", errors.New("the socket did not appear"))
		}
		time.Sleep(200 * time.Millisecond)
	}
	s.valkeyWhy = ""
	if len(others) > 0 {
		s.Log.Warn("Valkey left 127.0.0.1:6379 while other programs of this server were using it", "programs", strings.Join(others, ","))
	}
	s.addNotice(Notice{Key: valkeyNoticeKey, Subject: "Valkey no longer listens on 127.0.0.1:6379", Body: valkeyNoticeText(v, others)})
	s.Log.Info("Valkey listens on a unix socket now, no longer on 127.0.0.1:6379", "socket", v.Socket, "group", v.Group)
	return v.Socket, undo
}

// valkeyNoticeText tells the administrators what changed, who else may
// have lost the port, and the way back.
func valkeyNoticeText(v *mailconf.ValkeySetup, others []string) string {
	t := "Valkey (Redis) on this server listens on the unix socket " + v.Socket + " now, no longer on 127.0.0.1:6379. " +
		"Every local process could reach the port - on a server with HostZit every website - and read or change the data Rspamd decides with. " +
		"Only Rspamd (group " + v.Group + ") may open the socket.\n\n" +
		"Another program of this server that used 127.0.0.1:6379 (a website cache, for example) cannot reach it any more."
	if len(others) > 0 {
		t += " Talking to it just before the switch: " + strings.Join(others, ", ") + "."
	}
	t += "\n\nThe way back (also BEFORE installing an EmailZit older than 0.18): remove " + v.ConfPath + " and " + v.DropInPath +
		", then run systemctl daemon-reload and systemctl restart " + v.Unit + "."
	return t
}

// valkeyStays logs why Valkey keeps the loopback port - once per reason,
// not at every apply.
func (s *Server) valkeyStays(why string, args ...any) {
	if why == s.valkeyWhy {
		return
	}
	s.valkeyWhy = why
	s.Log.Warn("Valkey stays on the loopback port", append([]any{"reason", why}, args...)...)
}

// valkeyIdle says why a unit must not be restarted: switched off
// (disabled or masked) or not running. "" = enabled and running.
func (s *Server) valkeyIdle(ctx context.Context, unit string) string {
	out, err := s.Run(ctx, "systemctl", "is-enabled", unit)
	state := strings.TrimSpace(string(out))
	if i := strings.IndexByte(state, '\n'); i >= 0 {
		state = state[:i]
	}
	switch {
	case strings.HasPrefix(state, "disabled") || strings.HasPrefix(state, "masked"):
		return "the unit is " + state + " and a restart would start it again"
	case err != nil:
		return "the unit is not enabled (" + firstLine(out, err) + ")"
	}
	if out, err := s.Run(ctx, "systemctl", "is-active", unit); err != nil {
		return "the unit is not running (" + firstLine(out, err) + ")"
	}
	return ""
}

// valkeyClientRE picks the program names out of the users column of ss -p.
var valkeyClientRE = regexp.MustCompile(`\(\("([^"]{1,64})"`)

// valkeyOtherClients lists the programs other than Rspamd with a
// connection to port 6379 open right now. It is a snapshot - a website
// that connects per request may be missed - which is why the notice is
// sent in every case.
func (s *Server) valkeyOtherClients(ctx context.Context) []string {
	out, err := s.Run(ctx, "ss", "-Htnp", "state", "established", "( dport = :6379 )")
	if err != nil {
		return nil
	}
	var names []string
	for _, m := range valkeyClientRE.FindAllStringSubmatch(string(out), -1) {
		n := m[1]
		if strings.HasPrefix(n, "rspamd") || slices.Contains(names, n) {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// overridingDropIn finds a drop-in of the unit other than EmailZit's that
// sets ExecStart and is read after it (systemd reads the drop-ins of all
// its folders sorted by file name, so the last ExecStart wins). It returns
// the drop-in's path, "" when there is none.
func overridingDropIn(unit string) string {
	seen := map[string]string{}
	for _, dir := range dropInDirs {
		d := valkeyRoot + filepath.Join(dir, unit+".service.d")
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			n := e.Name()
			if _, ok := seen[n]; !ok && strings.HasSuffix(n, ".conf") {
				seen[n] = filepath.Join(d, n)
			}
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		if n > mailconf.ValkeyDropInName {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		b, err := os.ReadFile(seen[n]) // #nosec G304 -- systemd's own folders
		if err == nil && setsExecStart(string(b)) {
			return strings.TrimPrefix(seen[n], valkeyRoot)
		}
	}
	return ""
}

// setsExecStart tells whether a unit file or drop-in has an ExecStart
// line in its [Service] section.
func setsExecStart(text string) bool {
	inService := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inService = line == "[Service]"
			continue
		}
		if k, _, ok := strings.Cut(line, "="); ok && inService && strings.TrimSpace(k) == "ExecStart" {
			return true
		}
	}
	return false
}

// installedValkeySocket says which socket Valkey really listens on when
// EmailZit's drop-in is in place, whatever this apply did or did not do.
// An apply that does not move Valkey (a unit it refuses now, a failed
// group change, a failed switch put back to an older drop-in of ours) must
// still point Rspamd at the socket, or Rspamd asks a port nobody listens
// on any more and greylisting, rate limits and the Bayes data are silently
// off. "" = no drop-in of ours, one that is overridden, or no socket.
func installedValkeySocket() string {
	for _, unit := range valkeyUnits {
		// #nosec G304 -- fixed folder and names
		drop, err := os.ReadFile(valkeyRoot + filepath.Join("/etc/systemd/system", unit+".service.d", mailconf.ValkeyDropInName))
		if err != nil {
			continue
		}
		if overridingDropIn(unit) != "" {
			return ""
		}
		conf := ""
		for _, line := range strings.Split(string(drop), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok || strings.TrimSpace(k) != "ExecStart" {
				continue
			}
			for _, a := range strings.Fields(v) {
				if strings.HasPrefix(a, "/") && path.Base(a) == mailconf.ValkeyConfName {
					conf = a
				}
			}
		}
		if conf == "" {
			continue
		}
		b, err := os.ReadFile(valkeyRoot + conf) // #nosec G304 G703 -- named by our own root-owned drop-in in /etc/systemd
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == "unixsocket" && mailconf.ValidValkeySocket(f[1]) && isSocket(valkeyRoot+f[1]) {
				return f[1]
			}
		}
	}
	return ""
}

// isSocket tells whether a path is a unix socket.
func isSocket(p string) bool {
	fi, err := os.Stat(p) // #nosec G703 -- a socket path checked by ValidValkeySocket under the fixed root
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

// rspamdRedisConf is Rspamd's Valkey file (tests point it elsewhere).
var rspamdRedisConf = mailconf.RspamdLocal + "/redis.conf"

// settleValkey runs after an apply that failed. When the apply moved
// Valkey to its socket but Rspamd's file on disk does not name that
// socket (the apply put the previous files back, or never wrote them),
// Valkey goes back as well - otherwise Rspamd asks 127.0.0.1:6379 and
// nobody answers. An interrupted apply leaves both as they are: the next
// start finishes the job.
func (s *Server) settleValkey(ctx context.Context, socket string, undo func()) {
	if undo == nil || ctx.Err() != nil {
		return
	}
	b, err := os.ReadFile(rspamdRedisConf) // #nosec G304 -- fixed path
	if err == nil && bytes.Contains(b, []byte(`"`+socket+`"`)) {
		return
	}
	// the notice of the move is void: the port is back
	s.notices = slices.DeleteFunc(s.notices, func(n Notice) bool { return n.Key == valkeyNoticeKey })
	s.Log.Warn("the mail configuration was put back, so Valkey goes back to the loopback port with it", "socket", socket)
	undo()
}

// putBack restores a file to what it was before (or removes it when it
// did not exist).
func putBack(path string, old []byte, readErr error) {
	if readErr != nil {
		_ = os.Remove(path)
		return
	}
	_ = writeFile(path, old, 0o644)
}

// addNotice keeps a notice for the answer to the next apply (one per key;
// the newest wins).
func (s *Server) addNotice(n Notice) {
	s.notices = slices.DeleteFunc(s.notices, func(o Notice) bool { return o.Key == n.Key })
	s.notices = append(s.notices, n)
}
