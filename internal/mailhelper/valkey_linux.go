//go:build linux

package mailhelper

// Valkey on a unix socket (mailconf/valkey.go says why and what is
// written). The helper does it at every apply, so a server that is
// upgraded is moved at its next start, and a server that is already moved
// costs two file reads.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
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

// ensureValkey moves Valkey off the loopback port and returns the socket
// Rspamd is to use; "" means Rspamd keeps 127.0.0.1:6379 (no Valkey, a
// unit this helper does not understand, or a switch that did not work -
// then everything is put back as it was and the reason is logged). Only
// called when Rspamd is installed.
func (s *Server) ensureValkey(ctx context.Context) string {
	unit, text, ok := valkeyUnitFile()
	if !ok {
		return ""
	}
	v, err := mailconf.PlanValkey(unit, text)
	if err != nil {
		s.Log.Warn("Valkey stays on the loopback port", "unit", unit, "reason", err)
		return ""
	}
	// Rspamd has to be in the group that may open the socket. It is
	// restarted after this whenever its configuration changes, and that
	// is when it picks the group up.
	if !inGroup("_rspamd", v.Group) {
		if out, err := s.Run(ctx, "usermod", "-a", "-G", v.Group, "_rspamd"); err != nil {
			s.Log.Warn("Valkey stays on the loopback port: Rspamd cannot join its group", "group", v.Group, "err", firstLine(out, err))
			return ""
		}
	}
	conf, dropIn := valkeyRoot+v.ConfPath, valkeyRoot+v.DropInPath
	oldConf, confErr := os.ReadFile(conf)   // #nosec G304 -- path from PlanValkey
	oldDrop, dropErr := os.ReadFile(dropIn) // #nosec G304 -- path from PlanValkey
	if confErr == nil && dropErr == nil && bytes.Equal(oldConf, v.Conf) && bytes.Equal(oldDrop, v.DropIn) {
		return v.Socket // already moved
	}
	// #nosec G306 -- Valkey reads it as its own user; it holds no secret
	if err := writeFile(conf, v.Conf, 0o644); err != nil {
		s.Log.Warn("Valkey stays on the loopback port", "err", err)
		return ""
	}
	// #nosec G306 -- a systemd drop-in, readable like every unit file
	if err := writeFile(dropIn, v.DropIn, 0o644); err != nil {
		_ = os.Remove(conf)
		s.Log.Warn("Valkey stays on the loopback port", "err", err)
		return ""
	}
	back := func(why string, err error) string {
		s.Log.Error("Valkey could not be moved to its socket; it stays on the loopback port", "step", why, "err", err)
		putBack(conf, oldConf, confErr)
		putBack(dropIn, oldDrop, dropErr)
		_, _ = s.Run(ctx, "systemctl", "daemon-reload")
		_, _ = s.Run(ctx, "systemctl", "restart", unit)
		return ""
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
	for {
		if fi, err := os.Stat(valkeyRoot + v.Socket); err == nil && fi.Mode()&os.ModeSocket != 0 {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return back("socket", errors.New("the socket did not appear"))
		}
		time.Sleep(200 * time.Millisecond)
	}
	s.Log.Info("Valkey listens on a unix socket now, no longer on 127.0.0.1:6379", "socket", v.Socket, "group", v.Group)
	return v.Socket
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
