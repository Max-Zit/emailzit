//go:build linux

package mailhelper

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sys/unix"

	"github.com/max-zit/emailzit/internal/mailconf"
	"github.com/max-zit/emailzit/internal/maillog"
)

// Server is the helper service (runs as root).
type Server struct {
	Log *slog.Logger
	// DB reads what the helper must check (role root: SELECT on the
	// mail views, UPDATE of the usage columns only).
	DB *pgxpool.Pool
	// Settings are completed by the helper (database, certificates).
	DBName    string
	CertFile  string
	KeyFile   string
	Relay     string // lab: all outgoing mail to a sink
	nginxHost string // the mail host name of the last apply (nginx drop-in)
	Policy    string // policy socket
	// VMail is the root of the mail directories.
	VMail string
	// AllowUID may call besides root (the emailzit user).
	AllowUID int
	Run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	mu       sync.Mutex // one change at a time
	// last is the last applied configuration (the resolver check applies it again)
	last *Request
	// saneOn: Sanesecurity signatures wanted (last apply)
	saneOn atomic.Bool
	// valkeyWhy is the last reason Valkey kept its port (logged once)
	valkeyWhy string
	// notices wait for the answer to the next apply (under mu)
	notices []Notice
}

// Serve listens on the socket until ctx ends.
func (s *Server) Serve(ctx context.Context, path string) error {
	if s.Run == nil {
		s.Run = run
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	// A helper that was killed in the middle of checking a script would
	// leave somebody's auto-reply text lying in root's check directory.
	// It is 0700 and nobody else can read it, but there is no reason for
	// it to stay: a check that is still running belongs to a request this
	// process cannot have, because the process is only starting now.
	if err := os.RemoveAll(sieveCheckDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.Log.Warn("the leftovers of a sieve check could not be removed", "dir", sieveCheckDir, "err", err)
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer l.Close()
	// root and the group of the panel user only
	if u, err := user.LookupId(strconv.Itoa(s.AllowUID)); err == nil {
		if g, err := strconv.Atoi(u.Gid); err == nil {
			_ = os.Chown(path, 0, g)
			_ = os.Chown(filepath.Dir(path), 0, g)
		}
	}
	// #nosec G302 -- a socket: the panel's group must connect; every caller is checked by its user ID
	if err := os.Chmod(path, 0o660); err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = l.Close() }()
	go s.usageLoop(ctx)
	go s.logLoop(ctx)
	s.Log.Info("mail helper listening", "socket", path)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(ctx, c.(*net.UnixConn))
	}
}

func (s *Server) handle(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Minute))
	reply := func(err error, data ...any) {
		r := Reply{OK: err == nil}
		if err != nil {
			r.Error = err.Error()
		} else if len(data) > 0 && data[0] != nil {
			r.Data, _ = json.Marshal(data[0])
		}
		_ = json.NewEncoder(c).Encode(r)
	}
	uid, err := peerUID(c)
	if err != nil || (uid != 0 && uid != s.AllowUID) {
		s.Log.Warn("mail helper: caller refused", "uid", uid, "err", err)
		reply(errors.New("not allowed"))
		return
	}
	var req Request
	dec := json.NewDecoder(io.LimitReader(bufio.NewReader(c), 8<<20)) // an export carries its manifest
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		reply(errors.New("bad request"))
		return
	}
	if err := req.Validate(); err != nil {
		s.Log.Warn("mail helper: invalid request", "action", req.Action, "err", err)
		reply(err)
		return
	}
	// long or read-only actions run without the lock
	switch req.Action {
	case ActionExport:
		_ = c.SetDeadline(time.Now().Add(ExportTimeout))
		res, err := s.export(ctx, req)
		if err != nil {
			s.Log.Error("mail helper: export failed", "customer", req.Customer, "err", err)
		} else {
			s.Log.Info("mail helper: export", "by", req.By, "customer", req.Customer, "file", res.File, "bytes", res.Size)
		}
		reply(err, res)
		return
	case ActionImport:
		_ = c.SetDeadline(time.Now().Add(ExportTimeout))
		res, err := s.importMail(ctx, req)
		if err != nil {
			s.Log.Error("mail helper: import failed", "customer", req.Customer, "err", err)
		} else {
			s.Log.Info("mail helper: import", "by", req.By, "customer", req.Customer, "files", res.Files, "bytes", res.Bytes)
		}
		reply(err, res)
		return
	case ActionRestore:
		_ = c.SetDeadline(time.Now().Add(ExportTimeout))
		res, err := s.restoreMail(ctx, req)
		if err != nil {
			s.Log.Error("mail helper: restore failed", "mailbox", req.Local+"@"+req.Domain, "err", err)
		} else {
			s.Log.Info("mail helper: restore", "by", req.By, "mailbox", req.Local+"@"+req.Domain,
				"folder", res.Folder, "files", res.Files, "bytes", res.Bytes)
		}
		reply(err, res)
		return
	case ActionStatus:
		reply(nil, s.status(ctx))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var data any
	switch {
	case req.Action == ActionQueue && req.Op == "list":
		data, err = s.queueList(ctx)
	case req.Action == ActionApply:
		if err = s.do(ctx, req); err == nil && len(s.notices) > 0 {
			data, s.notices = ApplyResult{Notices: s.notices}, nil
		}
	case req.Action == ActionNotices:
		// what background applies kept (the panel asks every few minutes)
		if len(s.notices) > 0 {
			data, s.notices = ApplyResult{Notices: s.notices}, nil
		}
	default:
		err = s.do(ctx, req)
	}
	if err != nil {
		s.Log.Error("mail helper: request failed", "action", req.Action, "by", req.By, "err", err)
	} else if req.Action != ActionPing && req.Action != ActionNotices && !(req.Action == ActionQueue && req.Op == "list") {
		s.Log.Info("mail helper: done", "action", req.Action, "by", req.By, "customer", req.Customer, "domain", req.Domain, "local", req.Local)
	}
	reply(err, data)
}

func peerUID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return -1, err
	}
	if cerr != nil {
		return -1, cerr
	}
	return int(cred.Uid), nil
}

func (s *Server) do(ctx context.Context, r Request) error {
	switch r.Action {
	case ActionPing:
		return nil
	case ActionApply:
		return s.apply(ctx, r)
	case ActionCustomer:
		return s.customerDir(ctx, r)
	case ActionTrash:
		return s.trash(ctx, r)
	case ActionDKIM:
		return s.dkim(ctx, r)
	case ActionBan:
		return s.ban(ctx, r)
	case ActionQueue:
		return s.queueOp(ctx, r)
	case ActionCert:
		return s.installCert(ctx, r)
	case ActionSpam:
		return s.writeSpam(ctx, r)
	case ActionSieve:
		return s.writeSieve(ctx, r)
	case ActionNotice:
		return s.notice(ctx, r)
	case ActionExpunge:
		return s.expunge(ctx, r)
	case ActionShare:
		return s.share(ctx, r)
	case ActionKick:
		return s.kick(ctx, r)
	}
	return ErrUnknownAction
}

// ---- configuration

// apply writes the configuration, checks it and reloads; on any error the
// previous files are put back (undo).
func (s *Server) apply(ctx context.Context, r Request) (err error) {
	host := r.Hostname
	if host == "" {
		h, _ := os.Hostname()
		host = strings.ToLower(h)
		if !strings.Contains(host, ".") {
			host += ".localdomain"
		}
	}
	// the lab's relay (command line) wins over the panel's smart host
	relay, relayUser, relayPass := r.Relay, r.RelayUser, r.RelayPassword
	if s.Relay != "" {
		relay, relayUser, relayPass = s.Relay, "", ""
	}
	if relayUser == "" {
		// the old login goes only once the configuration without it is in
		// place: a change that fails leaves the previous one working
		defer func() {
			if err == nil {
				_ = os.Remove(mailconf.RelayPasswordFile)
			}
		}()
	}
	clam := s.clamAV(ctx, r)
	s.extraSignatures(ctx, clam && r.ExtraSignatures)
	last := r
	s.last = &last
	sysResolver := s.systemResolverPossible(ctx)
	// Valkey off the loopback port before Rspamd's files are written, so
	// redis.conf names the socket only once the socket is there - and the
	// socket that is really in place when this apply moves nothing.
	valkeySocket := ""
	if rspamdInstalled() {
		var valkeyUndo func()
		valkeySocket, valkeyUndo = s.valkeyTarget(ctx)
		// an apply that fails after the move and leaves Rspamd's old file
		// (127.0.0.1:6379) in place takes Valkey back to the port too
		defer func() {
			if err != nil {
				s.settleValkey(ctx, valkeySocket, valkeyUndo)
			}
		}()
	}
	files, err := mailconf.Render(mailconf.Settings{Hostname: host, MaxMessageMB: r.MaxMessageMB, DBName: s.DBName,
		CertFile: s.CertFile, KeyFile: s.KeyFile, Relay: relay, RelayUser: relayUser, RelayPassword: relayPass, ClamAV: clam, IPv4Only: r.IPv4Only, PolicySocket: s.policySocket(), Rspamd: rspamdInstalled(), ValkeySocket: valkeySocket,
		AuthPolicyToken: s.authPolicyToken(), Unbound: unboundInstalled(), SystemResolver: sysResolver, AllowRiskyAttachments: r.AllowRiskyAttachments, AllowDMARCFailures: r.AllowDMARCFailures, SpamhausDQS: r.SpamhausDQS, SpamhausOff: r.SpamhausOff,
		TLSPolicySocket: s.tlsPolicySocket(), OutboundIPs: presentAddrs(r.OutboundIPs), Routes: r.Routes})
	if err != nil {
		return err
	}
	// #nosec G301 -- /etc/postfix/emailzit holds no secret; Postfix reads it
	if err := os.MkdirAll(mailconf.PostfixMaps, 0o755); err != nil {
		return err
	}
	// Rspamd listens on unix sockets, not on loopback ports: the milter
	// socket lives INSIDE Postfix's chroot (smtpd is chrooted) and belongs
	// to the postfix group; the controller socket is root's alone.
	if rspamdInstalled() {
		// Rspamd has to CREATE the sockets, so the directories belong to it;
		// the milter one is group postfix, which only has to walk into it
		// (0750 gives the group r-x, not write - that is why it must be the
		// owner, not the group).
		for dir, gid := range map[string]int{
			filepath.Dir(mailconf.RspamdMilterSocket):     groupID("postfix"),
			filepath.Dir(mailconf.RspamdControllerSocket): groupID("_rspamd"),
		} {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return err
			}
			// #nosec G302 -- 0750 is the point: Rspamd owns it and Postfix
			// (the group) has to walk in; tighter would stop the milter
			if err := os.Chmod(dir, 0o750); err != nil {
				return err
			}
			_ = os.Chown(dir, userID("_rspamd"), gid)
		}
	}
	old := map[string][]byte{}
	changed, unboundChanged := false, false
	for _, f := range files {
		prev, err := os.ReadFile(f.Path)
		if err == nil {
			old[f.Path] = prev
			if bytes.Equal(prev, f.Content) {
				continue
			}
		}
		changed = true
		if dir := filepath.Dir(f.Path); dir == filepath.Dir(mailconf.RspamdDKIMMap) {
			if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
				if err := os.MkdirAll(dir, 0o750); err != nil {
					return err
				}
				_ = os.Chown(dir, 0, groupID("_rspamd"))
			}
		}
		if err := writeFile(f.Path, f.Content, os.FileMode(f.Mode)); err != nil {
			s.undo(ctx, old, files)
			return err
		}
		if strings.HasPrefix(f.Path, mailconf.PostfixMaps+"/") {
			// the maps hold no secret, but only Postfix needs them
			_ = os.Chown(f.Path, 0, groupID("postfix"))
		}
		if f.Path == mailconf.RspamdLua {
			// it carries the token of the sign-in guard (mode 0640), and
			// Rspamd reads its configuration as _rspamd
			_ = os.Chown(f.Path, 0, groupID("_rspamd"))
		}
		if f.Path == mailconf.UnboundConf {
			unboundChanged = true
		}
	}
	fixOwners()
	if unboundChanged {
		if err := s.startUnbound(ctx); err != nil {
			s.Log.Warn("local resolver", "err", err)
		}
	} else {
		// file unchanged but Unbound not running (it could not start
		// before): start it now, before the resolver decision below
		s.keepUnbound(ctx)
	}
	if unboundInstalled() {
		s.useSystemResolver(ctx, sysResolver)
	}
	if err := s.writeLocalDomains(ctx); err != nil {
		s.Log.Warn("domain list for Rspamd", "err", err)
	}
	// HostZit's nginx (when present) answers for autoconfig and MTA-STS
	s.nginxHost = host
	s.writeNginx(ctx, host)
	if !changed {
		// Every file is already what it should be, so nothing is reloaded
		// here: a service that is nevertheless down (the files of an
		// interrupted write stay in place) is started.
		s.keepMail(ctx)
		return nil
	}
	if out, err := s.Run(ctx, "postfix", "check"); err != nil {
		s.undo(ctx, old, files)
		return fmt.Errorf("postfix check: %s", firstLine(out, err))
	}
	if out, err := s.Run(ctx, "doveconf", "-n"); err != nil {
		s.undo(ctx, old, files)
		return fmt.Errorf("doveconf: %s", firstLine(out, err))
	}
	services := []string{"postfix", "dovecot"}
	for i, svc := range services {
		if out, err := s.Run(ctx, "systemctl", "reload-or-restart", svc); err != nil {
			if !s.undo(ctx, old, files) {
				return ctx.Err()
			}
			// Every service up to this one has already loaded the new
			// configuration, so each of them has to read the restored files
			// again — otherwise Postfix keeps running a configuration that is
			// no longer on disk.
			for _, done := range services[:i+1] {
				_, _ = s.Run(ctx, "systemctl", "reload-or-restart", done)
			}
			return fmt.Errorf("%s: %s", svc, firstLine(out, err))
		}
	}
	return s.afterApply(ctx)
}

// undo puts the previous configuration back after a write that failed, and
// reports whether it did. A write that was INTERRUPTED is not a write that
// failed: this service is being stopped, what is written stays, and the
// next start writes the rest and starts what is down (keepMail). Putting
// the previous state back would mean taking main.cf away from a postfix
// that is just starting, which ends as a failed unit in the log of the
// first boot of a new server (HostZit's finding of 2026-11-16; the same
// lines stand in e1's log of its installation).
func (s *Server) undo(ctx context.Context, old map[string][]byte, files []mailconf.File) bool {
	if ctx.Err() != nil {
		s.Log.Warn("writing the mail configuration was interrupted: what is written stays, and the next start writes the rest")
		return false
	}
	s.restore(old, files)
	return true
}

// keepMail starts a mail service that is not running although its
// configuration is in place. It is called only when every file already
// holds what it should, so nothing is reloaded and nothing else would
// bring the mail up before the next reboot.
func (s *Server) keepMail(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	svcs := []string{"postfix", "dovecot"}
	if rspamdInstalled() {
		svcs = append(svcs, "rspamd")
	}
	for _, svc := range svcs {
		if _, err := s.Run(ctx, "systemctl", "is-active", "--quiet", svc); err == nil {
			continue
		}
		if out, err := s.Run(ctx, "systemctl", "start", svc); err != nil {
			s.Log.Warn("a mail service is not running and did not start", "service", svc, "err", firstLine(out, err))
		}
	}
}

func (s *Server) restore(old map[string][]byte, files []mailconf.File) {
	defer fixOwners()
	for _, f := range files {
		if b, ok := old[f.Path]; ok {
			_ = writeFile(f.Path, b, os.FileMode(f.Mode))
		} else {
			_ = os.Remove(f.Path)
		}
	}
}

// writeFile replaces a file by a rename. The temporary file gets a random
// name and is created new (O_EXCL never follows a link), and its mode is set
// on the open file: a link planted under a fixed temporary name could
// otherwise make root write or chmod any file.
func writeFile(path string, b []byte, mode os.FileMode) error {
	// #nosec G301 -- configuration directories of the mail software
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// #nosec G703 -- fixed configuration paths; domain and selector names are validated
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".emailzit-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	if err := f.Chmod(mode); werr == nil {
		werr = err
	}
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		_ = os.Remove(tmp)
	}
	return werr
}

func groupID(name string) int {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(g.Gid)
	return n
}

func firstLine(out []byte, err error) string {
	t := strings.TrimSpace(string(out))
	if t == "" {
		return err.Error()
	}
	if i := strings.IndexByte(t, '\n'); i > 0 {
		t = t[:i]
	}
	if len(t) > 300 {
		t = t[:300]
	}
	return t
}

func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// #nosec G204 -- fixed program names with validated arguments
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// ---- mail directories

// customerDir creates /var/vmail/<customer> owned by the customer's own
// user; an existing directory of another owner is never taken over.
func (s *Server) customerDir(ctx context.Context, r Request) error {
	// the database must agree that this UID belongs to this customer
	var number int
	if err := s.DB.QueryRow(ctx, `SELECT number FROM customers WHERE id=$1`, r.Customer).Scan(&number); err != nil {
		return errors.New("unknown customer")
	}
	if MinUID+number != r.UID {
		return errors.New("the user ID does not belong to the customer")
	}
	dir := filepath.Join(s.VMail, r.Customer)
	st, err := os.Lstat(dir)
	if err == nil {
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || !st.IsDir() || int(sys.Uid) != r.UID {
			return errors.New("the directory exists with another owner")
		}
		return nil
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if err := os.Lchown(dir, r.UID, r.UID); err != nil {
		_ = os.Remove(dir)
		return err
	}
	return nil
}

// trash moves the mail of a deleted domain or mailbox to /var/vmail/.trash
// (kept for 7 days). It refuses while the database still has the object,
// so a compromised panel cannot remove mail of a living mailbox.
func (s *Server) trash(ctx context.Context, r Request) error {
	var n int
	q := `SELECT count(*) FROM mda_users WHERE home LIKE $1`
	pat := "/var/vmail/" + r.Customer + "/" + r.Domain + "/%"
	if r.Local != "" {
		q = `SELECT count(*) FROM mda_users WHERE home = $1`
		pat = "/var/vmail/" + r.Customer + "/" + r.Domain + "/" + r.Local
	}
	if err := s.DB.QueryRow(ctx, q, pat).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return errors.New("the mailbox still exists")
	}
	src := filepath.Join(s.VMail, r.Customer, r.Domain)
	if r.Local != "" {
		src = filepath.Join(src, r.Local)
	}
	if r.Local == "" && rspamdInstalled() {
		if err := s.setSelector(r.Domain, ""); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	dst := filepath.Join(s.VMail, ".trash", time.Now().UTC().Format("20060102T150405")+"-"+r.Customer+"-"+r.Domain)
	if r.Local != "" {
		dst += "-" + r.Local
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	// rename(2) keeps the modification time of the mail; the purge reads the
	// time out of the name, and this is the belt for it.
	now := time.Now()
	_ = os.Chtimes(dst, now, now)
	return nil
}

// ---- usage

// usageLoop stores the used storage of every mailbox (doveadm) every ten
// minutes, and empties the trash of deleted mail after 7 days.
func (s *Server) usageLoop(ctx context.Context) {
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := s.updateUsage(ctx); err != nil {
			s.Log.Warn("mailbox usage", "err", err)
		}
		s.keepClamd(ctx)
		s.mu.Lock()
		s.keepUnbound(ctx)
		s.checkResolver(ctx)
		if err := s.writeLocalDomains(ctx); err != nil {
			s.Log.Warn("domain list for Rspamd", "err", err)
		}
		s.updateSignatures(ctx)
		if s.nginxHost != "" {
			s.writeNginx(ctx, s.nginxHost) // HostZit installed later
		}
		s.mu.Unlock()
		// also catches mailboxes created while the panel could not reach the helper
		if err := s.writeSpam(ctx, Request{}); err != nil {
			s.Log.Warn("spam scripts", "err", err)
		}
		s.purgeTrash()
		t.Reset(10 * time.Minute)
	}
}

func (s *Server) updateUsage(ctx context.Context) error {
	out, err := s.Run(ctx, "doveadm", "-f", "tab", "quota", "get", "-A")
	if err != nil {
		return fmt.Errorf("doveadm: %s", firstLine(out, err))
	}
	used := map[string]int64{}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return nil
	}
	head := strings.Split(lines[0], "\t")
	col := func(name string) int {
		for i, h := range head {
			if strings.EqualFold(h, name) {
				return i
			}
		}
		return -1
	}
	cu, ct, cv := col("username"), col("type"), col("value")
	if cu < 0 || ct < 0 || cv < 0 {
		return errors.New("unexpected doveadm output")
	}
	for _, l := range lines[1:] {
		f := strings.Split(l, "\t")
		if len(f) <= max(cu, ct, cv) || !strings.EqualFold(f[ct], "STORAGE") {
			continue
		}
		kb, err := strconv.ParseInt(f[cv], 10, 64)
		if err == nil {
			used[f[cu]] = kb << 10
		}
	}
	for addr, b := range used {
		if _, err := s.DB.Exec(ctx, `UPDATE mailboxes SET used_bytes=$2, used_at=now() WHERE address=$1`, addr, b); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) purgeTrash() {
	dir := filepath.Join(s.VMail, ".trash")
	list, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, e := range list {
		info, err := e.Info()
		if err != nil {
			continue
		}
		age, ok := trashAge(e.Name(), info.ModTime().UTC(), now)
		if !ok {
			// A folder from before this version, or a name nobody wrote:
			// fall back to the modification time, which is all there is.
			age = now.Sub(info.ModTime().UTC())
		}
		if age > TrashKeep {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

// TrashKeep is how long deleted mail stays in /var/vmail/.trash.
const TrashKeep = 7 * 24 * time.Hour

// trashAge reads how long a folder has been in the trash out of the name it
// was given when it was moved there (20060102T150405-...). The modification
// time alone cannot be used: rename(2) does not touch it, so a mailbox whose
// mail had not changed for a week would be purged on the next round instead
// of after 7 days.
func trashAge(name string, mod time.Time, now time.Time) (time.Duration, bool) {
	stamp := name
	if i := strings.Index(stamp, "-"); i > 0 {
		stamp = stamp[:i]
	}
	t, err := time.ParseInLocation("20060102T150405", stamp, time.UTC)
	if err != nil {
		return 0, false
	}
	if t.After(now) {
		return 0, true
	}
	age := now.Sub(t)
	if a := now.Sub(mod); a >= 0 && a < age {
		// The folder was written after the move (an interrupted purge, mail
		// copied back): the younger of the two decides.
		age = a
	}
	return age, true
}

// Start applies the configuration once (at the start of the service).
func (s *Server) Start(ctx context.Context, r Request) error {
	if s.Run == nil {
		s.Run = run
	}
	if err := s.preparePolicyDir(); err != nil {
		s.Log.Error("policy directory", "err", err)
	}
	s.prepareFirewall(ctx)
	if err := r.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.migrateHelperState()
	if err := s.syncPublicCert(); err != nil {
		s.Log.Warn("certificate for the panel's public listener", "err", err)
	}
	return s.apply(ctx, r)
}

// EnsureCustomerDirs creates missing mail directories of all customers (at
// start: customers created while the helper was not running).
func (s *Server) EnsureCustomerDirs(ctx context.Context) error {
	rows, err := s.DB.Query(ctx, `SELECT id::text, number FROM customers WHERE status <> 'terminated'`)
	if err != nil {
		return err
	}
	type cust struct {
		id  string
		num int
	}
	var list []cust
	for rows.Next() {
		var c cust
		if err := rows.Scan(&c.id, &c.num); err != nil {
			rows.Close()
			return err
		}
		list = append(list, c)
	}
	rows.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range list {
		if err := s.customerDir(ctx, Request{Action: ActionCustomer, Customer: c.id, UID: MinUID + c.num}); err != nil {
			s.Log.Error("customer mail directory", "customer", c.id, "err", err)
		}
	}
	return nil
}

// ---- policy service, Rspamd, DKIM

// PolicyDir is where the panel's policy socket lives: inside the Postfix
// queue directory (smtpd runs chrooted there), owned by the panel user,
// readable by the group postfix.
const PolicyDir = "/var/spool/postfix/emailzit"

// tlsPolicySocket is the panel's MTA-STS lookup (socketmap) in PolicyDir.
func (s *Server) tlsPolicySocket() string {
	if _, err := os.Stat(PolicyDir); err == nil {
		return "emailzit/tlspolicy"
	}
	return ""
}

func (s *Server) policySocket() string {
	if s.Policy != "" {
		return s.Policy
	}
	if _, err := os.Stat(PolicyDir); err == nil {
		return "emailzit/policy"
	}
	return ""
}

// preparePolicyDir creates PolicyDir for the panel user.
func (s *Server) preparePolicyDir() error {
	if err := os.MkdirAll(PolicyDir, 0o750); err != nil {
		return err
	}
	return os.Chown(PolicyDir, s.AllowUID, groupID("postfix"))
}

func rspamdInstalled() bool {
	_, err := os.Stat("/usr/bin/rspamd")
	return err == nil
}

// afterApply checks and reloads Rspamd and compiles the spam filter.
func (s *Server) afterApply(ctx context.Context) error {
	// Postfix logs an error for every local delivery without it
	if _, err := os.Stat("/etc/aliases.db"); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat("/etc/aliases"); errors.Is(err, os.ErrNotExist) {
			_ = writeFile("/etc/aliases", []byte("# local system mail (EmailZit created this file)\npostmaster: root\n"), 0o644)
		}
		if out, err := s.Run(ctx, "newaliases"); err != nil {
			s.Log.Warn("newaliases", "err", firstLine(out, err))
		}
	}
	if !rspamdInstalled() {
		return nil
	}
	if err := os.MkdirAll(mailconf.RspamdDKIM, 0o750); err != nil {
		return err
	}
	_ = os.Chown(mailconf.RspamdDKIM, 0, groupID("_rspamd"))
	_ = os.Chown(filepath.Dir(mailconf.RspamdDKIM), 0, groupID("_rspamd"))
	if _, err := os.Stat(mailconf.RspamdDKIMMap); errors.Is(err, os.ErrNotExist) {
		if err := writeFile(mailconf.RspamdDKIMMap, nil, 0o644); err != nil {
			return err
		}
	}
	// files of EmailZit before 0.7 (the spam rule is now per mailbox,
	// options.inc moved to override.d)
	for _, p := range []string{"/etc/dovecot/sieve/spam.sieve", "/etc/dovecot/sieve/spam.svbin", mailconf.RspamdLocal + "/options.inc"} {
		// #nosec G304 -- fixed paths
		if b, err := os.ReadFile(p); err == nil && (strings.HasSuffix(p, ".svbin") || bytes.HasPrefix(b, []byte("# EmailZit"))) {
			_ = os.Remove(p)
		}
	}
	if out, err := s.Run(ctx, "rspamadm", "configtest"); err != nil {
		return fmt.Errorf("rspamd: %s", firstLine(out, err))
	}
	// RESTART, not reload. Rspamd keeps the sockets it is already
	// listening on across a reload, so a server upgraded from 0.16 went
	// on answering on 127.0.0.1:11332 and :11334 next to the new unix
	// sockets - the very ports this version takes away, left open to
	// every local process until somebody restarted it by hand. Seen on
	// e1 right after its upgrade on 2026-12-23: the main process had
	// been running since the 17th and both ports were still there.
	if out, err := s.Run(ctx, "systemctl", "restart", "rspamd"); err != nil {
		return fmt.Errorf("rspamd: %s", firstLine(out, err))
	}
	return nil
}

// dkim installs the signing key of a domain that exists in the database.
func (s *Server) dkim(ctx context.Context, r Request) error {
	if !rspamdInstalled() {
		return errors.New("rspamd is not installed")
	}
	var n int
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM domains WHERE name=$1`, r.Domain).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return errors.New("unknown domain")
	}
	if r.Selector == "" {
		// the record is not in the DNS: stop signing and drop the keys
		return s.setSelector(r.Domain, "")
	}
	if err := os.MkdirAll(mailconf.RspamdDKIM, 0o750); err != nil {
		return err
	}
	_ = os.Chown(mailconf.RspamdDKIM, 0, groupID("_rspamd"))
	_ = os.Chown(filepath.Dir(mailconf.RspamdDKIM), 0, groupID("_rspamd"))
	p := filepath.Join(mailconf.RspamdDKIM, r.Domain+"."+r.Selector+".key")
	if err := writeFile(p, []byte(r.Key), 0o640); err != nil {
		return err
	}
	_ = os.Chown(p, 0, groupID("_rspamd"))
	return s.setSelector(r.Domain, r.Selector)
}

// setSelector writes the domain's line in the selector map ("" removes it
// and the domain's keys).
func (s *Server) setSelector(domain, selector string) error {
	old, _ := os.ReadFile(mailconf.RspamdDKIMMap)
	var lines []string
	for _, l := range strings.Split(string(old), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] != domain {
			lines = append(lines, l)
		}
	}
	if selector != "" {
		lines = append(lines, domain+" "+selector)
	} else {
		for _, k := range domainKeys(mailconf.RspamdDKIM, domain) {
			_ = os.Remove(k)
		}
	}
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	return writeFile(mailconf.RspamdDKIMMap, []byte(content), 0o644)
}

// domainKeys lists the DKIM keys of exactly this domain in dir:
// <domain>.<selector>.key with a selector as the helper accepts it. A
// pattern like <domain>.*.key would also take another customer's keys
// (example.com.au.s1.key for example.com).
func domainKeys(dir, domain string) []string {
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var keys []string
	for _, e := range list {
		sel, ok := strings.CutPrefix(e.Name(), domain+".")
		if !ok {
			continue
		}
		if sel, ok = strings.CutSuffix(sel, ".key"); ok && selRE.MatchString(sel) {
			keys = append(keys, filepath.Join(dir, e.Name()))
		}
	}
	return keys
}

// PeerUID is the user ID of the process on the other end of a Unix socket.
func PeerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, errors.New("not a Unix socket")
	}
	return peerUID(uc)
}

// PostfixUID is the user ID of postfix (-1 if unknown).
func PostfixUID() int {
	u, err := user.Lookup("postfix")
	if err != nil {
		return -1
	}
	n, _ := strconv.Atoi(u.Uid)
	return n
}

// fixOwners gives the Postfix maps back to the group postfix (a rewrite or
// a rollback creates new files owned by root).
func fixOwners() {
	maps, _ := filepath.Glob(filepath.Join(mailconf.PostfixMaps, "*.cf"))
	g := groupID("postfix")
	for _, m := range maps {
		_ = os.Chown(m, 0, g)
		_ = os.Chmod(m, 0o640) // #nosec G302 -- the group postfix reads the maps
	}
}

// ---- brute-force guard: token shared with the panel, firewall blocks

// AuthPolicyTokenFile holds the token Dovecot sends to the panel's guard.
const AuthPolicyTokenFile = "/etc/emailzit/auth-policy.token" // #nosec G101 -- a file name, not a credential

// authPolicyToken reads (or creates) the token; the panel user may read it.
func (s *Server) authPolicyToken() string {
	if b, err := os.ReadFile(AuthPolicyTokenFile); err == nil {
		if t := strings.TrimSpace(string(b)); len(t) >= 32 {
			return t
		}
	}
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	t := hex.EncodeToString(raw[:])
	if err := writeFile(AuthPolicyTokenFile, []byte(t+"\n"), 0o640); err != nil {
		s.Log.Error("auth policy token", "err", err)
		return ""
	}
	if u, err := user.LookupId(strconv.Itoa(s.AllowUID)); err == nil {
		if g, err := strconv.Atoi(u.Gid); err == nil {
			_ = os.Chown(AuthPolicyTokenFile, 0, g)
		}
	}
	return t
}

// nftRules is EmailZit's own firewall table: blocked addresses lose the
// mail sign-in ports, the relay for the websites of a linked HostZit and
// the panels (port 25 stays open: other servers).
const nftRules = `table inet emailzit {
	set banned4 { type ipv4_addr; flags timeout; }
	set banned6 { type ipv6_addr; flags timeout; }
	chain input {
		type filter hook input priority -10; policy accept;
		ip saddr @banned4 tcp dport { 110, 143, 465, 587, 993, 995, 2587, 4190, 8444 } drop
		ip6 saddr @banned6 tcp dport { 110, 143, 465, 587, 993, 995, 2587, 4190, 8444 } drop
	}
}
`

// prepareFirewall creates the table once (nft must be installed).
func (s *Server) prepareFirewall(ctx context.Context) {
	if _, err := exec.LookPath("nft"); err != nil {
		s.Log.Warn("nft is not installed: failed sign-ins are refused by the panel, but not blocked in the firewall")
		return
	}
	if _, err := s.Run(ctx, "nft", "list", "table", "inet", "emailzit"); err == nil {
		return
	}
	p := "/run/emailzit/nft.rules"
	if err := writeFile(p, []byte(nftRules), 0o600); err != nil {
		s.Log.Error("firewall rules", "err", err)
		return
	}
	if out, err := s.Run(ctx, "nft", "-f", p); err != nil {
		s.Log.Error("firewall rules", "err", firstLine(out, err))
	}
}

// ban adds an address to the blocked set for a while.
func (s *Server) ban(ctx context.Context, r Request) error {
	if r.IP == "all" { // lift every block
		for _, set := range []string{"banned4", "banned6"} {
			if out, err := s.Run(ctx, "nft", "flush", "set", "inet", "emailzit", set); err != nil {
				return fmt.Errorf("nft: %s", firstLine(out, err))
			}
		}
		return nil
	}
	a, err := netip.ParseAddr(r.IP)
	if err != nil {
		return fmt.Errorf("not an address: %q", r.IP)
	}
	set := "banned4"
	if a.Is6() && !a.Is4In6() {
		set = "banned6"
	}
	if r.Minutes <= 0 { // lift the block; it may not be there
		out, err := s.Run(ctx, "nft", "delete", "element", "inet", "emailzit", set, fmt.Sprintf("{ %s }", a.Unmap().String()))
		if err != nil && !strings.Contains(string(out), "No such file or directory") {
			return fmt.Errorf("nft: %s", firstLine(out, err))
		}
		return nil
	}
	elem := fmt.Sprintf("{ %s timeout %dm }", a.Unmap().String(), r.Minutes)
	if out, err := s.Run(ctx, "nft", "add", "element", "inet", "emailzit", set, elem); err != nil {
		return fmt.Errorf("nft: %s", firstLine(out, err))
	}
	return nil
}

// ---- mail queue

// queueList reads the queue (postqueue -j: one JSON object per line).
func (s *Server) queueList(ctx context.Context) ([]QueueItem, error) {
	out, err := s.Run(ctx, "postqueue", "-j")
	if err != nil {
		return nil, fmt.Errorf("postqueue: %s", firstLine(out, err))
	}
	var list []QueueItem
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var q QueueItem
		if json.Unmarshal([]byte(l), &q) == nil {
			list = append(list, q)
		}
		if len(list) >= 5000 {
			break
		}
	}
	return list, nil
}

// queueOp holds, releases, deletes or retries messages.
func (s *Server) queueOp(ctx context.Context, r Request) error {
	var args []string
	switch r.Op {
	case "flush":
		out, err := s.Run(ctx, "postqueue", "-f")
		if err != nil {
			return fmt.Errorf("postqueue: %s", firstLine(out, err))
		}
		return nil
	case "hold":
		args = []string{"-h", "-"}
	case "release":
		args = []string{"-H", "-"}
	case "delete":
		args = []string{"-d", "-"}
	}
	cmd := exec.CommandContext(ctx, "postsuper", args...) // #nosec G204 -- fixed program; IDs validated
	cmd.Stdin = strings.NewReader(strings.Join(r.IDs, "\n") + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("postsuper: %s", firstLine(out, err))
	}
	return nil
}

// ---- certificate of the mail services

// installCert puts a new certificate for Postfix and Dovecot in place and
// reloads them; on a failed reload the old files come back.
func (s *Server) installCert(ctx context.Context, r Request) error {
	files := []struct {
		path string
		b    []byte
		mode os.FileMode
	}{{s.KeyFile, []byte(r.Key), 0o600}, {s.CertFile, []byte(r.Chain), 0o644}}
	old := map[string][]byte{}
	for _, f := range files {
		if b, err := os.ReadFile(f.path); err == nil { // #nosec G304 -- the fixed certificate paths of the helper
			old[f.path] = b
		}
	}
	// key and chain belong together: what was there before comes back
	// whole (each file with its own mode), and a first install leaves
	// nothing half-written behind
	restore := func() {
		for _, f := range files {
			if b, ok := old[f.path]; ok {
				_ = writeFile(f.path, b, f.mode)
			} else {
				_ = os.Remove(f.path)
			}
		}
	}
	for _, f := range files {
		if err := writeFile(f.path, f.b, f.mode); err != nil {
			restore()
			return err
		}
	}
	for _, svc := range []string{"postfix", "dovecot"} {
		if out, err := s.Run(ctx, "systemctl", "reload-or-restart", svc); err != nil {
			restore()
			// both: postfix may have loaded the new pair already
			for _, svc := range []string{"postfix", "dovecot"} {
				_, _ = s.Run(ctx, "systemctl", "reload-or-restart", svc)
			}
			return fmt.Errorf("%s: %s", svc, firstLine(out, err))
		}
	}
	if err := s.syncPublicCert(); err != nil {
		s.Log.Warn("certificate for the panel's public listener", "err", err)
	}
	// HostZit's nginx serves the same files for autoconfig and MTA-STS
	s.reloadNginxCert(ctx)
	return nil
}

// ---- delivery log

// logLoop follows the Postfix log in the journal and stores delivery
// events (restarts the follower when it ends).
func (s *Server) logLoop(ctx context.Context) {
	var p maillog.Parser
	for ctx.Err() == nil {
		if err := s.followJournal(ctx, &p); err != nil && ctx.Err() == nil {
			s.Log.Warn("delivery log", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

func (s *Server) followJournal(ctx context.Context, p *maillog.Parser) error {
	args := []string{"-f", "-n", "0", "-o", "json", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER"}
	for _, t := range []string{"postfix/qmgr", "postfix/smtp", "postfix/lmtp", "postfix/cleanup", "postfix/smtpd",
		"postfix/submission/smtpd", "postfix/submissions/smtpd", "postfix/emailzit-submit/smtpd", "postfix/postscreen", "postfix/error", "postfix/bounce"} {
		args = append(args, "-t", t)
	}
	cmd := exec.CommandContext(ctx, "journalctl", args...) // #nosec G204 -- fixed arguments
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { _ = cmd.Wait() }()
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	last := time.Now()
	for sc.Scan() {
		var rec struct {
			Message any    `json:"MESSAGE"`
			Ident   string `json:"SYSLOG_IDENTIFIER"`
			TS      string `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		msg, _ := rec.Message.(string)
		at := time.Now()
		if us, err := strconv.ParseInt(rec.TS, 10, 64); err == nil {
			at = time.UnixMicro(us)
		}
		for _, e := range p.Line(at, rec.Ident, msg) {
			if _, err := s.DB.Exec(ctx, `INSERT INTO mail_log(at, queue_id, sender, recipient, status, relay, dsn, info, outbound) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				e.At, e.QueueID, e.Sender, e.Recipient, e.Status, e.Relay, e.DSN, e.Info, e.Outbound); err != nil {
				s.Log.Warn("delivery log: store", "err", err)
			}
		}
		if time.Since(last) > time.Hour {
			last = time.Now()
			_, _ = s.DB.Exec(ctx, `DELETE FROM mail_log WHERE at < now() - interval '30 days'`)
			_, _ = s.DB.Exec(ctx, `DELETE FROM relay_log WHERE at < now() - interval '30 days'`)
		}
	}
	return sc.Err()
}

func userID(name string) int {
	u, err := user.Lookup(name)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(u.Uid)
	return n
}
