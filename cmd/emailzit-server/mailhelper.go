package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/max-zit/emailzit/internal/backup"
	"github.com/max-zit/emailzit/internal/logfile"
	"github.com/max-zit/emailzit/internal/mailconf"
	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/mtasts"
	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/web"
)

// mailConfigTries is how often the configuration is written at start
// before it is given up on.
const mailConfigTries = 3

// mailConfigRetry is the wait between two tries (a variable, so the test
// does not have to wait seconds).
var mailConfigRetry = 2 * time.Second

// mailConfigWritten reports whether the mail configuration is in place:
// postfix.service starts only with main.cf (ConditionPathExists).
func mailConfigWritten() bool {
	_, err := os.Stat(mailconf.PostfixMain)
	return err == nil
}

// startMailConfig writes the mail configuration at start, and writes it
// again when the attempt was interrupted. The package of a new server
// restarts this service while that first write runs, which kills postfix
// in the middle of it ("postfix: signal: killed", on a fresh appliance
// every time): until this retry one lost write left the server without
// /etc/postfix/main.cf, postfix.service was skipped, dovecot and rspamd
// stayed down, and no mail flowed until an administrator saved the mail
// settings by hand. A process that is being stopped gives up at once, and
// a configuration another start wrote in the meantime counts — so the log
// of a healthy new server carries no false alarm. The files of a write that
// was interrupted stay in place (the mail helper's undo), so the next start
// writes only the rest and starts what is down.
func startMailConfig(ctx context.Context, log *slog.Logger, apply func(context.Context) error, written func() bool) error {
	var err error
	for try := 1; try <= mailConfigTries; try++ {
		if err = apply(ctx); err == nil {
			if try > 1 {
				log.Info("the mail configuration is written", "attempts", try)
			}
			return nil
		}
		if ctx.Err() != nil {
			// This service is being stopped: what the write put in place
			// stays there, and the next start writes the rest (the mail
			// helper keeps the files of an interrupted write).
			return err
		}
		if written() {
			log.Warn("the write of the mail configuration was interrupted; another start wrote it", "err", err)
			return nil
		}
		if try == mailConfigTries {
			break
		}
		log.Warn("writing the mail configuration at start failed, trying again", "attempt", try, "err", err)
		select {
		case <-ctx.Done():
			return err
		case <-time.After(mailConfigRetry):
		}
	}
	return err
}

// runMailHelper is the root mail helper service. It connects to the
// database as role root over the local socket (peer authentication), writes
// the mail configuration at start, then serves the panel.
func runMailHelper(ctx context.Context, dbURL, relay string) error {
	if os.Geteuid() != 0 {
		return errors.New("the mail helper must run as root")
	}
	out := io.Writer(os.Stdout)
	if lw, err := logfile.Open("/var/log/emailzit-helper/mail-helper.log", 0o640); err == nil {
		defer lw.Close()
		out = io.MultiWriter(os.Stdout, lw)
	}
	log := slog.New(slog.NewTextHandler(out, nil))
	if dbURL == "" {
		dbURL = "postgres:///emailzit?host=/var/run/postgresql&user=root"
	}
	db, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return err
	}
	defer db.Close()
	u, err := user.Lookup("emailzit")
	if err != nil {
		return fmt.Errorf("user emailzit: %w", err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	s := &mailhelper.Server{Log: log, DB: db, DBName: "emailzit", CertFile: "/etc/emailzit/tls/mail.crt", KeyFile: "/etc/emailzit/tls/mail.key",
		Relay: relay, VMail: "/var/vmail", AllowUID: uid}
	// the configuration as saved in the panel (defaults until then)
	req := mailhelper.Request{Action: mailhelper.ActionApply, MaxMessageMB: 50, By: "start"}
	var raw []byte
	if err := db.QueryRow(ctx, `SELECT value::text FROM settings WHERE key='mail'`).Scan(&raw); err == nil {
		var m startMail
		if json.Unmarshal(raw, &m) == nil {
			req.Hostname = m.Hostname
			req.Relay, req.RelayUser, req.RelayPassword = startRelay(m.RelayHost, m.RelayUser)
			req.ClamAV, req.IPv4Only = m.ClamAV, m.IPv4Only
			req.AllowRiskyAttachments, req.ExtraSignatures = m.AllowRisky, m.ClamAV && m.ExtraSigs
			req.AllowDMARCFailures, req.SpamhausDQS, req.SpamhausOff = m.AllowDMARC, m.SpamhausDQS, m.SpamhausOff
			for _, o := range m.OutboundIPs {
				req.OutboundIPs = append(req.OutboundIPs, mailconf.OutboundIP{Address: o.Address, HELO: o.HELO})
			}
			for _, t := range m.Routes {
				// The password is not in the settings; it is in the file only
				// root can read, the same way the relay's is.
				rt := mailconf.Route{Domain: t.Domain, Host: t.Host, Port: t.Port, User: t.User}
				if t.User != "" {
					if rt.Password = startRoutePassword(rt); rt.Password == "" {
						// without its password the route would sign in with
						// nothing; the panel leaves it out for that reason too
						continue
					}
				}
				req.Routes = append(req.Routes, rt)
			}
			if m.MaxMessageMB > 0 {
				req.MaxMessageMB = m.MaxMessageMB
			}
		}
	}
	switch err := startMailConfig(ctx, log, func(ctx context.Context) error { return s.Start(ctx, req) }, mailConfigWritten); {
	case err == nil:
	case ctx.Err() != nil:
		// The package of a new server stops this service while the first
		// write runs; the next start writes the configuration, so this is
		// no error of the server (a fresh appliance shows it every time).
		log.Warn("this service was stopped while it wrote the mail configuration; the next start finishes it", "err", err)
	default:
		log.Error("writing the mail configuration at start failed", "err", err)
	}
	if err := s.EnsureCustomerDirs(ctx); err != nil {
		log.Error("customer mail directories", "err", err)
	}
	return s.Serve(ctx, mailhelper.Socket)
}

// mailHelperInstalled reports a system with the mail helper service (the
// Linux packages); without it the panels only manage the database.
func mailHelperInstalled() bool {
	for _, p := range []string{"/etc/systemd/system/emailzit-mail-helper.service", "/usr/lib/systemd/system/emailzit-mail-helper.service", "/lib/systemd/system/emailzit-mail-helper.service"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// listenPolicy opens the policy socket inside the Postfix queue directory
// (prepared by the mail helper); nil without a mail system.
func listenPolicy() (net.Listener, error) { return listenPostfixSocket("policy") }

// listenPostfixSocket listens on a socket in PolicyDir (nil: no mail stack).
func listenPostfixSocket(name string) (net.Listener, error) {
	if _, err := os.Stat(mailhelper.PolicyDir); err != nil {
		return nil, nil
	}
	p := filepath.Join(mailhelper.PolicyDir, name)
	_ = os.Remove(p)
	l, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	// the directory admits only the group postfix; every caller is checked
	// by its user ID
	// #nosec G302 -- see above
	if err := os.Chmod(p, 0o666); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// readAuthPolicyToken is the token the mail helper shares with Dovecot ("" =
// no guard: development).
func readAuthPolicyToken() string {
	b, err := os.ReadFile("/etc/emailzit/auth-policy.token")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// restoreBackup puts a backup of the panel back (server stopped): the
// database in one transaction, then the data files. The mail helper writes
// the mail configuration and the DKIM keys again when the services start.
func restoreBackup(ctx context.Context, file, passFile, dataDir, dbURL string) error {
	pass := os.Getenv("EMAILZIT_BACKUP_PASSPHRASE")
	if passFile != "" {
		b, err := os.ReadFile(passFile) // #nosec G304 -- the administrator names the file
		if err != nil {
			return err
		}
		pass = strings.TrimRight(string(b), "\r\n")
	}
	f, err := os.Open(file) // #nosec G304 -- the administrator names the file
	if err != nil {
		return err
	}
	defer f.Close()
	m, err := backup.Restore(ctx, f, pass, dataDir, func(ctx context.Context, r io.Reader) error {
		return store.RestoreDump(ctx, dbURL, r)
	})
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	// the new server must take over the mail settings of the old one
	// (host name, limits, protection): the panel applies them at its next
	// start when it sees this mark
	// #nosec G703 -- the administrator names the data directory on the command line
	if err := os.WriteFile(filepath.Join(dataDir, web.ApplyMailMark), []byte(m.Created.UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "note: the mail configuration must be written again by hand (Settings → Mail → Save): %v\n", err)
	}
	fmt.Printf("Restored the backup of %s (EmailZit %s, %d files). Start the services now.\n",
		m.Created.Local().Format("2006-01-02 15:04"), m.ServerVersion, len(m.Files))
	if len(m.Skipped) > 0 {
		fmt.Printf("Not in the backup (the old server could not read them): %s\n", strings.Join(m.Skipped, ", "))
	}
	return nil
}

// startRelay is the smart host for the configuration written at start: host
// and user from the saved settings, the password from the helper's own
// root-only file (the panel holds it sealed).
func startRelay(host, user string) (relay, u, pass string) {
	if host == "" {
		return "", "", ""
	}
	port := "587"
	if h, p, err := net.SplitHostPort(host); err == nil {
		host, port = h, p
	}
	relay = "[" + host + "]:" + port
	if user == "" {
		return relay, "", ""
	}
	b, err := os.ReadFile(mailconf.RelayPasswordFile)
	if err != nil {
		return relay, "", "" // no login known: Postfix tries without
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.SplitN(l, " ", 2); len(f) == 2 && f[0] == relay {
			if uu, pp, ok := strings.Cut(f[1], ":"); ok && uu == user {
				return relay, uu, pp
			}
		}
	}
	return relay, "", ""
}

// startMTASTS serves the MTA-STS lookup for outgoing mail.
func startMTASTS(ctx context.Context, log *slog.Logger) {
	l, err := listenPostfixSocket("tlspolicy")
	if err != nil {
		log.Error("MTA-STS lookup not started", "err", err)
		return
	}
	if l == nil {
		return
	}
	tlsa := mtasts.TLSAChecker("127.0.0.1:53")
	s := &mtasts.Service{Log: log, AllowUID: mailhelper.PostfixUID(), PeerUID: mailhelper.PeerUID,
		// DANE only where the server resolves through the local, validating resolver
		HasTLSA: func(ctx context.Context, host string) bool {
			b, err := os.ReadFile("/etc/resolv.conf")
			return err == nil && strings.HasPrefix(string(b), "# EmailZit") && tlsa(ctx, host)
		},
		LookupMX: func(ctx context.Context, domain string) ([]string, error) {
			mx, err := net.DefaultResolver.LookupMX(ctx, domain)
			var hosts []string
			for _, m := range mx {
				hosts = append(hosts, m.Host)
			}
			return hosts, err
		}}
	go func() {
		if err := s.Serve(ctx, l); err != nil {
			log.Error("MTA-STS lookup stopped", "err", err)
		}
	}()
	log.Info("MTA-STS lookup listening", "socket", l.Addr().String())
}

// startRoutePassword reads a route's login from the file only root can
// read, the same shape startRelay uses for the relay: one line per route,
// "<nexthop> <user>:<password>".
func startRoutePassword(r mailconf.Route) string {
	b, err := os.ReadFile(mailconf.RoutePasswordFile)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.SplitN(l, " ", 2)
		if len(f) != 2 || f[0] != r.Nexthop() {
			continue
		}
		if u, p, ok := strings.Cut(f[1], ":"); ok && u == r.User {
			return p
		}
	}
	return ""
}

// startMail is the saved mail configuration as the START reads it. It has
// to carry every field of web.MailSettings that reaches the mail helper,
// because the helper writes the whole configuration from what it is given:
// a field missing here is dropped at every restart while the panel still
// shows it. TestStartMailKnowsEverySetting compares the two.
type startMail struct {
	Hostname     string `json:"hostname"`
	MaxMessageMB int    `json:"max_message_mb"`
	RelayHost    string `json:"relay_host"`
	RelayUser    string `json:"relay_user"`
	ClamAV       bool   `json:"clamav"`
	IPv4Only     bool   `json:"ipv4_only"`
	AllowRisky   bool   `json:"allow_risky_attachments"`
	ExtraSigs    bool   `json:"extra_signatures"`
	AllowDMARC   bool   `json:"allow_dmarc_failures"`
	SpamhausDQS  string `json:"spamhaus_dqs"`
	SpamhausOff  bool   `json:"spamhaus_off"`
	Routes       []struct {
		Domain string `json:"domain"`
		Host   string `json:"host"`
		Port   int    `json:"port"`
		User   string `json:"user"`
	} `json:"routes"`
	OutboundIPs []struct {
		Address string `json:"address"`
		HELO    string `json:"helo"`
	} `json:"outbound_ips"`
}
