// Package web serves the EmailZit panels: the admin panel (server
// administrators), the customer panel (one customer's domains and
// mailboxes) and the mail user's own pages.
package web

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/emailzit/internal/acmecert"
	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/netacl"
	"github.com/max-zit/emailzit/internal/store"
)

// Server serves the panels.
type Server struct {
	store *store.Store
	log   *slog.Logger
	tmpl  map[string]*template.Template
	now   func() time.Time
	guard *loginGuard
	// approvalHandlers are the handlers a four-eyes approval can run, by action.
	approvalHandlers map[string]http.HandlerFunc
	// apiApprovalRunners are the API writes a four-eyes approval can run,
	// by action. They take the stored body, not a faked HTTP request.
	apiApprovalRunners map[string]apiApprovalRunner
	// jobs are running and recent exports.
	jobs jobList
	// pairLimit counts the attempts at the pairing endpoint.
	pairLimit pairingLimiter
	// pairMu makes checking and using up the pairing code one step, so
	// one code never makes two links.
	pairMu sync.Mutex
	// hosted remembers for a few minutes which domains HostZit hosts (the
	// relay asks for every message).
	hosted hostedCache
	// linkTransports are the HTTP transports of the HostZit links.
	linkTransports linkTransports
	// linkRedirects are the redirects the HostZit links answered with last
	// (shown on the page: a link follows none).
	linkRedirects linkRedirects
	// testMail remembers when a domain last sent a test message (one a
	// minute, so the page cannot be used to send more).
	testMail struct {
		sync.Mutex
		last map[string]time.Time
	}

	// MgmtACL guards the panel listener.
	MgmtACL *netacl.List
	// RunningMgmt is the listen address the server actually uses.
	RunningMgmt string
	// ListenOverride: the address comes from a command-line option.
	ListenOverride bool
	Version        string
	// SetupTokenFile holds the one-time token the first-run setup asks for.
	SetupTokenFile string
	// DevNo2FA skips the second factor (development server only).
	DevNo2FA   bool
	setupToken string
	// setupMu makes the first-run setup one step: the token is checked,
	// the first administrator created and the token cleared before another
	// request may look.
	setupMu sync.Mutex
	// DataDir is the server's data directory (the root helper's requests).
	DataDir string
	// HelperAvailable replaces the check for the root helper (tests).
	HelperAvailable func() bool
	// PublicTXT replaces the lookup of a TXT record in the public DNS
	// (the DKIM records, the proof of a domain; tests).
	PublicTXT func(ctx context.Context, domain, name string) ([]string, error)
	// Mail applies mail changes that need root (customer directories, DKIM
	// keys); nil = nothing to apply (development without a mail stack).
	Mail MailApplier
	// SystemMail sends notices to the administrators (nil = none).
	SystemMail SystemMailer
	upd        updateState
	apiRate    apiRate
	backups    backupRunner
	// acme runs the automatic certificate (Let's Encrypt)
	acme acmeState
	// localKey is the key of the HostZit on this server (localproof.go)
	localKey localKeyCache
	// PublicWeb is the -public-web mode ("auto" or "off"): who answers on port 80.
	PublicWeb string
	// routes lists the protected routes and who may use them (the role test)
	routes    []routeInfo
	apiRoutes []routeInfo // API routes and the scope each needs
}

// MailApplier is the part of the root helper the panels use.
type MailApplier interface {
	// Apply writes the server-wide mail configuration and reloads the services.
	Apply(ctx context.Context, m MailSettings) error
	// CustomerCreated makes the mail directory of a new customer.
	CustomerCreated(ctx context.Context, c *store.Customer) error
	// DKIM installs the signing key of a domain.
	DKIM(ctx context.Context, k *store.DKIMKey) error
	// DKIMOff stops signing a domain (its record is not in the DNS).
	DKIMOff(ctx context.Context, domain string) error
	// Spam rewrites the spam scripts of a customer's mailboxes (or one).
	Spam(ctx context.Context, customerID, address string) error
	// Sieve writes the personal script (the filters the mail user made and
	// the auto-reply) of a customer's mailboxes, or of one. It needs no
	// sign-in, so it works on a switched-off mailbox too, and the script is
	// compiled before it becomes the active one.
	Sieve(ctx context.Context, customerID, address string) error
	// Unban lifts a firewall block of the mail sign-in guard ("all": every one).
	Unban(ctx context.Context, ip string) error
	// Notice puts a message of the server into a mailbox (quota warning).
	Notice(ctx context.Context, address, subject, body string) error
	// Expunge deletes mail older than the given days out of Junk and
	// Trash of every mailbox (0 = leave the folder alone).
	Expunge(ctx context.Context, junkDays, trashDays int) error
	// Restore copies mail of one mailbox out of a nightly archive the
	// panel has unsealed into its restore directory, into a NEW folder of
	// that same mailbox. folder is "*" for everything, "" for the INBOX.
	Restore(ctx context.Context, customerID, address, name, folder, into string) (*mailhelper.RestoreResult, error)
	// Share gives another mailbox of the same customer the rights of a
	// folder ("" takes them away).
	Share(ctx context.Context, owner, with, folder, rights string) error
	// Trash moves the mail of a deleted domain (local empty) or mailbox
	// away to /var/vmail/.trash. The helper refuses while a row for that
	// address still exists, so it is always asked AFTER the row is gone -
	// and before a new mailbox is given the same path, where it moves a
	// leftover Maildir aside (helperorder.go, finding N2).
	Trash(ctx context.Context, customerID, domain, local string) error
	// Ping asks whether the helper is there at all. The deletions use it
	// before they remove a row, because the mail step after it cannot be
	// retried by the person once the row is gone.
	Ping(ctx context.Context) error
	// Kick cuts the IMAP and POP3 connections a mailbox already holds.
	// Switching a mailbox off only stops the NEXT sign-in; somebody
	// already connected keeps reading new mail until this is called.
	Kick(ctx context.Context, address string) error
}

// New creates the server; settings are loaded from the database.
func New(ctx context.Context, st *store.Store, log *slog.Logger) (*Server, error) {
	t, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	s := &Server{store: st, log: log, tmpl: t, now: time.Now, Version: "dev"}
	s.guard = newLoginGuard(st, func() time.Time { return s.now() })
	n, err := s.Network(ctx)
	if err != nil {
		return nil, err
	}
	mg, _ := netacl.Parse(n.MgmtAllowed)
	s.MgmtACL = netacl.NewManagement(mg)
	return s, nil
}

// SetClock replaces the clock (tests).
func (s *Server) SetClock(now func() time.Time) { s.now = now }

// SetSetupToken sets the token the first-run setup requires.
func (s *Server) SetSetupToken(tok string) {
	s.setupMu.Lock()
	s.setupToken = tok
	s.setupMu.Unlock()
}

// ---- network settings

const settingNetwork = "network"

// NetworkSettings are the panel listener and who may reach it.
type NetworkSettings struct {
	// MgmtListen is the panel address, e.g. ":8444" or "192.168.1.10:8444".
	MgmtListen string `json:"mgmt_listen"`
	// MgmtAllowed may reach the panels (loopback always may). Customers and
	// mail users reach them too, so on a hosting server this is usually
	// everyone (0.0.0.0/0, ::/0); the default is the private networks.
	MgmtAllowed []string `json:"mgmt_allowed"`
}

// DefaultListen is the panel port when nothing else is set (HostZit uses
// 8443, so both can run on one server).
const DefaultListen = ":8444"

// defaultNetwork is used until the settings are saved (a fresh copy each
// time: JSON decoding into it must not change the package defaults).
func defaultNetwork() NetworkSettings {
	return NetworkSettings{MgmtListen: DefaultListen, MgmtAllowed: append([]string(nil), netacl.DefaultManagement...)}
}

// Validate checks the listen address and the networks.
func (n *NetworkSettings) Validate() error {
	if _, _, err := splitListen(n.MgmtListen); err != nil {
		return fmt.Errorf("panel address: %w", err)
	}
	if _, err := netacl.Parse(n.MgmtAllowed); err != nil {
		return err
	}
	return nil
}

func splitListen(a string) (host string, port int, err error) {
	h, p, err := net.SplitHostPort(strings.TrimSpace(a))
	if err != nil {
		return "", 0, errors.New("use host:port or :port, e.g. :8444")
	}
	port, err = strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("the port must be 1–65535")
	}
	if h != "" {
		if _, err := netip.ParseAddr(h); err != nil {
			return "", 0, errors.New("the host must be an IP address of this server (or empty for all)")
		}
	}
	return h, port, nil
}

// Network loads the network settings.
func (s *Server) Network(ctx context.Context) (NetworkSettings, error) {
	n := defaultNetwork()
	if err := s.store.GetSetting(ctx, settingNetwork, &n); err != nil {
		return n, err
	}
	if n.Validate() != nil {
		s.log.Warn("invalid network settings in the database; using defaults")
		n = defaultNetwork()
	}
	return n, nil
}

// SaveNetwork stores the settings and applies the allow-list at once.
func (s *Server) SaveNetwork(ctx context.Context, n NetworkSettings) error {
	if err := n.Validate(); err != nil {
		return err
	}
	if err := s.store.SetSetting(ctx, settingNetwork, n); err != nil {
		return err
	}
	mg, _ := netacl.Parse(n.MgmtAllowed)
	s.MgmtACL.Set(mg)
	return nil
}

// ResetMgmtAllowList restores the default panel networks (CLI, for an
// administrator who locked themselves out).
func ResetMgmtAllowList(ctx context.Context, st *store.Store) error {
	n := defaultNetwork()
	if err := st.GetSetting(ctx, settingNetwork, &n); err != nil {
		return err
	}
	n.MgmtAllowed = append([]string(nil), netacl.DefaultManagement...)
	if n.Validate() != nil {
		n = defaultNetwork()
	}
	return st.SetSetting(ctx, settingNetwork, n)
}

// ---- security settings

const settingSecurity = "security"

// SecuritySettings control sessions and the brute-force protection.
type SecuritySettings struct {
	SessionHours int `json:"session_hours"`
	IdleMinutes  int `json:"idle_minutes"`
	// MaxAttempts failed sign-ins of one address within WindowMinutes
	// block it for BlockMinutes (doubling for repeated blocks in a day).
	MaxAttempts   int `json:"max_attempts"`
	WindowMinutes int `json:"window_minutes"`
	BlockMinutes  int `json:"block_minutes"`
	// TrustedAPIClients are single addresses of machines that call the
	// REST API: a central console, a billing system. A wrong or run-out
	// API token from such an address is not counted toward the block of
	// the address, so a stale token cannot lock the administrators out of
	// their own panel. Nothing else changes for them: the sign-in of the
	// panel and of webmail is guarded for them like for everybody else,
	// the address list of a token still holds, and a listed address may
	// only get trustedFailsPerMinute tokens wrong a minute.
	TrustedAPIClients []string `json:"trusted_api_clients,omitempty"`
}

// DefaultSecurity: the panels of a mail server are reached from
// everywhere, so sessions are short.
var DefaultSecurity = SecuritySettings{SessionHours: 8, IdleMinutes: 30, MaxAttempts: 5, WindowMinutes: 15, BlockMinutes: 30}

// Validate checks the ranges.
func (x SecuritySettings) Validate() error {
	switch {
	case x.SessionHours < 1 || x.SessionHours > 24:
		return errors.New("the session length must be 1–24 hours")
	case x.IdleMinutes < 5 || x.IdleMinutes > 1440:
		return errors.New("the inactivity timeout must be 5–1440 minutes")
	case x.MaxAttempts < 3 || x.MaxAttempts > 50:
		return errors.New("failed attempts must be 3–50")
	case x.WindowMinutes < 1 || x.WindowMinutes > 1440:
		return errors.New("the counting period must be 1–1440 minutes")
	case x.BlockMinutes < 1 || x.BlockMinutes > 10080:
		return errors.New("the block must last 1–10080 minutes")
	case len(x.TrustedAPIClients) > netacl.MaxEntries:
		return errors.New("there are too many trusted API clients")
	}
	for _, a := range x.TrustedAPIClients {
		p, err := netacl.ParsePrefix(a)
		if err != nil {
			return errors.New("a trusted API client is not an IP address: " + a)
		}
		if !p.IsSingleIP() {
			// A whole network whose wrong tokens are never counted is
			// not what this is for: name the machines themselves.
			return errors.New("write single addresses here, not a network: " + a)
		}
	}
	return nil
}

// trustedAPIClient reports whether ip is one of the trusted API clients.
func (s *Server) trustedAPIClient(ctx context.Context, ip string) bool {
	list := s.security(ctx).TrustedAPIClients
	if len(list) == 0 {
		return false
	}
	a, ok := netacl.AddrOf(ip)
	if !ok {
		return false
	}
	nets, err := netacl.Parse(list)
	if err != nil {
		return false
	}
	return netacl.Contains(nets, a)
}

func (s *Server) security(ctx context.Context) SecuritySettings {
	x := DefaultSecurity
	if err := s.store.GetSetting(ctx, settingSecurity, &x); err != nil || x.Validate() != nil {
		return DefaultSecurity
	}
	return x
}

// ---- handlers

// Handler serves the panels.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(gzipStatic(sub, http.FileServer(http.FS(sub))))))
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/static/favicon.svg", http.StatusMovedPermanently)
	})

	mux.HandleFunc("GET /setup", s.handleSetup)
	mux.HandleFunc("POST /setup", s.handleSetup)
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("GET /login/oidc", s.handleOIDCStart)
	mux.HandleFunc("GET /login/oidc/callback", s.handleOIDCCallback)
	// Sign in with HostZit: customers only (hostzitsignin.go), never the
	// company sign-in above
	mux.HandleFunc("GET /login/hostzit", s.handleSigninStart)
	mux.HandleFunc("GET /login/hostzit/callback", s.handleSigninCallback)
	mux.HandleFunc("GET /login/2fa", s.handleLogin2FA)
	mux.HandleFunc("POST /login/2fa", s.handleLogin2FA)
	mux.HandleFunc("POST /login/2fa/key/start", s.handleLoginKeyStart)
	mux.HandleFunc("POST /login/2fa/key", s.handleLoginKey)
	mux.HandleFunc("GET /login/enroll", s.handleEnroll)
	mux.HandleFunc("POST /login/enroll", s.handleEnroll)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("POST /lang", s.handleLang)
	mux.HandleFunc("GET /sso/{token}", s.handleSSO)

	// app: any panel login (staff or customer); staff: server staff
	// (admin, operator, viewer); write: may change mail objects (admin,
	// operator, customer); admin: server settings and staff accounts.
	s.routes = nil
	reg := func(pattern, who string, h http.Handler) {
		s.routes = append(s.routes, routeInfo{pattern: pattern, who: who})
		mux.Handle(pattern, h)
	}
	app := func(pattern string, h http.HandlerFunc) { reg(pattern, "app", s.requireUser(h)) }
	staff := func(pattern string, h http.HandlerFunc) { reg(pattern, "staff", s.requireUser(s.requireStaff(h))) }
	staffWrite := func(pattern string, h http.HandlerFunc) {
		reg(pattern, "staffWrite", s.requireUser(s.requireStaff(s.requireWrite(h))))
	}
	write := func(pattern string, h http.HandlerFunc) { reg(pattern, "write", s.requireUser(s.requireWrite(h))) }
	admin := func(pattern string, h http.HandlerFunc) { reg(pattern, "admin", s.requireUser(s.requireAdmin(h))) }

	app("GET /{$}", s.handleOverview)
	staff("GET /packages", s.handlePackages)
	staffWrite("POST /packages", s.handlePackageSave)
	staff("GET /packages/{id}", s.handlePackage)
	staffWrite("POST /packages/{id}", s.handlePackageSave)
	staffWrite("POST /packages/{id}/delete", s.handlePackageDelete)
	staff("GET /customers", s.handleCustomers)
	staffWrite("POST /customers", s.handleCustomerCreate)
	staff("GET /customers/{id}", s.handleCustomer)
	staffWrite("POST /customers/{id}", s.handleCustomerUpdate)
	staffWrite("POST /customers/{id}/status", s.fourEyes("customer.status", s.handleCustomerStatus))
	staffWrite("POST /customers/{id}/plans", s.handleCustomerPlan)
	staffWrite("POST /customers/{id}/logins", s.handleCustomerLogin)
	staffWrite("POST /customers/{id}/web-send", s.handleWebSend)
	staffWrite("POST /customers/{id}/spam", s.handleCustomerSpam)
	staffWrite("POST /customers/{id}/outbound", s.handleCustomerOutbound)
	staffWrite("POST /customers/{id}/export", s.handleCustomerExport)
	staffWrite("POST /customers/{id}/import", s.handleCustomerImport)
	staffWrite("GET /customers/{id}/exports/{name}", s.handleCustomerExportDownload)
	app("GET /domains", s.handleDomains)
	write("POST /domains", s.handleDomainCreate)
	app("GET /domains/{id}", s.handleDomain)
	write("POST /domains/{id}", s.handleDomainUpdate)
	write("POST /domains/{id}/verify", s.handleDomainVerify)
	write("POST /domains/claim", s.handleDomainClaim)
	write("POST /domains/take-over", s.handleDomainTakeOver)
	app("POST /domains/{id}/check", s.handleDomain)
	write("POST /domains/{id}/test", s.handleDomainTest)
	write("POST /domains/{id}/dkim", s.handleDomainDKIM)
	write("POST /domains/{id}/delete", s.fourEyes("domain.delete", s.handleDomainDelete))
	write("POST /domains/{id}/mailboxes", s.handleMailboxCreate)
	write("POST /domains/{id}/aliases", s.handleAliasCreate)
	write("POST /aliases", s.handleAliasCreate)
	app("GET /mailboxes", s.handleMailboxes)
	app("GET /mailboxes/{id}", s.handleMailbox)
	write("POST /mailboxes/{id}", s.handleMailboxUpdate)
	staffWrite("POST /mailboxes/{id}/open", s.handleMailboxOpen)
	write("POST /mailboxes/{id}/password", s.handleMailboxPassword)
	write("POST /mailboxes/{id}/password-link", s.handleMailboxPasswordLink)
	write("POST /mailboxes/{id}/reset-2fa", s.fourEyes("mailbox.reset-2fa", s.handleMailboxReset2FA))
	write("POST /mailboxes/{id}/apppasswords/{pid}/delete", s.handleMailboxAppPasswordDelete)
	write("POST /mailboxes/{id}/apppasswords/delete-all", s.handleMailboxAppPasswordsDelete)
	write("POST /mailboxes/{id}/import", s.handleMailboxImport)
	write("POST /mailboxes/{id}/spam", s.handleMailboxSpam)
	write("POST /mailboxes/{id}/share", s.handleMailboxShare)
	write("POST /mailboxes/{id}/share/delete", s.handleMailboxShareDelete)
	write("POST /mailboxes/{id}/delete", s.fourEyes("mailbox.delete", s.handleMailboxDelete))
	s.restoreRoutes(write, staff, staffWrite)
	app("GET /aliases", s.handleAliases)
	write("POST /aliases/{id}", s.handleAliasUpdate)
	write("POST /aliases/{id}/delete", s.handleAliasDelete)
	app("GET /deliveries", s.handleDeliveries)
	staff("GET /deliverability", s.handleDeliverability)
	staff("GET /queue", s.handleQueue)
	staffWrite("POST /queue", s.handleQueueAction)
	staff("GET /blacklists", s.handleBlacklists)
	staff("POST /blacklists", s.handleBlacklists)
	app("GET /docs", s.handleDocs)
	app("GET /docs/search", s.handleDocsSearch)
	app("GET /docs/{page}", s.handleDocs)
	app("GET /account", s.handleAccount)
	app("POST /account/password", s.handleAccountPassword)
	app("POST /account/recovery", s.handleAccountRecovery)
	app("POST /account/sessions/signout", s.handleAccountSignout)
	// the second factors of one's own account (0.19, finding N8)
	app("POST /account/factors/app/start", s.handleFactorAppStart)
	app("POST /account/factors/app", s.handleFactorAppAdd)
	app("POST /account/factors/key/start", s.handleFactorKeyStart)
	app("POST /account/factors/key/prove-start", s.handleFactorKeyProveStart)
	app("POST /account/factors/key", s.handleFactorKeyAdd)
	app("POST /account/factors/{fid}/rename", s.handleFactorRename)
	app("POST /account/factors/{fid}/delete", s.handleFactorDelete)
	admin("GET /users", s.handleUsers)
	admin("POST /users", s.fourEyes("user.create", s.handleUserCreate))
	admin("GET /users/{id}", s.handleUser)
	admin("POST /users/{id}", s.fourEyes("user.update", s.handleUserUpdate))
	admin("POST /users/{id}/password", s.fourEyes("user.password", s.handleUserPassword))
	admin("POST /users/{id}/reset-2fa", s.fourEyes("user.reset-2fa", s.handleUserReset2FA))
	admin("GET /audit", s.handleAudit)
	admin("GET /settings", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/settings/mail", http.StatusFound)
	})
	admin("GET /settings/mail", s.handleMailSettings)
	admin("POST /settings/mail", s.handleMailSettingsSave)
	admin("POST /settings/mail/check", s.handleMailSettingsCheck)
	admin("POST /settings/mail/channels", s.handleChannelsSave)
	admin("POST /settings/mail/channels/test", s.handleChannelsTest)
	admin("GET /settings/routes", s.handleRoutes)
	admin("POST /settings/routes", s.fourEyes("settings.route", s.handleRouteSave))
	admin("POST /settings/routes/delete", s.fourEyes("settings.route", s.handleRouteDelete))
	admin("GET /settings/certificate", s.handleCertificate)
	admin("POST /settings/certificate", s.handleCertificateSave)
	admin("POST /settings/certificate/acme", s.handleACMESave)
	admin("POST /settings/certificate/acme/fetch", s.handleACMEFetch)
	admin("GET /settings/backup", s.handleBackupSettings)
	admin("POST /settings/backup", s.handleBackupSave)
	admin("POST /settings/backup/run", s.handleBackupRun)
	admin("POST /settings/backup/test", s.handleBackupTest)
	admin("POST /settings/backup/delete", s.fourEyes("backup.delete", s.handleBackupDelete))
	admin("GET /settings/backup/file/{name}", s.handleBackupDownload)
	admin("GET /settings/hostzit", s.handleHostZit)
	admin("POST /settings/hostzit", s.handleHostZitSave)
	admin("POST /settings/hostzit/code", s.handleHostZitCode)
	admin("POST /settings/hostzit/scope", s.handleHostZitScope)
	admin("POST /settings/hostzit/unlink", s.handleHostZitUnlink)
	admin("GET /settings/connections", s.handleConnectList)
	admin("POST /settings/connections/{id}/end", s.fourEyes("connect.end", s.handleConnectEnd))
	admin("GET /settings/api", s.handleAPITokens)
	admin("POST /settings/api", s.handleAPITokenCreate)
	admin("POST /settings/api/{id}/delete", s.fourEyes("apitoken.delete", s.handleAPITokenDelete))
	admin("GET /settings/network", s.handleNetwork)
	admin("POST /settings/network", s.fourEyes("settings.network", s.handleNetworkSave))
	admin("GET /settings/signin", s.handleOIDCSettings)
	admin("POST /settings/signin", s.fourEyes("settings.signin", s.handleOIDCSettingsSave))
	admin("GET /settings/security", s.handleSecurity)
	admin("POST /settings/security", s.fourEyes("settings.security", s.handleSecuritySave))
	admin("POST /settings/security/unblock", s.handleUnblock)
	admin("POST /settings/four-eyes", s.fourEyes("settings.four-eyes", s.handleFourEyes))
	staff("GET /approvals", s.handleApprovals)
	staffWrite("POST /approvals/{id}", s.handleApprovalDecide)
	admin("GET /settings/version", s.handleVersion)
	admin("POST /settings/version/check", s.handleVersionCheck)
	admin("POST /settings/version/install", s.handleVersionInstall)
	admin("POST /settings/version/settings", s.handleVersionSettings)
	admin("POST /settings/version/hide-notice", s.handleUpdateNoticeHide)
	admin("POST /settings/timezone", s.handleTimeZone)
	admin("POST /settings/restart", s.handleRestart)
	admin("POST /settings/server-network", s.handleServerNetwork)
	admin("POST /settings/os", s.fourEyes("server.os", s.handleOS))
	admin("POST /settings/ssh", s.fourEyes("settings.ssh", s.handleSSH))

	// mail users (mailbox owners) have their own sign-in and cookie
	s.mailUserRoutes(mux)
	// the one-time page on which the owner of a new mailbox sets its
	// first password: no sign-in, the link itself is the proof
	s.setPasswordRoutes(mux)
	// CONNECT v1: the page on which an administrator connects a central
	// console with one click (the two API calls are in apiHandler)
	s.connectRoutes(mux)
	// what an approved API write runs (four eyes for a central console)
	s.registerAPIApprovals()
	s.registerRestoreApproval()

	top := http.NewServeMux()
	// mail programs ask for their settings without a session or CSRF token
	auto := http.NewServeMux()
	s.autoconfigRoutes(auto)
	// the REST API signs in with tokens only: no session, no CSRF check
	top.Handle("/api/", s.apiHandler())
	for _, p := range []string{"/.well-known/autoconfig/", "/.well-known/mta-sts.txt", "/mail/config-v1.1.xml", "/autodiscover/", "/Autodiscover/"} {
		top.Handle(p, auto)
	}
	top.HandleFunc("GET /robots.txt", robotsTxt)
	top.Handle("/", s.csrf(s.loadMailSession(s.loadSession(mux))))
	// The certificate authority asks for its challenges here through
	// HostZit's nginx. That path is outside the panel's address list: it
	// answers nothing but the tokens of an order being run.
	outer := http.NewServeMux()
	outer.Handle(acmecert.ChallengePrefix, s.acmeChallenge())
	outer.Handle("/", s.aclCheck(s.MgmtACL, top))
	return s.secure(outer)
}

// robotsTxt keeps the panel, the webmail and the sign-in pages out of search
// engines. /.well-known stays allowed: the MTA-STS policy lives there and
// outside checkers read it; a crawler finding it changes nothing.
func robotsTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = io.WriteString(w, "User-agent: *\nAllow: /.well-known/\nDisallow: /\n")
}

func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

// secure sets the security headers of every console response.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// same-origin (not no-referrer): browsers then still send a real
		// Origin header on form posts, which the CSRF check needs.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Embedder-Policy", "require-corp") // everything the console loads is its own
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		// Nothing of this server belongs in a search engine: the panel, the
		// webmail and every sign-in page are the users' doors, not pages to
		// find. Mail programs and MTA-STS checkers ignore the header.
		h.Set("X-Robots-Tag", "noindex, nofollow")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// aclCheck repeats the listener's address check per request (defense in
// depth, and the dev HTTP listener has no listener check).
func (s *Server) aclCheck(l *netacl.List, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.AllowsAddr(r.RemoteAddr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// csrf refuses state-changing requests that do not come from a page of
// this console: the Origin (or, without it, the Referer) must match the
// Host, and Sec-Fetch-Site, where sent, must be same-origin.
func (s *Server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		if !sameOrigin(r) {
			s.log.Warn("cross-site request refused", "ip", clientIP(r), "path", r.URL.Path, "origin", r.Header.Get("Origin"))
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func sameOrigin(r *http.Request) bool {
	if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" && sf != "same-origin" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	want := scheme + "://" + r.Host
	if o := r.Header.Get("Origin"); o != "" {
		return o == want
	}
	ref := r.Header.Get("Referer")
	return ref != "" && (ref == want || strings.HasPrefix(ref, want+"/"))
}

// clientIP is the address of the direct peer (no proxy support yet).
func clientIP(r *http.Request) string {
	if a, ok := netacl.AddrOf(r.RemoteAddr); ok {
		return a.String()
	}
	return r.RemoteAddr
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("request failed", "path", r.URL.Path, "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusNotFound, "notfound", &Page{Title: "Not found"})
}

func (s *Server) forbidden(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusForbidden, "forbidden", &Page{Title: "Not allowed"})
}

func pathID(r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return id, err == nil && id > 0
}

// audit records an action of the signed-in user.
func (s *Server) audit(r *http.Request, action, target, format string, args ...any) {
	name := "-"
	if u := userFrom(r); u != nil {
		name = u.Username
	}
	s.auditAs(r, name, action, target, format, args...)
}

func (s *Server) auditAs(r *http.Request, user, action, target, format string, args ...any) {
	// A customer acting on its own things is known from the request's
	// scope; staff and API calls that know the customer use auditFor.
	// userFrom is nil on an API call, so the scope is not read there.
	customer := ""
	switch u, m := userFrom(r), mailboxFrom(r); {
	case u != nil && !u.IsStaff():
		customer = u.CustomerID
	case m != nil:
		customer = m.CustomerID
	}
	s.auditFor(r, customer, user, action, target, format, args...)
}

// auditFor writes an entry that belongs to one customer, so a central
// console can ask for that customer's entries (GET /api/v1/audit) instead
// of searching the text.
func (s *Server) auditFor(r *http.Request, customerID, user, action, target, format string, args ...any) {
	detail := format
	if len(args) > 0 {
		detail = fmt.Sprintf(format, args...)
	}
	if err := s.store.AuditFor(r.Context(), customerID, user, clientIP(r), action, target, detail); err != nil {
		s.log.Error("audit log write failed", "action", action, "err", err)
	}
}

// storeErr turns a store error into a message for the user.
func storeErr(err error) string {
	switch {
	case errors.Is(err, store.ErrConflict):
		return "The name is already used."
	case errors.Is(err, store.ErrNotFound):
		return "Not found."
	}
	return err.Error()
}

// routeInfo is a protected route: app (any panel login), staff, staffWrite
// (admin, operator), write (admin, operator, customer), admin, or mail (a
// mail user's own pages).
type routeInfo struct {
	pattern, who string
	// alsoRead marks an API route that the read-only scope opens as well
	// as the scope in who.
	alsoRead bool
	// also is a second scope that opens the route (a narrow scope carved
	// out of a wide one).
	also string
}
