// Package mailconf renders the configuration of the mail software EmailZit
// runs (Postfix, Dovecot). The files hold only server-wide settings: what a
// customer changes lives in PostgreSQL, which Postfix and Dovecot read
// through views. So no customer input ever reaches a configuration file.
//
// The root helper writes the files, checks them with the programs' own
// tools and reloads the services; on an error it puts the old files back.
package mailconf

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"text/template"
)

//go:embed templates/*
var tmplFS embed.FS

// Settings are the values the templates use. They are validated before
// rendering, because they end up in configuration files.
type Settings struct {
	Hostname     string // mail.example.com
	MaxMessageMB int
	DBName       string // emailzit
	CertFile     string // full chain of the mail host name
	KeyFile      string
	// Relay sends all outgoing mail through this host ([host]:port);
	// empty = deliver directly (lab: Mailpit).
	Relay string
	// RelayUser and RelayPassword sign in at the relay (texthash file, root
	// only, TLS required).
	RelayUser, RelayPassword string
	// PolicySocket is the EmailZit policy service (sending limits);
	// empty = none yet.
	PolicySocket string // relative to the queue directory, e.g. emailzit/policy
	// AuthPolicyToken switches on the brute-force guard of the panel for
	// Dovecot sign-ins (hex token, also the hash nonce).
	AuthPolicyToken string
	// Rspamd is installed: milter, DKIM signing, spam to Junk.
	Rspamd bool
	// ValkeySocket is the unix socket Valkey listens on (valkey.go);
	// empty = the loopback port, where an older setup still has it.
	ValkeySocket string
	// ClamAV is installed and switched on: Rspamd sends every message to it.
	ClamAV bool
	// IPv4Only: mail to other servers goes over IPv4 only (the server has
	// IPv6 but its address has no PTR record; big receivers refuse such mail).
	IPv4Only bool
	// Unbound is installed: a local, validating DNS resolver on
	// 127.0.0.1:5335 for Rspamd (block lists refuse queries that come
	// through big public resolvers).
	Unbound bool
	// SystemResolver: Unbound also answers on 127.0.0.1:53 and the server
	// uses it (no other DNS server on port 53, such as HostZit's). Then
	// Postfix sees DNSSEC-validated answers and checks DANE records of the
	// servers it sends to.
	SystemResolver bool
	// AllowRiskyAttachments switches off the refusal of programs, scripts
	// and macro documents as attachments (on by default).
	AllowRiskyAttachments bool
	// AllowDMARCFailures switches off the refusal of mail that the sender's
	// own domain declares forged: a domain with DMARC p=reject says that
	// mail which passes neither SPF nor DKIM is not from it (refused by
	// default; mailing lists and forwarded mail are left alone).
	AllowDMARCFailures bool
	// TLSPolicySocket is EmailZit's MTA-STS lookup for outgoing mail
	// (socketmap, relative to the queue directory); empty = none.
	TLSPolicySocket string
	// OutboundIPs are extra addresses for outgoing mail, each with its own
	// host name (HELO, PTR); customers are assigned to one.
	OutboundIPs []OutboundIP
	// SpamhausDQS is the key of a paid Spamhaus subscription (Data Query
	// Service). With it the lists are asked as <key>.zen.dq.spamhaus.net,
	// which is what their terms require of a hosting company; without it
	// the free lists are used, and those are allowed only for low volume
	// and non-commercial use.
	SpamhausDQS string
	// SpamhausOff leaves the Spamhaus lists out altogether, for an operator
	// who has no subscription and is above their free use. The other lists
	// (SpamCop, PSBL, DNSWL) and all the rest of the protection stay on.
	SpamhausOff bool
	// Routes send the mail of single RECIPIENT domains another way: over a
	// relay the receiver accepts, or directly past the smart host. A large
	// receiver can refuse a whole address range of a hosting provider
	// (Outlook.com answers "part of their network is on our block list"),
	// and then nothing on the server helps — only another way out.
	Routes []Route
}

// Route is how the mail for one recipient domain leaves this server.
type Route struct {
	// Domain is the RECIPIENT domain, e.g. hotmail.com. Postfix looks a
	// recipient up as the whole address first and as its domain after, so
	// one row reaches every mailbox of the domain.
	Domain string
	// Host and Port are the relay; without a host the mail goes directly to
	// the domain's own servers, past a smart host that is set for everything
	// else.
	Host string
	Port int
	// User and Password sign in at the relay. With a login the mail goes
	// through a transport that requires TLS, so the password never leaves
	// the server in the clear.
	User, Password string
}

// Direct tells whether the route delivers to the domain itself.
func (r Route) Direct() bool { return r.Host == "" }

// Nexthop is the relay as Postfix writes it ([host]:port).
func (r Route) Nexthop() string { return "[" + r.Host + "]:" + strconv.Itoa(r.Port) }

// Transport is the transport_maps value of the route.
func (r Route) Transport() string {
	switch {
	case r.Direct():
		return DirectTransport + ":" + r.Domain
	case r.User != "":
		return RelayTransport + ":" + r.Nexthop()
	default:
		return DirectTransport + ":" + r.Nexthop()
	}
}

// OutboundIP is an extra sending address.
type OutboundIP struct {
	Address string // 203.0.113.5 or 2001:db8::5
	HELO    string // mail2.example.com (its PTR name)
	// Present: the address is configured on this server; otherwise the
	// transport sends from the default address (mail keeps flowing).
	Present bool
}

// Transport is the Postfix service name of an outbound address (stable,
// also computed by the database view mta_sender_transport).
func (o OutboundIP) Transport() string { return TransportName(o.Address) }

// TransportName is "ezo" + the first 10 hex digits of SHA-256 of the
// address (same as the view in migration 015).
func TransportName(addr string) string {
	h := sha256.Sum256([]byte(addr))
	return "ezo" + hex.EncodeToString(h[:])[:10]
}

// IPv6 tells whether the address is an IPv6 address.
func (o OutboundIP) IPv6() bool { return strings.Contains(o.Address, ":") }

// DANE: outgoing mail checks DANE records (needs the system resolver and
// direct delivery).
func (s *Settings) DANE() bool { return s.SystemResolver && s.Relay == "" }

// File is one rendered file.
type File struct {
	Path    string
	Mode    uint32
	Content []byte
}

var (
	hostRE      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	pathRE      = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	relayRE     = regexp.MustCompile(`^\[[a-z0-9.:-]+\](:[0-9]{1,5})?$`)
	relayCredRE = regexp.MustCompile(`^[^\s:]{1,256}$`)
	dbRE        = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	// relative to the Postfix queue directory (smtpd runs chrooted there)
	relPathRE = regexp.MustCompile(`^[a-z]+/[a-z-]+$`)
	tokenRE   = regexp.MustCompile(`^[0-9a-f]{32,128}$`)
	// a Spamhaus Data Query Service key (it becomes part of a host name)
	dqsRE = regexp.MustCompile(`^[a-z0-9]{8,64}$`)
)

// Validate checks every value that goes into a file.
func (s *Settings) Validate() error {
	switch {
	case !hostRE.MatchString(s.Hostname) || len(s.Hostname) > 253:
		return errors.New("invalid host name")
	case s.MaxMessageMB < 1 || s.MaxMessageMB > 200:
		return errors.New("invalid message size")
	case !dbRE.MatchString(s.DBName):
		return errors.New("invalid database name")
	case s.SpamhausDQS != "" && !dqsRE.MatchString(s.SpamhausDQS):
		return errors.New("invalid Spamhaus key")
	case !pathRE.MatchString(s.CertFile) || !pathRE.MatchString(s.KeyFile):
		return errors.New("invalid certificate path")
	case s.Relay != "" && !relayRE.MatchString(s.Relay):
		return errors.New("invalid relay host")
	case s.RelayUser != "" && (s.Relay == "" || !relayCredRE.MatchString(s.RelayUser) || s.RelayPassword == "" || len(s.RelayPassword) > 256 || strings.ContainsAny(s.RelayPassword, "\r\n\x00")):
		return errors.New("invalid relay login")
	case s.AuthPolicyToken != "" && !tokenRE.MatchString(s.AuthPolicyToken):
		return errors.New("invalid auth policy token")
	case s.PolicySocket != "" && !relPathRE.MatchString(s.PolicySocket):
		return errors.New("invalid policy socket")
	case s.TLSPolicySocket != "" && !relPathRE.MatchString(s.TLSPolicySocket):
		return errors.New("invalid TLS policy socket")
	case len(s.OutboundIPs) > 64:
		return errors.New("too many outbound addresses")
	case len(s.Routes) > 64:
		return errors.New("too many routes")
	}
	route := map[string]bool{}
	for _, r := range s.Routes {
		switch {
		case !hostRE.MatchString(r.Domain) || len(r.Domain) > 253 || route[r.Domain]:
			return errors.New("invalid route domain")
		case r.Host != "" && !relayRE.MatchString(r.Nexthop()):
			return errors.New("invalid route relay")
		case r.Host != "" && (r.Port < 1 || r.Port > 65535):
			return errors.New("invalid route port")
		case r.User != "" && (r.Host == "" || !relayCredRE.MatchString(r.User) || r.Password == "" || len(r.Password) > 256 || strings.ContainsAny(r.Password, "\r\n\x00")):
			return errors.New("invalid route login")
		}
		route[r.Domain] = true
	}
	seen := map[string]bool{}
	for _, o := range s.OutboundIPs {
		ip, err := netip.ParseAddr(o.Address)
		if err != nil || ip.Zone() != "" || ip.String() != o.Address || !ip.IsGlobalUnicast() || seen[o.Address] {
			return errors.New("invalid outbound address")
		}
		if !hostRE.MatchString(o.HELO) || len(o.HELO) > 253 {
			return errors.New("invalid host name of an outbound address")
		}
		seen[o.Address] = true
	}
	return nil
}

// Postfix and Dovecot configuration files.
const (
	PostfixMain   = "/etc/postfix/main.cf"
	PostfixMaster = "/etc/postfix/master.cf"
	PostfixMaps   = "/etc/postfix/emailzit"
	// RelayPasswordFile holds the smart host login (root only).
	RelayPasswordFile = "/etc/postfix/emailzit/relay_passwd" // #nosec G101 -- a file path, not a password
	// NullSenderFile refuses MAIL FROM:<> on the submission ports: Postfix
	// does not apply reject_sender_login_mismatch to a null sender, so
	// without this a signed-in mailbox could put any From header on the
	// message and have it DKIM-signed with that domain's key.
	NullSenderFile = "/etc/postfix/emailzit/null_sender"
	// RouteFile holds the way out of single recipient domains; it is read
	// through proxymap, because trivial-rewrite is chrooted.
	RouteFile = "/etc/postfix/emailzit/routes"
	// RoutePasswordFile holds the logins of the routes (root only).
	RoutePasswordFile = "/etc/postfix/emailzit/routes_passwd" // #nosec G101 -- a file path, not a password
	// DirectTransport delivers past a smart host and without a login;
	// RelayTransport signs in at a relay and insists on TLS.
	DirectTransport = "ezdirect"
	RelayTransport  = "ezrelay"
	// PostfixOpenSSL holds the TLS settings main.cf cannot express.
	PostfixOpenSSL = "/etc/postfix/emailzit/openssl.cnf"
	DovecotConf    = "/etc/dovecot/dovecot.conf"
)

// Render returns every file for the settings.
func Render(s Settings) ([]File, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	data := struct {
		Settings
		MaxBytes          int
		RelayPasswordFile string
		RelayWrapper      bool // port 465: TLS from the start
		OpenSSLConf       string
		DANE              bool
		SenderTransports  bool // extra outbound addresses (only without a smart host)
		RouteFile         string
		RoutePasswordFile string
		DirectTransport   string
		RelayTransport    string
	}{s, s.MaxMessageMB << 20, RelayPasswordFile, strings.HasSuffix(s.Relay, ":465"), PostfixOpenSSL, s.DANE(), len(s.OutboundIPs) > 0 && s.Relay == "",
		RouteFile, RoutePasswordFile, DirectTransport, RelayTransport}
	out := []File{
		{Path: PostfixMain, Mode: 0o644, Content: nil},
		{Path: PostfixMaster, Mode: 0o644},
		// dovecot.conf and the Rspamd Lua file carry the token of the
		// sign-in guard, so they are NOT world-readable: a local user who
		// read it could report failed sign-ins for any address and get it
		// blocked, or ask which addresses a login may send as. Dovecot
		// reads its configuration as root; the helper gives the Lua file
		// to the _rspamd group below.
		{Path: DovecotConf, Mode: 0o640},
	}
	names := []string{"main.cf", "master.cf", "dovecot.conf"}
	for i, n := range names {
		b, err := render(n, data)
		if err != nil {
			return nil, err
		}
		out[i].Content = b
	}
	// lookup tables: read-only role "postfix" over the local socket
	for _, m := range []struct{ name, query string }{
		{"domains", `SELECT 1 FROM mta_domains WHERE name = '%s'`},
		{"mailboxes", `SELECT 1 FROM mta_mailboxes WHERE address = '%s'`},
		{"aliases", `SELECT destinations FROM mta_aliases WHERE address = '%s'`},
		{"senders", `SELECT login FROM mta_sender_logins WHERE sender = '%s'`},
		{"transport", `SELECT transport FROM mta_transport WHERE address = '%s'`},
		// port 25: nobody may use a domain of this server as sender without
		// signing in (on submission); the lookup key is the sender's domain
		{"localsender", `SELECT 'REJECT Sign in to send from this domain' FROM mta_domains WHERE name = '%s'`},
		// extra outbound address of the sender domain's customer (%d: the domain
		// of the key, which is an address or @domain)
		{"sendertransport", `SELECT transport FROM mta_sender_transport WHERE domain = '%d'`},
	} {
		var b bytes.Buffer
		fmt.Fprintf(&b, "# EmailZit: written by the root helper; changes are overwritten.\nhosts = unix:/var/run/postgresql\nuser = postfix\npassword =\ndbname = %s\nquery = %s\n", s.DBName, m.query)
		// postfix reads them as root before dropping privileges, 0640
		out = append(out, File{Path: PostfixMaps + "/" + m.name + ".cf", Mode: 0o640, Content: b.Bytes()})
	}
	out = append(out, File{Path: PostfixOpenSSL, Mode: 0o644, Content: []byte(postfixOpenSSL)})
	// The access map that refuses the null sender; Postfix looks the empty
	// sender up as the literal "<>" (access(5)).
	out = append(out, File{Path: NullSenderFile, Mode: 0o644,
		Content: []byte("# EmailZit: written by the root helper; changes are overwritten.\n<>\tREJECT 5.7.1 An empty sender is not accepted on this port\n")})
	if s.RelayUser != "" {
		// the relay's login, readable by root only; Postfix reads it before
		// dropping privileges
		out = append(out, File{Path: RelayPasswordFile, Mode: 0o600, Content: []byte("# EmailZit: written by the root helper.\n" + s.Relay + " " + s.RelayUser + ":" + s.RelayPassword + "\n")})
	}
	// The routes of single recipient domains. Both files are always written,
	// empty when there is no route, so the configuration that names them
	// never points at a missing file.
	var rb, pb bytes.Buffer
	rb.WriteString("# EmailZit: written by the root helper; changes are overwritten.\n")
	pb.WriteString("# EmailZit: written by the root helper.\n")
	for _, r := range s.Routes {
		fmt.Fprintf(&rb, "%s %s\n", r.Domain, r.Transport())
		if r.User != "" {
			fmt.Fprintf(&pb, "%s %s:%s\n", r.Nexthop(), r.User, r.Password)
		}
	}
	out = append(out,
		File{Path: RouteFile, Mode: 0o644, Content: rb.Bytes()},
		File{Path: RoutePasswordFile, Mode: 0o600, Content: pb.Bytes()},
	)
	if s.Unbound {
		b, err := render("unbound.conf", data)
		if err != nil {
			return nil, err
		}
		out = append(out, File{Path: UnboundConf, Mode: 0o644, Content: b})
	}
	if s.Rspamd {
		rf, err := rspamdFiles(s)
		if err != nil {
			return nil, err
		}
		out = append(out, rf...)
	}
	return out, nil
}

func render(name string, data any) ([]byte, error) {
	t, err := template.New(path.Base(name)).Option("missingkey=error").ParseFS(tmplFS, "templates/"+name)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, data); err != nil {
		return nil, err
	}
	if strings.Contains(b.String(), "<no value>") {
		return nil, fmt.Errorf("%s: missing value", name)
	}
	return b.Bytes(), nil
}

// Rspamd and Sieve files (written when Settings.Rspamd is set).
const (
	RspamdLocal    = "/etc/rspamd/local.d"
	RspamdOverride = "/etc/rspamd/override.d"
	// RspamdAntivirus switches the ClamAV scan on (removed when it is off).
	RspamdAntivirus = "/etc/rspamd/local.d/antivirus.conf"
	RspamdDKIM      = "/etc/rspamd/emailzit/dkim"
	RspamdDKIMMap   = "/etc/rspamd/emailzit/dkim_selectors.map"
	// RspamdLocalDomains lists the mail domains of this server as regular
	// expressions (written by the mail helper), for the display name check.
	RspamdLocalDomains = "/etc/rspamd/emailzit/local_domains.map"
	// RspamdRiskyMap holds the refused attachment types (one regular expression).
	RspamdRiskyMap = "/etc/rspamd/emailzit/risky_extensions.map"
	// RspamdMilterSocket is where Postfix hands messages to Rspamd, and
	// RspamdControllerSocket is Rspamd's own control endpoint. Both are
	// unix sockets with group rights, not loopback ports: on a server that
	// also runs HostZit every hosting account shares 127.0.0.1, so a
	// loopback port is open to every website on the machine.
	// Inside Postfix's chroot (/var/spool/postfix), because smtpd runs
	// chrooted: main.cf names it relative to that root.
	RspamdMilterSocket     = "/var/spool/postfix/rspamd/milter.sock"
	RspamdControllerSocket = "/run/rspamd/controller.sock"
	// RspamdLua is the rule that keeps a signed-in mail user to its own
	// From address; Rspamd loads this file by itself.
	RspamdLua = "/etc/rspamd/rspamd.local.lua"
	// SenderCheck is where that rule asks the EmailZit server (the same
	// loopback listener and token as Dovecot's sign-in guard).
	SenderCheck = "127.0.0.1:10032"
	// UnboundConf is the local DNS resolver's settings.
	UnboundConf = "/etc/unbound/unbound.conf.d/emailzit.conf"
	// MailboxSpamSieve is each mailbox's spam script (written by the mail
	// helper from the mailbox's and the customer's spam settings),
	// relative to the mail home.
	MailboxSpamSieve = ".emailzit/spam.sieve"
)

// rspamdFiles are written whenever Rspamd is installed; their contents
// follow the settings, so switching something off rewrites the file
// instead of leaving an old one behind (antivirus.conf alone is removed).
func rspamdFiles(s Settings) ([]File, error) {
	names := []string{"dkim_signing.conf", "arc.conf", "redis.conf", "actions.conf", "milter_headers.conf", "worker-proxy.inc", "worker-controller.inc", "options.inc",
		"multimap.conf", "composites.conf", "settings.conf", "force_actions.conf", "phishing.conf", "rbl.conf"}
	data := struct {
		Settings
		RiskyMap               string
		LocalDomainsMap        string
		SenderCheck            string
		SenderPath             string
		RspamdMilterSocket     string
		RspamdControllerSocket string
	}{s, RspamdRiskyMap, RspamdLocalDomains, SenderCheck, "/sender", RspamdMilterSocket, RspamdControllerSocket}
	var out []File
	for _, n := range names {
		b, err := render("rspamd/"+n, data)
		if err != nil {
			return nil, err
		}
		dir := RspamdLocal
		if n == "options.inc" {
			dir = RspamdOverride // local.d would keep Rspamd's private networks as local
		}
		out = append(out, File{Path: dir + "/" + n, Mode: 0o644, Content: b})
	}
	out = append(out, File{Path: RspamdRiskyMap, Mode: 0o644,
		Content: []byte("# EmailZit: risky attachment types (written by the root helper)\n/^(" + strings.Join(RiskyExtensions, "|") + ")$/i\n")})
	// The rule that keeps a signed-in mail user to its own From address.
	// It needs the token of the loopback listener; without one there is
	// nothing to ask, so the file is written empty instead of asking an
	// address that answers nobody.
	lua := []byte("-- EmailZit: the sender check is off (no token for the local listener).\n")
	if s.AuthPolicyToken != "" {
		b, err := render("rspamd/emailzit.lua", data)
		if err != nil {
			return nil, err
		}
		lua = b
	}
	out = append(out, File{Path: RspamdLua, Mode: 0o640, Content: lua})
	if s.ClamAV {
		for _, n := range []string{"antivirus.conf", "antivirus_group.conf"} {
			b, err := render("rspamd/"+n, data)
			if err != nil {
				return nil, err
			}
			out = append(out, File{Path: RspamdLocal + "/" + n, Mode: 0o644, Content: b})
		}
	}
	return out, nil
}

// RiskyExtensions are refused as attachments (also inside archives):
// programs, scripts, shortcuts, disk images and Office files with macros.
// Nobody needs to mail these; they are how most ransomware arrives.
var RiskyExtensions = []string{
	"ade", "adp", "app", "application", "appx", "appxbundle", "bas", "bat", "chm", "cmd", "com", "cpl", "diagcab", "dll",
	"docm", "dotm", "exe", "gadget", "hlp", "hta", "img", "inf", "ins", "iso", "isp", "jar", "js", "jse", "lnk", "mde", "msc",
	"msi", "msix", "msixbundle", "msp", "mst", "pif", "potm", "ppam", "ppsm", "pptm", "ps1", "ps1xml", "ps2", "psc1", "psd1", "psm1",
	"reg", "scf", "scr", "sct", "settingcontent-ms", "shb", "shs", "sldm", "url", "vb", "vbe", "vbs", "vhd", "vhdx", "ws", "wsc",
	"wsf", "wsh", "xlam", "xll", "xlsm", "xltm",
}

// postfixOpenSSL is read by Postfix (tls_config_file, section "postfix"):
// TLS 1.2 handshakes sign only with SHA-2 (testssl.sh flags SHA-1/SHA-224).
const postfixOpenSSL = `# EmailZit: written by the root helper; changes are overwritten.
postfix = postfix_settings

[postfix_settings]
ssl_conf = postfix_ssl

[postfix_ssl]
system_default = postfix_tls

[postfix_tls]
SignatureAlgorithms = ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:RSA+SHA256:RSA+SHA384:RSA+SHA512
`
