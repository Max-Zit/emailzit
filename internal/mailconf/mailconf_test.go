package mailconf

import (
	"bytes"
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	s := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit", CertFile: "/etc/emailzit/tls/mail.crt",
		KeyFile: "/etc/emailzit/tls/mail.key", Relay: "[192.168.1.5]:1025"}
	files, err := Render(s)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Path] = string(f.Content)
	}
	main := got[PostfixMain]
	for _, want := range []string{"myhostname = mail.example.com", "message_size_limit = 26214400", "relayhost = [192.168.1.5]:1025",
		"smtpd_sasl_auth_enable = no", "reject_unauth_destination", "localsender.cf"} {
		if !strings.Contains(main, want) {
			t.Errorf("main.cf lacks %q", want)
		}
	}
	if strings.Contains(main, "permit_mynetworks") {
		t.Error("port 25 trusts mynetworks")
	}
	if !strings.Contains(got[PostfixMaster], "reject_sender_login_mismatch") || !strings.Contains(got[PostfixMaster], "smtpd_tls_wrappermode=yes") {
		t.Error("submission without sender check or 465")
	}
	if !strings.Contains(got[DovecotConf], "ssl = required") || !strings.Contains(got[DovecotConf], "mda_logins") {
		t.Error("dovecot.conf")
	}
	// The list of the shared folders belongs to the customer (two levels
	// above a mailbox home). One file for the whole server would have to
	// be written by root and would show every customer the addresses of
	// the others.
	if !strings.Contains(got[DovecotConf], "path = %{home}/../../shared-mailboxes") {
		t.Error("the list of shared mailboxes is not per customer")
	}
	for _, want := range []string{"acl_driver = vfile", "imap_acl = yes", "namespace shared {", "prefix = shared/$user/"} {
		if !strings.Contains(got[DovecotConf], want) {
			t.Errorf("dovecot.conf lacks %q", want)
		}
	}
	if !strings.Contains(got[PostfixMaps+"/localsender.cf"], "REJECT") {
		t.Error("localsender map")
	}
}

// Values that would break out of a configuration line are refused.
func TestRenderRefusesInjection(t *testing.T) {
	base := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit", CertFile: "/a", KeyFile: "/b"}
	for name, mod := range map[string]func(*Settings){
		"host newline": func(s *Settings) { s.Hostname = "mail.example.com\nrelayhost = evil" },
		"host space":   func(s *Settings) { s.Hostname = "mail example.com" },
		"relay":        func(s *Settings) { s.Relay = "evil.example.com" },
		"cert":         func(s *Settings) { s.CertFile = "/a b" },
		"db":           func(s *Settings) { s.DBName = "x; drop" },
		"size":         func(s *Settings) { s.MaxMessageMB = 0 },
		"policy":       func(s *Settings) { s.PolicySocket = "/abs/olute" },
	} {
		s := base
		mod(&s)
		if _, err := Render(s); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRenderRelay(t *testing.T) {
	s := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit", CertFile: "/a", KeyFile: "/b",
		Relay: "[smtp.provider.example]:465", RelayUser: "acct@provider.example", RelayPassword: "p w:#x"}
	files, err := Render(s)
	if err != nil {
		t.Fatal(err)
	}
	var main, cred string
	var mode uint32
	for _, f := range files {
		switch f.Path {
		case PostfixMain:
			main = string(f.Content)
		case RelayPasswordFile:
			cred, mode = string(f.Content), f.Mode
		}
	}
	for _, want := range []string{"relayhost = [smtp.provider.example]:465", "smtp_sasl_password_maps = texthash:" + RelayPasswordFile, "smtp_tls_security_level = encrypt", "smtp_tls_wrappermode = yes"} {
		if !strings.Contains(main, want) {
			t.Fatalf("main.cf misses %q", want)
		}
	}
	if mode != 0o600 || !strings.Contains(cred, "\n[smtp.provider.example]:465 acct@provider.example:p w:#x\n") {
		t.Fatalf("credentials %o %q", mode, cred)
	}
	// without a login: no SASL, no file
	s.RelayUser, s.RelayPassword = "", ""
	files, _ = Render(s)
	for _, f := range files {
		if f.Path == RelayPasswordFile || (f.Path == PostfixMain && strings.Contains(string(f.Content), "smtp_sasl_auth_enable")) {
			t.Fatal("login written without one")
		}
	}
	for _, bad := range []Settings{
		{RelayUser: "a b", RelayPassword: "x"},
		{RelayUser: "a", RelayPassword: "x\nrelayhost = evil"},
		{RelayUser: "a", RelayPassword: ""},
	} {
		b := s
		b.RelayUser, b.RelayPassword = bad.RelayUser, bad.RelayPassword
		if _, err := Render(b); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestRenderClamAV(t *testing.T) {
	s := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit", CertFile: "/a", KeyFile: "/b", Rspamd: true}
	has := func() bool {
		files, err := Render(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if f.Path == RspamdAntivirus {
				return strings.Contains(string(f.Content), `symbol = "CLAM_VIRUS"`)
			}
		}
		return false
	}
	if has() {
		t.Fatal("antivirus without ClamAV")
	}
	s.ClamAV = true
	if !has() {
		t.Fatal("no antivirus with ClamAV")
	}
}

func renderMap(t *testing.T, s Settings) map[string]string {
	t.Helper()
	files, err := Render(s)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Path] = string(f.Content)
	}
	return got
}

func TestRenderProtection(t *testing.T) {
	s := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit", CertFile: "/a", KeyFile: "/b", Rspamd: true, ClamAV: true, Unbound: true}
	got := renderMap(t, s)
	mm := got[RspamdLocal+"/multimap.conf"]
	if !strings.Contains(mm, "EMAILZIT_RISKY_ATTACHMENT") || !strings.Contains(got[RspamdRiskyMap], "|exe|") || !strings.Contains(got[RspamdRiskyMap], "|docm|") {
		t.Errorf("risky attachments not refused:\n%s", mm)
	}
	if !strings.Contains(got[RspamdOverride+"/options.inc"], `nameserver = ["127.0.0.1:5335"]`) {
		t.Error("Rspamd does not use the local resolver")
	}
	if u := got[UnboundConf]; !strings.Contains(u, "127.0.0.1@5335") || strings.Contains(u, "@53\n") {
		t.Errorf("unbound.conf:\n%s", u)
	}
	if !strings.Contains(got[RspamdLocal+"/settings.conf"], "authenticated = true") || !strings.Contains(got[RspamdLocal+"/force_actions.conf"], "CLAM_VIRUS") {
		t.Error("outbound settings or virus refusal missing")
	}
	main, master := got[PostfixMain], got[PostfixMaster]
	if !strings.Contains(master, "postscreen") || !strings.Contains(main, "zen.spamhaus.org=127.0.0.[2..11]*3") {
		t.Error("postscreen missing")
	}
	if strings.Contains(main, "dane") || strings.Contains(main, "sender_dependent_default_transport_maps =") {
		t.Error("DANE or sender transports without being asked for")
	}
	fa := got[RspamdLocal+"/force_actions.conf"]
	if !strings.Contains(fa, "DMARC_POLICY_REJECT") || !strings.Contains(fa, "DMARC_POLICY_QUARANTINE") || !strings.Contains(fa, "!MAILLIST") {
		t.Errorf("forged senders not refused:\n%s", fa)
	}
	s.AllowRiskyAttachments = true
	s.AllowDMARCFailures = true
	got = renderMap(t, s)
	if strings.Contains(got[RspamdLocal+"/multimap.conf"], "EMAILZIT_RISKY_ATTACHMENT") {
		t.Error("attachments refused although allowed")
	}
	if strings.Contains(got[RspamdLocal+"/force_actions.conf"], "DMARC_POLICY_REJECT") {
		t.Error("DMARC failures refused although allowed")
	}
}

func TestRenderDANEAndOutbound(t *testing.T) {
	s := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit", CertFile: "/a", KeyFile: "/b", Unbound: true, SystemResolver: true,
		TLSPolicySocket: "emailzit/tlspolicy",
		OutboundIPs:     []OutboundIP{{Address: "203.0.113.5", HELO: "mail2.example.com", Present: true}, {Address: "2001:db8::5", HELO: "mail3.example.com"}}}
	got := renderMap(t, s)
	main, master := got[PostfixMain], got[PostfixMaster]
	for _, want := range []string{"smtp_tls_security_level = dane", "smtp_dns_support_level = dnssec", "smtp_tls_policy_maps = socketmap:unix:emailzit/tlspolicy:mtasts",
		"sender_dependent_default_transport_maps = proxy:pgsql:/etc/postfix/emailzit/sendertransport.cf"} {
		if !strings.Contains(main, want) {
			t.Errorf("main.cf lacks %q", want)
		}
	}
	tr := TransportName("203.0.113.5")
	if !strings.Contains(master, tr+" unix") || !strings.Contains(master, "smtp_bind_address=203.0.113.5") || !strings.Contains(master, "smtp_helo_name=mail2.example.com") {
		t.Errorf("outbound transport:\n%s", master)
	}
	if strings.Contains(master, "smtp_bind_address6=2001:db8::5") {
		t.Error("an address that is not on the server is bound")
	}
	if !strings.Contains(got[UnboundConf], "127.0.0.1@53") {
		t.Error("system resolver not on port 53")
	}
	// a smart host: no DANE, no MTA-STS map, no own addresses
	s.Relay = "[192.168.1.5]:1025"
	main = renderMap(t, s)[PostfixMain]
	if strings.Contains(main, "= dane") || strings.Contains(main, "smtp_tls_policy_maps") || strings.Contains(main, "sender_dependent_default_transport_maps =") {
		t.Error("smart host with DANE, MTA-STS or own addresses")
	}
	for _, bad := range []OutboundIP{{Address: "127.0.0.2", HELO: "a.example.com"}, {Address: "203.0.113.5", HELO: "x\nrelayhost = evil"}, {Address: "203.0.113.5 ", HELO: "a.example.com"}} {
		b := s
		b.OutboundIPs = []OutboundIP{bad}
		if _, err := Render(b); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// A route sends the mail of one recipient domain another way: directly
// past the smart host, over a relay without a login, or over a relay this
// server signs in at. The receiver's own refusal (a provider that blocks
// the whole address range) is nothing the server can mend, so the way out
// has to be changeable per domain.
func TestRenderRoutes(t *testing.T) {
	base := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit",
		CertFile: "/etc/emailzit/tls/mail.crt", KeyFile: "/etc/emailzit/tls/mail.key"}

	t.Run("every kind of route is written", func(t *testing.T) {
		s := base
		s.Relay, s.RelayUser, s.RelayPassword = "[smart.example.net]:587", "smart", "pw"
		s.Routes = []Route{
			{Domain: "hotmail.com", Host: "relay.example.net", Port: 587, User: "me", Password: "secret"},
			{Domain: "example.org"},
			{Domain: "intern.example.com", Host: "10.0.0.5", Port: 25},
		}
		files, err := Render(s)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]File{}
		for _, f := range files {
			got[f.Path] = f
		}
		routes := string(got[RouteFile].Content)
		for _, want := range []string{
			"hotmail.com ezrelay:[relay.example.net]:587",
			"example.org ezdirect:example.org",
			"intern.example.com ezdirect:[10.0.0.5]:25",
		} {
			if !strings.Contains(routes, want) {
				t.Errorf("the routes file lacks %q:\n%s", want, routes)
			}
		}
		if got[RouteFile].Mode != 0o644 {
			t.Errorf("the routes file has mode %o", got[RouteFile].Mode)
		}
		pw := string(got[RoutePasswordFile].Content)
		if !strings.Contains(pw, "[relay.example.net]:587 me:secret") {
			t.Errorf("the login of the route is missing:\n%s", pw)
		}
		if strings.Contains(pw, "10.0.0.5") || strings.Contains(pw, "example.org") {
			t.Errorf("a route without a login has one:\n%s", pw)
		}
		if got[RoutePasswordFile].Mode != 0o600 {
			t.Errorf("the logins of the routes are readable by others (mode %o)", got[RoutePasswordFile].Mode)
		}
		if !strings.Contains(string(got[PostfixMain].Content), "transport_maps = proxy:texthash:"+RouteFile+",") {
			t.Error("main.cf does not read the routes first")
		}
		master := string(got[PostfixMaster].Content)
		for _, want := range []string{"ezdirect  unix", "ezrelay  unix", "-o smtp_sasl_password_maps=texthash:" + RoutePasswordFile,
			"-o smtp_tls_security_level=encrypt", "-o relayhost="} {
			if !strings.Contains(master, want) {
				t.Errorf("master.cf lacks %q", want)
			}
		}
		// the way out of a route never carries the smart host's login
		direct := master[strings.Index(master, "ezdirect  unix"):strings.Index(master, "ezrelay  unix")]
		if !strings.Contains(direct, "-o smtp_sasl_auth_enable=no") {
			t.Errorf("the direct transport may sign in:\n%s", direct)
		}
	})

	t.Run("both files are written without a single route", func(t *testing.T) {
		files, err := Render(base)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, f := range files {
			seen[f.Path] = true
		}
		if !seen[RouteFile] || !seen[RoutePasswordFile] {
			t.Error("the configuration names a file that is not written")
		}
	})

	t.Run("a route that would break a line is refused", func(t *testing.T) {
		for name, r := range map[string]Route{
			"domain with a space":   {Domain: "hot mail.com"},
			"domain with a newline": {Domain: "hotmail.com\nexample.org relay:[evil]:25"},
			"relay with a quote":    {Domain: "hotmail.com", Host: "a\"b", Port: 25},
			"port out of range":     {Domain: "hotmail.com", Host: "relay.example.net", Port: 70000},
			"login without relay":   {Domain: "hotmail.com", User: "me", Password: "pw"},
			"login without pass":    {Domain: "hotmail.com", Host: "relay.example.net", Port: 587, User: "me"},
			"password with newline": {Domain: "hotmail.com", Host: "relay.example.net", Port: 587, User: "me", Password: "a\nb"},
			"login with a colon":    {Domain: "hotmail.com", Host: "relay.example.net", Port: 587, User: "a:b", Password: "pw"},
		} {
			s := base
			s.Routes = []Route{r}
			if _, err := Render(s); err == nil {
				t.Errorf("%s was accepted", name)
			}
		}
	})

	t.Run("the same domain twice is refused", func(t *testing.T) {
		s := base
		s.Routes = []Route{{Domain: "hotmail.com"}, {Domain: "hotmail.com", Host: "relay.example.net", Port: 25}}
		if _, err := Render(s); err == nil {
			t.Error("two routes for one domain were accepted")
		}
	})
}

func TestRenderSpamhaus(t *testing.T) {
	base := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit", CertFile: "/a", KeyFile: "/b", Rspamd: true}

	// free lists: what a server without a subscription gets
	got := renderMap(t, base)
	if !strings.Contains(got[PostfixMain], "zen.spamhaus.org=127.0.0.[2..11]*3") {
		t.Error("the free Spamhaus list is not in postscreen")
	}
	if rbl := got[RspamdLocal+"/rbl.conf"]; strings.Contains(rbl, "enabled = false") || strings.Contains(rbl, "dq.spamhaus.net") {
		t.Errorf("rbl.conf changes Rspamd's defaults although nothing was asked for:\n%s", rbl)
	}

	// paid subscription: every Spamhaus query carries the key
	s := base
	s.SpamhausDQS = "abcd1234key"
	got = renderMap(t, s)
	main := got[PostfixMain]
	if !strings.Contains(main, "abcd1234key.zen.dq.spamhaus.net=127.0.0.[2..11]*3") || strings.Contains(main, "zen.spamhaus.org") {
		t.Errorf("postscreen does not use the subscription:\n%s", main)
	}
	rbl := got[RspamdLocal+"/rbl.conf"]
	if !strings.Contains(rbl, `rbl = "abcd1234key.zen.dq.spamhaus.net"`) || !strings.Contains(rbl, `rbl = "abcd1234key.dbl.dq.spamhaus.net"`) {
		t.Errorf("Rspamd does not use the subscription:\n%s", rbl)
	}
	if !strings.Contains(main, "bl.spamcop.net") || !strings.Contains(main, "list.dnswl.org") {
		t.Error("the other lists disappeared with a subscription")
	}

	// switched off: no Spamhaus anywhere, the rest stays
	s = base
	s.SpamhausOff = true
	got = renderMap(t, s)
	main = got[PostfixMain]
	if strings.Contains(main, "spamhaus") {
		t.Errorf("Spamhaus still in postscreen although switched off:\n%s", main)
	}
	if !strings.Contains(main, "bl.spamcop.net=127.0.0.2*2") || !strings.Contains(main, "psbl.surriel.com") || !strings.Contains(main, "list.dnswl.org") {
		t.Error("the other block lists are gone too")
	}
	rbl = got[RspamdLocal+"/rbl.conf"]
	if !strings.Contains(rbl, "spamhaus {\n    enabled = false;") || !strings.Contains(rbl, "DBL {\n    enabled = false;") {
		t.Errorf("Rspamd still asks Spamhaus:\n%s", rbl)
	}

	// a key that could change the host name is refused
	for _, bad := range []string{"key with space", "key.other.net", "ab", "KEY-123", strings.Repeat("a", 65)} {
		s = base
		s.SpamhausDQS = bad
		if err := s.Validate(); err == nil {
			t.Errorf("Spamhaus key %q accepted", bad)
		}
	}
}

// TestRenderSubmissionGuards keeps the two things a stolen or misused
// mailbox would otherwise exploit on the submission ports: a null sender
// (which Postfix does not match against the login, so rspamd would sign
// the message with the From domain's key) and sending with BDAT past the
// policy service that counts the sending limits.
func TestRenderSubmissionGuards(t *testing.T) {
	s := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit",
		CertFile: "/etc/emailzit/tls/mail.crt", KeyFile: "/etc/emailzit/tls/mail.key",
		PolicySocket: "emailzit/policy", Rspamd: true}
	files, err := Render(s)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Path] = string(f.Content)
	}
	main, master := got[PostfixMain], got[PostfixMaster]
	if !strings.Contains(main, "emailzit_no_null_sender = check_sender_access texthash:"+NullSenderFile) {
		t.Error("main.cf does not define the null sender map")
	}
	null := got[NullSenderFile]
	if !strings.Contains(null, "<>\tREJECT") {
		t.Errorf("the null sender map does not refuse <>: %q", null)
	}
	// Both submission ports (587 and 465): the null sender refusal stands
	// BEFORE the login check, and the policy is at the end of the message.
	if n := strings.Count(master, "-o smtpd_sender_restrictions=$emailzit_no_null_sender,reject_non_fqdn_sender,reject_sender_login_mismatch"); n != 2 {
		t.Errorf("submission ports with the null sender refusal: %d, want 2", n)
	}
	if n := strings.Count(master, "-o smtpd_end_of_data_restrictions=$emailzit_policy"); n != 2 {
		t.Errorf("submission ports counting at the end of the message: %d, want 2", n)
	}
	// ... and not in smtpd_data_restrictions, which BDAT skips and which
	// would otherwise count the same message twice.
	for _, line := range strings.Split(master, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "-o smtpd_data_restrictions=") && strings.Contains(line, "emailzit_policy") {
			t.Errorf("the policy still hangs on DATA: %q", line)
		}
	}
	// rspamd never signs a message whose envelope sender is empty.
	for _, p := range []string{RspamdLocal + "/dkim_signing.conf", RspamdLocal + "/arc.conf"} {
		if !strings.Contains(got[p], "allow_envfrom_empty = false;") {
			t.Errorf("%s signs mail with an empty envelope sender", p)
		}
	}
}

// TestRenderSenderRule: the rule that keeps a signed-in mail user to its
// own From address is written with the token of the loopback listener, and
// is not written at all when there is no token to ask with.
func TestRenderSenderRule(t *testing.T) {
	base := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit",
		CertFile: "/etc/emailzit/tls/mail.crt", KeyFile: "/etc/emailzit/tls/mail.key", Rspamd: true}
	with := base
	// not a secret: a made-up token so the rendered file can be checked
	with.AuthPolicyToken = "abcdef0123456789abcdef0123456789" // gitleaks:allow
	files, err := Render(with)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range files {
		got[f.Path] = string(f.Content)
	}
	lua := got[RspamdLua]
	for _, want := range []string{
		"task:get_user()",       // only messages of a signed-in user
		`task:get_from("mime")`, // the HEADER, not the envelope
		"http://" + SenderCheck + "/sender",
		"Bearer abcdef0123456789abcdef0123456789",
		`task:set_pre_result("reject"`,
		"callback = answered",                 // the async form: the synchronous one never comes back in a prefilter
		"answer.known and not answer.allowed", // nothing else refuses
	} {
		if !strings.Contains(lua, want) {
			t.Errorf("the sender rule lacks %q", want)
		}
	}
	// Nothing of it is left as an unfilled template.
	if strings.Contains(lua, "{{") {
		t.Error("the sender rule was not rendered")
	}
	// Without a token there is nobody to ask, so no rule is installed.
	files, err = Render(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Path == RspamdLua && strings.Contains(string(f.Content), "set_pre_result") {
			t.Error("the sender rule was installed without a token to ask with")
		}
	}
}

// TestFilesWithTheTokenAreNotWorldReadable: dovecot.conf and the Rspamd
// Lua file carry the token of the sign-in guard. Until the review of
// 2026-12-23 both were written 0644, so any local user could read it and
// then report failed sign-ins for any address - blocking it - or ask the
// guard which addresses a login may send as.
func TestFilesWithTheTokenAreNotWorldReadable(t *testing.T) {
	s := Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit",
		CertFile: "/etc/emailzit/tls/mail.crt", KeyFile: "/etc/emailzit/tls/mail.key", Rspamd: true,
		AuthPolicyToken: "abcdef0123456789abcdef0123456789"} // gitleaks:allow
	files, err := Render(s)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, f := range files {
		if !bytes.Contains(f.Content, []byte(s.AuthPolicyToken)) {
			continue
		}
		seen++
		if f.Mode&0o007 != 0 {
			t.Errorf("%s carries the token and is readable by everyone (mode %o)", f.Path, f.Mode)
		}
	}
	if seen < 2 {
		t.Errorf("only %d files were found to carry the token; the test no longer sees them", seen)
	}
}

// TestSubdomainIsNotTheParentDomain: the local-sender rule must mean the
// domain it names and nothing below it. Postfix's default for
// parent_domain_matches_subdomains includes smtpd_access_maps, so
// mail from bounce.firma.rs - a name this server does not host - hit the
// rule written for firma.rs and was refused for good (review 2026-12-23).
func TestSubdomainIsNotTheParentDomain(t *testing.T) {
	files, err := Render(Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit",
		CertFile: "/etc/emailzit/tls/mail.crt", KeyFile: "/etc/emailzit/tls/mail.key"})
	if err != nil {
		t.Fatal(err)
	}
	var main string
	for _, f := range files {
		if f.Path == PostfixMain {
			main = string(f.Content)
		}
	}
	line := ""
	for _, l := range strings.Split(main, "\n") {
		if strings.HasPrefix(l, "parent_domain_matches_subdomains") {
			line = l
		}
	}
	if line == "" {
		t.Fatal("main.cf does not set parent_domain_matches_subdomains, so Postfix's default applies and a subdomain hits its parent's rule")
	}
	if strings.Contains(line, "smtpd_access_maps") {
		t.Error("smtpd_access_maps is back in parent_domain_matches_subdomains: mail from a subdomain this server does not host is refused")
	}
	// the rest of Postfix's default is kept, or other lookups change meaning
	for _, want := range []string{"mynetworks", "relay_domains", "debug_peer_list"} {
		if !strings.Contains(line, want) {
			t.Errorf("%s was dropped from parent_domain_matches_subdomains", want)
		}
	}
}

// TestAutoReplyHasAWayOut: Dovecot sends the Sieve auto-reply as the
// mailbox's own user, and Postfix allows its sendmail command to root
// only - so with the default path the reply is refused and lost without
// a word. dovecot.conf has to name a way out that an unprivileged user
// may really use (proven on a lab server on 2026-12-23).
func TestAutoReplyHasAWayOut(t *testing.T) {
	files, err := Render(Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit",
		CertFile: "/etc/emailzit/tls/mail.crt", KeyFile: "/etc/emailzit/tls/mail.key"})
	if err != nil {
		t.Fatal(err)
	}
	var dc, main string
	for _, f := range files {
		switch f.Path {
		case DovecotConf:
			dc = string(f.Content)
		case PostfixMain:
			main = string(f.Content)
		}
	}
	if !strings.Contains(main, "authorized_submit_users = root") {
		t.Fatal("main.cf no longer limits the sendmail command; this test watches the other half of that decision")
	}
	if !strings.Contains(dc, "sendmail_path = /usr/sbin/emailzit-sendmail") && !strings.Contains(dc, "submission_host") {
		t.Error("dovecot.conf names no way out for the auto-reply: it would call Postfix's sendmail as the mailbox user and be refused")
	}
}

// TestRspamdIsNotOnLoopback: Rspamd's milter and its controller used to
// listen on 127.0.0.1:11332 and :11334, the controller with
// secure_ip = 127.0.0.1 - which gives EVERY local process its full
// rights with no password. On a server that also runs HostZit that is
// every hosting customer: their cages have no network namespace of their
// own (confirmed by the HostZit routine on 2026-12-23). They could read
// the controller's history - sender, recipients, subject and address of
// every message the server handled - and hand the milter a message
// claiming a signed-in user to get a valid DKIM signature for any domain
// on the server.
func TestRspamdIsNotOnLoopback(t *testing.T) {
	files, err := Render(Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit",
		CertFile: "/etc/emailzit/tls/mail.crt", KeyFile: "/etc/emailzit/tls/mail.key", Rspamd: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		body := string(f.Content)
		// only what the file SETS; the comments explain the history and
		// name the old ports on purpose
		settings := ""
		for _, l := range strings.Split(body, "\n") {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				settings += t + "\n"
			}
		}
		for _, bad := range []string{"bind_socket = \"127.0.0.1", "127.0.0.1:11332", "127.0.0.1:11334", "secure_ip"} {
			if strings.Contains(settings, bad) {
				t.Errorf("%s still sets %q: every local process reaches Rspamd again", f.Path, bad)
			}
		}
		if f.Path == PostfixMain && !strings.Contains(body, "smtpd_milters = unix:") {
			t.Error("Postfix talks to the milter over a port again, not the socket")
		}
	}
}
