package mailconf

import (
	"strings"
	"testing"
)

// debianValkey is the [Service] part of Debian 13's valkey-server.service
// as far as EmailZit reads it.
const debianValkey = `[Unit]
Description=Advanced key-value store
After=network.target

[Service]
Type=notify
ExecStart=/usr/bin/valkey-server /etc/valkey/valkey.conf --supervised systemd --daemonize no
PIDFile=/run/valkey/valkey-server.pid
TimeoutStopSec=0
Restart=always
User=valkey
Group=valkey
RuntimeDirectory=valkey
RuntimeDirectoryMode=2755
UMask=007

[Install]
WantedBy=multi-user.target
`

// TestValkeyOnASocket: EmailZit's file includes the distribution's
// configuration (the data stays where it is), switches the port off and a
// socket for the server's own group on; the drop-in keeps every argument
// of the distribution's ExecStart and only swaps the file.
func TestValkeyOnASocket(t *testing.T) {
	v, err := PlanValkey("valkey-server", debianValkey)
	if err != nil {
		t.Fatal(err)
	}
	if v.ConfPath != "/etc/valkey/emailzit.conf" || v.Socket != "/run/valkey/emailzit.sock" || v.Group != "valkey" ||
		v.DropInPath != "/etc/systemd/system/valkey-server.service.d/emailzit-socket.conf" {
		t.Fatalf("plan %+v", v)
	}
	conf := settingsOf(string(v.Conf))
	for _, want := range []string{"include /etc/valkey/valkey.conf\n", "port 0\n", "unixsocket /run/valkey/emailzit.sock\n", "unixsocketperm 770\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("the configuration lacks %q:\n%s", want, conf)
		}
	}
	if !strings.HasPrefix(conf, "include ") {
		t.Error("the distribution's file must come first, or it would switch the port on again")
	}
	if !strings.Contains(string(v.DropIn), "[Service]\nExecStart=\nExecStart=/usr/bin/valkey-server /etc/valkey/emailzit.conf --supervised systemd --daemonize no\n") {
		t.Fatalf("drop-in:\n%s", v.DropIn)
	}

	// Rspamd follows: the socket when there is one, the old port otherwise
	for sock, want := range map[string]string{v.Socket: `servers = "/run/valkey/emailzit.sock";`, "": `servers = "127.0.0.1:6379";`} {
		files, err := Render(Settings{Hostname: "mail.example.com", MaxMessageMB: 25, DBName: "emailzit", CertFile: "/etc/emailzit/tls/mail.crt", KeyFile: "/etc/emailzit/tls/mail.key", Rspamd: true, ValkeySocket: sock})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range files {
			if strings.HasSuffix(f.Path, "/redis.conf") {
				found = true
				if got := settingsOf(string(f.Content)); got != want+"\n" {
					t.Errorf("redis.conf with socket %q sets %q", sock, got)
				}
			}
		}
		if !found {
			t.Fatal("no redis.conf for Rspamd")
		}
	}
}

// Redis on older systems works the same way.
func TestValkeyPlanForRedis(t *testing.T) {
	unit := strings.NewReplacer("valkey", "redis").Replace(debianValkey)
	v, err := PlanValkey("redis-server", unit)
	if err != nil {
		t.Fatal(err)
	}
	if v.Socket != "/run/redis/emailzit.sock" || v.Group != "redis" || !strings.Contains(string(v.DropIn), "ExecStart=/usr/bin/redis-server /etc/redis/emailzit.conf --supervised") {
		t.Fatalf("plan %+v\n%s", v, v.DropIn)
	}
}

// Whatever EmailZit does not fully understand is left alone: Rspamd then
// keeps the loopback port, as before.
func TestValkeyPlanRefusesWhatItDoesNotUnderstand(t *testing.T) {
	for name, unit := range map[string]string{
		"no ExecStart":        strings.ReplaceAll(debianValkey, "ExecStart=", "#ExecStart="),
		"no configuration":    strings.ReplaceAll(debianValkey, " /etc/valkey/valkey.conf", ""),
		"quoted arguments":    strings.ReplaceAll(debianValkey, "--daemonize no", `--daemonize "no"`),
		"a variable":          strings.ReplaceAll(debianValkey, "--daemonize no", "$OPTIONS"),
		"no runtime folder":   strings.NewReplacer("RuntimeDirectory=valkey\n", "", "PIDFile=/run/valkey/valkey-server.pid\n", "").Replace(debianValkey),
		"runs as root":        strings.NewReplacer("User=valkey\n", "", "Group=valkey\n", "").Replace(debianValkey),
		"another program":     strings.ReplaceAll(debianValkey, "/usr/bin/valkey-server", "/usr/bin/env"),
		"already ours":        strings.ReplaceAll(debianValkey, "/etc/valkey/valkey.conf", "/etc/valkey/emailzit.conf"),
		"ExecStart elsewhere": strings.ReplaceAll(debianValkey, "[Service]", "[X-Other]"),
		"odd runtime folder":  strings.ReplaceAll(debianValkey, "RuntimeDirectory=valkey", "RuntimeDirectory=val\"key"),
	} {
		if v, err := PlanValkey("valkey-server", unit); err == nil {
			t.Errorf("%s was planned: %+v", name, v)
		}
	}
}

// settingsOf drops the comments and blank lines of a configuration file.
func settingsOf(body string) string {
	var b strings.Builder
	for _, l := range strings.Split(body, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			b.WriteString(t + "\n")
		}
	}
	return b.String()
}
