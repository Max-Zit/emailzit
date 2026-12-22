package helper_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/max-zit/emailzit/internal/update"
)

// TestPackageFileModes: every file in the deb states its mode. nfpm on
// Windows gives 0664 to a file without file_info, and tools such as
// logrotate and systemd refuse a group-writable file.
func TestPackageFileModes(t *testing.T) {
	path := filepath.Join("..", "..", "packaging", "linux", "nfpm-server.yaml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var dst string
	mode := regexp.MustCompile(`^\s+mode: 0[0-7]{3}$`)
	seen := false
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "  - src:"):
			if dst != "" && !seen {
				t.Errorf("%s has no file_info mode", dst)
			}
			dst, seen = "", false
		case strings.HasPrefix(line, "    dst:"):
			dst = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "dst:"))
		case mode.MatchString(line):
			seen = true
		}
	}
	if dst != "" && !seen {
		t.Errorf("%s has no file_info mode", dst)
	}
}

// TestApplianceFirstPassword: the appliance must not ship one password that
// is the same on every machine. Whoever reaches port 22 before the owner
// would own the server and all the mail on it. So: the installer's password
// is locked, the first start writes a random one, it is shown on the local
// screen only (/etc/issue, mode 0600), and SSH takes no password for the
// account until the administrator has chosen one.
func TestApplianceFirstPassword(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "appliance", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	boot := read("emailzit-appliance-boot")
	for _, want := range []string{
		"ensure_admin()",
		"/dev/urandom",
		"chpasswd",
		"chage -d 0",
		"PasswordAuthentication no",
		"chmod 0600 /etc/issue",
	} {
		if !strings.Contains(boot, want) {
			t.Errorf("emailzit-appliance-boot lacks %q", want)
		}
	}
	// the screen text must never name a password that is the same everywhere
	if strings.Contains(boot, "first password: emailzit") {
		t.Error("the login screen still names the fixed password")
	}
	inst := read("install.sh")
	if !strings.Contains(inst, "passwd -l ezadmin") {
		t.Error("the installer's password for ezadmin is not locked")
	}
	for _, unit := range []string{"emailzit-admin-password.service", "emailzit-admin-password.path"} {
		if !strings.Contains(inst, unit) {
			t.Errorf("install.sh does not install %s", unit)
		}
	}
	if !strings.Contains(read("emailzit-admin-password.service"), "Before=ssh.service") {
		t.Error("the first password is not written before SSH starts")
	}
	// an appliance that is already running gets it with the next update
	post, err := os.ReadFile(filepath.Join("..", "..", "packaging", "linux", "server-postinstall.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"/etc/emailzit/appliance", "emailzit-admin-password.service"} {
		if !strings.Contains(string(post), want) {
			t.Errorf("the postinstall does not bring the appliance up to date: %q missing", want)
		}
	}
}

// TestInstallerVerifiesSignature: install.sh must verify the release the
// way the running server verifies an update — the signed manifest against
// the embedded key, then the package's hash against that manifest. A
// SHA256SUMS fetched from the same place as the package proves nothing.
func TestInstallerVerifiesSignature(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		"manifest.json.sig",
		"openssl pkeyutl -verify",
		"is not signed with an EmailZit release key",
		"does not match the signed release",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("install.sh lacks %q", want)
		}
	}
	// the key in the installer is one of the keys the server trusts
	for _, k := range update.TrustedKeys {
		if !strings.Contains(s, k) {
			t.Errorf("install.sh does not carry the release key %q", k)
		}
	}
	// and it no longer trusts a checksum file served next to the package
	if strings.Contains(s, "SHA256SUMS") {
		t.Error("install.sh still trusts SHA256SUMS")
	}
}

// TestApplianceISOCarriesWhatTheInstallerNeeds: the installer script of
// the appliance runs inside the new system from the files the ISO carries,
// and the ISO is built from a hand-written list. A file added to the
// script but not to that list makes the installation stop halfway with
// "Failed to run preseeded command" - on a screen nobody is watching,
// hours into an image build (2026-12-22, the two files of the admin
// password).
func TestApplianceISOCarriesWhatTheInstallerNeeds(t *testing.T) {
	dir := filepath.Join("..", "..", "packaging", "appliance")
	script, err := os.ReadFile(filepath.Join(dir, "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	iso, err := os.ReadFile(filepath.Join(dir, "build-iso.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// every `install -m 0644 <file> <somewhere>` of the script
	want := regexp.MustCompile(`(?m)^install -m [0-7]{4} ([^ ]+) `)
	found := 0
	for _, m := range want.FindAllStringSubmatch(string(script), -1) {
		name := m[1]
		if strings.ContainsAny(name, "/$") {
			continue // not a file of the ISO
		}
		found++
		if !strings.Contains(string(iso), `"$src"/`+name+` `) && !strings.Contains(string(iso), `"$src"/`+name+`"`) {
			t.Errorf("install.sh installs %s, but build-iso.sh does not put it on the ISO", name)
		}
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("install.sh installs %s, which is not in packaging/appliance: %v", name, err)
		}
	}
	if found < 8 {
		t.Errorf("only %d files read out of install.sh; the test no longer reads it", found)
	}
}
