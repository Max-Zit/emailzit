package mailhelper

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const testCustomer = "0b5f3a52-7c1e-4d2a-9a51-3f0e6c1d2b4a"

// The panel user owns the export directories: a link in their place must
// be refused, not followed (root would chown or write through it).
func TestExportDirRefusesLinks(t *testing.T) {
	uid := os.Getuid()
	victim := t.TempDir()
	base := filepath.Join(t.TempDir(), "exports")
	if err := os.Symlink(victim, base); err != nil {
		t.Fatal(err)
	}
	if d, err := openExportDir(base, testCustomer, uid); err == nil {
		d.Close()
		t.Fatal("exports/ as a link was followed")
	}
	_ = os.Remove(base)
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(base, testCustomer)); err != nil {
		t.Fatal(err)
	}
	if d, err := openExportDir(base, testCustomer, uid); err == nil {
		d.Close()
		t.Fatal("exports/<customer> as a link was followed")
	}
	_ = os.Remove(filepath.Join(base, testCustomer))
	d, err := openExportDir(base, testCustomer, uid)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// a link planted as the part file is not written through
	if err := os.Symlink(filepath.Join(victim, "x"), filepath.Join(base, testCustomer, "a.part")); err != nil {
		t.Fatal(err)
	}
	if f, err := createAt(d, "a.part", 0o600); err == nil {
		f.Close()
		t.Fatal("a planted link was opened")
	}
	if _, err := os.Lstat(filepath.Join(victim, "x")); err == nil {
		t.Fatal("a file was created through the link")
	}
	// the directory swapped for a link after it was opened: the handle
	// still points at the checked directory
	cdir := filepath.Join(base, testCustomer)
	if err := os.Rename(cdir, cdir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, cdir); err != nil {
		t.Fatal(err)
	}
	f, err := createAt(d, "b.tar.gz", 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := os.Stat(filepath.Join(victim, "b.tar.gz")); err == nil {
		t.Fatal("written into the link's target")
	}
	if _, err := os.Stat(filepath.Join(cdir+".old", "b.tar.gz")); err != nil {
		t.Fatal("not written into the checked directory")
	}
}

func TestPruneExports(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"20260101-000000.tar.gz", "20260102-000000.tar.gz", "20260103-000000.tar.gz", "20260104-000000.tar.gz", "20260105-000000.tar.gz", "other.txt"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d, err := openDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	pruneExports(d)
	names, _ := namesAt(d)
	want := []string{"20260103-000000.tar.gz", "20260104-000000.tar.gz", "20260105-000000.tar.gz", "other.txt"}
	if !slices.Equal(names, want) {
		t.Fatalf("left %v, want %v", names, want)
	}
}

func TestSyncPublicCertRefusesLinks(t *testing.T) {
	uid := os.Getuid()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "tls")
	if err := os.Symlink(filepath.Dir(victim), dir); err != nil {
		t.Fatal(err)
	}
	if err := syncPublicCertTo(dir, uid, []byte("chain"), []byte("key")); err == nil {
		t.Fatal("tls/ as a link was followed")
	}
	_ = os.Remove(dir)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "public.crt")); err != nil {
		t.Fatal(err)
	}
	if err := syncPublicCertTo(dir, uid, []byte("chain"), []byte("key")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("the link's target was written: %q", b)
	}
	for name, want := range map[string]string{"public.crt": "chain", "public.key": "key"} {
		p := filepath.Join(dir, name)
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, st, err)
		}
		if b, _ := os.ReadFile(p); string(b) != want {
			t.Fatalf("%s = %q", name, b)
		}
	}
	if names, _ := os.ReadDir(dir); len(names) != 2 {
		t.Fatalf("temporary files left: %v", names)
	}
}

// writeFile used a fixed temporary name (<path>.emailzit-new) that a link
// could take; now a link there is simply ignored.
func TestWriteFileIgnoresPlantedLink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "resolv.conf.orig")
	if err := os.Symlink(victim, p+".emailzit-new"); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(p, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("written through the link: %q", b)
	}
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o644 {
		t.Fatalf("%v %v", st, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Fatalf("content %q", b)
	}
}

// example.com must not take the keys of example.com.au.
func TestDomainKeys(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"example.com.s1.key", "example.com.dkim2026.key", "example.com.au.s1.key", "example.com.x.y.key", "example.com..key", "example.com.s1.key.bak", "other.org.s1.key"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, k := range domainKeys(dir, "example.com") {
		got = append(got, filepath.Base(k))
	}
	slices.Sort(got)
	if want := []string{"example.com.dkim2026.key", "example.com.s1.key"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	got = nil
	for _, k := range domainKeys(dir, "example.com.au") {
		got = append(got, filepath.Base(k))
	}
	if want := []string{"example.com.au.s1.key"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The mailbox user owns its directories: none of them is followed as a
// link, and missing ones are made through handles.
func TestMailDirsRefuseLinks(t *testing.T) {
	uid := os.Getuid()
	vmail := t.TempDir()
	victim := t.TempDir()
	cust := filepath.Join(vmail, testCustomer)
	if err := os.Mkdir(cust, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(cust, "example.com")); err != nil {
		t.Fatal(err)
	}
	if d, err := mailDirs(vmail, testCustomer, []string{"example.com", "info", "Maildir"}, uid); err == nil {
		d.Close()
		t.Fatal("a domain directory as a link was followed")
	}
	if names, _ := os.ReadDir(victim); len(names) != 0 {
		t.Fatalf("created in the link's target: %v", names)
	}
	_ = os.Remove(filepath.Join(cust, "example.com"))
	d, err := mailDirs(vmail, testCustomer, []string{"example.com", "info", "Maildir"}, uid)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	if st, err := os.Lstat(filepath.Join(cust, "example.com", "info", "Maildir")); err != nil || !st.IsDir() {
		t.Fatalf("Maildir: %v %v", st, err)
	}
	// another owner is refused (only checkable where the test may chown)
	if os.Geteuid() == 0 {
		other := filepath.Join(cust, "example.com", "other")
		_ = os.Mkdir(other, 0o700)
		_ = os.Chown(other, 12345, 12345)
		if d, err := mailDirs(vmail, testCustomer, []string{"example.com", "other"}, uid); err == nil {
			d.Close()
			t.Fatal("a directory of another user was taken")
		}
	}
}

func TestOpenImportRefusesLinks(t *testing.T) {
	victim := t.TempDir()
	if err := os.WriteFile(filepath.Join(victim, "x.tar.gz"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(t.TempDir(), "imports")
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(base, testCustomer)); err != nil {
		t.Fatal(err)
	}
	if f, err := openImport(base, testCustomer, "x.tar.gz"); err == nil {
		f.Close()
		t.Fatal("imports/<customer> as a link was followed")
	}
	_ = os.Remove(filepath.Join(base, testCustomer))
	if err := os.Mkdir(filepath.Join(base, testCustomer), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(victim, "x.tar.gz"), filepath.Join(base, testCustomer, "x.tar.gz")); err != nil {
		t.Fatal(err)
	}
	if f, err := openImport(base, testCustomer, "x.tar.gz"); err == nil {
		f.Close()
		t.Fatal("the archive as a link was followed")
	}
}

// Only the helper's own file of the old place is taken over.
func TestTrustedLegacyFile(t *testing.T) {
	dir := t.TempDir()
	own := filepath.Join(dir, "resolv.conf.orig")
	if err := os.WriteFile(own, []byte("nameserver 192.0.2.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := trustedLegacyFile(own, 1<<10); err != nil || !bytes.Equal(b, []byte("nameserver 192.0.2.1\n")) {
		t.Fatalf("own file: %q %v", b, err)
	}
	link := filepath.Join(dir, "resolv.conf.link")
	if err := os.Symlink(own, link); err != nil {
		t.Fatal(err)
	}
	if _, err := trustedLegacyFile(link, 1<<10); err == nil {
		t.Fatal("a link was trusted")
	}
	if err := os.Link(own, filepath.Join(dir, "second")); err != nil {
		t.Skip("no hard links here:", err)
	}
	if _, err := trustedLegacyFile(own, 1<<10); err == nil {
		t.Fatal("a file with a second name was trusted")
	}
}

func TestEnsureStateDir(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state")
	if err := ensureStateDir(p); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Lstat(p); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("%v %v", st, err)
	}
	l := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(p, l); err != nil {
		t.Fatal(err)
	}
	if err := ensureStateDir(l); err == nil {
		t.Fatal("a link was accepted as the state directory")
	}
}
