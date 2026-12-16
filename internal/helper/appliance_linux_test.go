package helper

import (
	"os"
	"path/filepath"
	"testing"
)

// The old marker lies in the panel user's directory: a file the panel
// could have made (not root's) or a link never makes this an appliance;
// the new one in /etc/emailzit does.
func TestApplianceMarkerOwner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the test's files would belong to root")
	}
	root := t.TempDir()
	old := filepath.Join(root, legacyApplianceMarker)
	if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if IsAppliance(root) {
		t.Fatal("an old marker of another user counts")
	}
	_ = os.Remove(old)
	if err := os.Symlink("/etc/hostname", old); err != nil {
		t.Fatal(err)
	}
	if IsAppliance(root) {
		t.Fatal("an old marker as a link counts")
	}
	p := filepath.Join(root, ApplianceMarker)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !IsAppliance(root) {
		t.Fatal("the marker in /etc/emailzit does not count")
	}
}
