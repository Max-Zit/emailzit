package mailhelper

import (
	"os"
	"path/filepath"
	"testing"
)

// R4 of 0.21: a restore that writes nothing takes its folder away again,
// and can take away NOTHING else.
//
// The folders are made before the first message of each one, so a restore
// that ends up writing none - every write refused, or a folder that turns
// out to hold no mail in this copy after all - used to leave an empty
// ".Restored <date>" behind, unsubscribed, and the next attempt went to
// "Restored <date> 2". The whole safety of the removal is that it uses
// rmdir and nothing else: a folder that holds mail cannot be deleted by
// it even if it were called wrongly.
func TestAnEmptyRestoredFolderIsTakenAwayAndNothingElseIs(t *testing.T) {
	home := t.TempDir()
	rt, err := os.OpenRoot(home)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	// An empty one, as a restore that wrote nothing leaves it.
	const empty = ".Restored 2026-12-30"
	if err := makeMaildirFolder(rt, empty, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	removeMaildirFolder(rt, empty)
	if _, err := os.Stat(filepath.Join(home, empty)); !os.IsNotExist(err) {
		t.Errorf("the empty folder is still there (%v)", err)
	}

	// One with a message in it stays, whatever it is asked to do: rmdir
	// refuses a directory that is not empty.
	const full = ".Restored 2026-12-30 2"
	if err := makeMaildirFolder(rt, full, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	msg := filepath.Join(home, full, "cur", "1.msg")
	if err := os.WriteFile(msg, []byte("From: a@b.test\r\n\r\nhello\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	removeMaildirFolder(rt, full)
	if _, err := os.Stat(msg); err != nil {
		t.Errorf("a message was lost from a folder that holds mail: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, full)); err != nil {
		t.Errorf("a folder that holds mail was removed: %v", err)
	}
}
