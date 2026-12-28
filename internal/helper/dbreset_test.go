package helper

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// A rollback must not drop anything before it knows the backup can be read:
// an unreadable dump would otherwise leave an empty database behind.
func TestARollbackStopsBeforeAnUnreadableBackup(t *testing.T) {
	h, _ := newHelper(t)
	err := h.restoreDB(context.Background(), "postgres://cz:pw@localhost/cz",
		filepath.Join(t.TempDir(), "there-is-no-such-dump"))
	if err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("error %v", err)
	}
}

// The statement that empties the schema must touch only what the console's
// own database user owns, and never take dependent objects with it.
func TestEmptyingTheSchemaStaysWithOurOwnTables(t *testing.T) {
	if strings.Contains(strings.ToUpper(resetSchemaSQL), "CASCADE") {
		t.Error("the schema is emptied with CASCADE")
	}
	for _, want := range []string{
		"n.nspname = 'public'",
		"rolname = current_user",
		"DROP TABLE IF EXISTS",
		"DROP SEQUENCE IF EXISTS",
		"DROP VIEW IF EXISTS",
	} {
		if !strings.Contains(resetSchemaSQL, want) {
			t.Errorf("the statement does not say %q", want)
		}
	}
	// Tables in one statement, sequences in one: objects that point at each
	// other go together, so no CASCADE is needed.
	if strings.Count(resetSchemaSQL, "DROP TABLE IF EXISTS") != 1 {
		t.Error("the tables are not dropped in one statement")
	}
}
