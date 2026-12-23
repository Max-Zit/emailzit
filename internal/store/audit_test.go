package store

import (
	"context"
	"testing"
)

// TestAuditCursorAboveInt32: the cursor is a bigint, but compared with a
// bare 0 PostgreSQL reads the parameter as int4, and anything above 2^31
// then fails to encode - the page answered 500. ZAP found it on
// 2026-12-23 by fuzzing ?before= on the audit page.
func TestAuditCursorAboveInt32(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	for _, before := range []int64{1 << 31, 1<<62 + 7, 9223372036854775807} {
		if _, err := f.st.AuditEntries(ctx, AuditFilter{Before: before, Limit: 10}); err != nil {
			t.Errorf("a cursor of %d: %v", before, err)
		}
	}
	// and the ordinary ones still work
	if _, err := f.st.AuditEntries(ctx, AuditFilter{Before: 0, Limit: 10}); err != nil {
		t.Errorf("no cursor: %v", err)
	}
}
