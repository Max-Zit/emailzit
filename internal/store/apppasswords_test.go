package store

import (
	"context"
	"testing"
)

// TestAppPasswordsAndANewPassword proves both halves of finding N1: a new
// web password leaves the app passwords alone (mail programs sign in with
// those, and a forgotten password must not stop somebody's phone), and the
// same call takes them away when the caller says the old password is in the
// wrong hands.
func TestAppPasswordsAndANewPassword(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	sc := Scope{CustomerID: f.a.ID}

	if _, _, err := f.st.CreateAppPassword(ctx, f.ana.ID, "phone"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.CreateAppPassword(ctx, f.ana.ID, "laptop"); err != nil {
		t.Fatal(err)
	}

	// a forgotten password: the mail programs keep working
	gone, err := f.st.SetMailboxPassword(ctx, sc, f.ana.ID, pw+"-new-1", false)
	if err != nil {
		t.Fatal(err)
	}
	n, err := f.st.CountAppPasswords(ctx, f.ana.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gone != 0 || n != 2 {
		t.Errorf("a new password took %d app password(s) away and left %d; want 0 away, 2 left", gone, n)
	}

	// the old password is in the wrong hands: they go
	gone, err = f.st.SetMailboxPassword(ctx, sc, f.ana.ID, pw+"-new-2", true)
	if err != nil {
		t.Fatal(err)
	}
	if n, err = f.st.CountAppPasswords(ctx, f.ana.ID); err != nil {
		t.Fatal(err)
	}
	if gone != 2 || n != 0 {
		t.Errorf("with the tick %d app password(s) went and %d are left; want 2 and 0", gone, n)
	}

	// and the mailbox of another customer is not touched by either
	if _, _, err := f.st.CreateAppPassword(ctx, f.berta.ID, "phone"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetMailboxPassword(ctx, sc, f.ana.ID, pw+"-new-3", true); err != nil {
		t.Fatal(err)
	}
	if n, err = f.st.CountAppPasswords(ctx, f.berta.ID); err != nil || n != 1 {
		t.Errorf("the other customer's app passwords: %d, %v (want 1)", n, err)
	}
}
