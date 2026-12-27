package store

import (
	"context"
	"errors"
	"testing"
)

// TestFactors proves what finding N8 asked for: several authenticator apps
// per account, each with a secret and a replay guard of its own, a limit,
// the last factor that cannot be removed, and the old columns kept in step
// so a roll-back to 0.18 still finds a secret that works.
func TestFactors(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	st := f.st
	me := f.ana.ID

	add := func(name, secret string) *Factor {
		t.Helper()
		x, err := st.AddTOTPFactor(ctx, OwnerMailbox, me, name, secret, 0)
		if err != nil {
			t.Fatalf("adding %s: %v", name, err)
		}
		return x
	}
	first := add("Phone", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	second := add("Tablet", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")

	// each app keeps its own secret
	list, err := st.FactorSecrets(ctx, OwnerMailbox, me)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Secret == list[1].Secret {
		t.Fatalf("%d factors, secrets equal: %v", len(list), len(list) == 2 && list[0].Secret == list[1].Secret)
	}
	if list[0].Secret != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Errorf("the first secret came back as %q", list[0].Secret)
	}

	// the replay guard is per app: a step used on one does not spend the other
	if ok, err := st.UseFactorStep(ctx, first.ID, 100); err != nil || !ok {
		t.Fatalf("first step: %v %v", ok, err)
	}
	if ok, _ := st.UseFactorStep(ctx, first.ID, 100); ok {
		t.Error("the same step was accepted twice on one app")
	}
	if ok, err := st.UseFactorStep(ctx, second.ID, 100); err != nil || !ok {
		t.Errorf("the second app was blocked by the first app's step: %v %v", ok, err)
	}

	// the limit
	for i := 3; i <= MaxTOTPFactors; i++ {
		add("App "+string(rune('a'+i)), "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")
	}
	if _, err := st.AddTOTPFactor(ctx, OwnerMailbox, me, "one too many", "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD", 0); !errors.Is(err, ErrTooManyFactors) {
		t.Errorf("app %d was allowed: %v", MaxTOTPFactors+1, err)
	}

	// a name is not used twice
	if _, err := st.AddTOTPFactor(ctx, OwnerMailbox, me, "Phone", "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE", 0); err == nil {
		t.Error("the same name was allowed twice")
	}

	// the old columns follow the oldest app, for a roll-back to 0.18
	tf, err := st.MailboxTwoFactor(ctx, me)
	if err != nil {
		t.Fatal(err)
	}
	if !tf.Enabled || tf.Secret != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Errorf("the old column holds %q (enabled %v); want the oldest app's secret", tf.Secret, tf.Enabled)
	}
	// and when that app goes, the column follows the next one
	if err := st.DeleteFactor(ctx, OwnerMailbox, me, first.ID); err != nil {
		t.Fatal(err)
	}
	if tf, err = st.MailboxTwoFactor(ctx, me); err != nil {
		t.Fatal(err)
	}
	if tf.Secret != "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB" {
		t.Errorf("after removing the first app the old column holds %q", tf.Secret)
	}

	// nothing of another mailbox is touched
	if n, err := st.CountFactors(ctx, OwnerMailbox, f.berta.ID, ""); err != nil || n != 0 {
		t.Errorf("the other mailbox has %d factors (%v)", n, err)
	}

	// the last factor stays
	ids, err := st.Factors(ctx, OwnerMailbox, me)
	if err != nil {
		t.Fatal(err)
	}
	for i, x := range ids {
		err := st.DeleteFactor(ctx, OwnerMailbox, me, x.ID)
		if i < len(ids)-1 && err != nil {
			t.Fatalf("removing %s: %v", x.Name, err)
		}
		if i == len(ids)-1 && !errors.Is(err, ErrLastFactor) {
			t.Errorf("the last factor was removed: %v", err)
		}
	}

	// an administrator's reset takes every factor, and 0.18 then sees an
	// account that has to set one up again rather than a locked one
	if n, err := st.ResetFactors(ctx, OwnerMailbox, me); err != nil || n != 1 {
		t.Errorf("the reset removed %d factor(s): %v", n, err)
	}
	if tf, err = st.MailboxTwoFactor(ctx, me); err != nil {
		t.Fatal(err)
	}
	if tf.Enabled || tf.Secret != "" {
		t.Errorf("after the reset the old columns still say enabled %v, secret %q", tf.Enabled, tf.Secret)
	}
}

// TestFactorsOfAUser is the same table for a panel user, where the owner is
// an id of its own kind.
func TestFactorsOfAUser(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	u, err := st.CreateUser(ctx, NewUser{Username: "fa", Role: RoleAdmin, Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	id := itoaID(u.ID)
	if _, err := st.AddTOTPFactor(ctx, OwnerUser, id, "Phone", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 0); err != nil {
		t.Fatal(err)
	}
	tf, err := st.GetTwoFactor(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !tf.Enabled || tf.Secret != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Errorf("the old columns of the user hold %q (enabled %v)", tf.Secret, tf.Enabled)
	}
	// a key next to the app
	if _, err := st.AddKeyFactor(ctx, OwnerUser, id, "Key", []byte("cred-1"), []byte("pub-1"), -7, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddKeyFactor(ctx, OwnerUser, id, "Key again", []byte("cred-1"), []byte("pub-1"), -7, 0); err == nil {
		t.Error("the same credential was registered twice")
	}
	got, err := st.FactorByCredID(ctx, []byte("cred-1"))
	if err != nil || got.Name != "Key" {
		t.Errorf("the key was not found by its credential: %v %v", got, err)
	}
	if n, err := st.CountFactors(ctx, OwnerUser, id, FactorKey); err != nil || n != 1 {
		t.Errorf("%d keys (%v)", n, err)
	}
}

func itoaID(id int64) string { // strconv without the import in a test file
	s := ""
	if id == 0 {
		return "0"
	}
	for id > 0 {
		s = string(rune('0'+id%10)) + s
		id /= 10
	}
	return s
}
