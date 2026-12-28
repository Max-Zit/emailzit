package store

import (
	"context"
	"errors"
	"strings"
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

// The step of migration 037 that carries the second factor an account
// already has into the new table runs ONCE, at the update, and no later
// test ever reaches it again: the table is already there. So this runs the
// migration's own statements, read out of the file that ships, against a
// user and a mailbox that look the way 0.18 left them.
//
// The lab proved the user half on a real 0.18 appliance (upgrade test,
// 2026-12-28); the mailbox half is proved here, because filling 0.18's
// customers and domains by hand in a VM proves nothing extra.
func TestTheMigrationCarriesAnExistingFactorOver(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	s := f.st

	sqlText, err := migrations.ReadFile("migrations/037_auth_factors.sql")
	if err != nil {
		t.Fatal(err)
	}
	var moves []string
	for _, stmt := range strings.Split(string(sqlText), ";") {
		if strings.Contains(stmt, "INSERT INTO auth_factors") {
			moves = append(moves, stmt)
		}
	}
	if len(moves) != 2 {
		t.Fatalf("the migration has %d statements that carry factors over, not 2", len(moves))
	}

	// an account and a mailbox as 0.18 left them, with no factor row
	u, err := s.CreateUser(ctx, NewUser{Username: "oldone", Role: RoleAdmin, Password: "correct horse battery staple"})
	if err != nil {
		t.Fatal(err)
	}
	mb := f.berta
	if _, err := s.db.Exec(ctx, `UPDATE users SET totp_secret='SEALED-U', totp_enabled=true, totp_last_step=4242 WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `UPDATE mailboxes SET totp_secret='SEALED-M', totp_enabled=true, totp_last_step=777 WHERE id=$1`, mb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `DELETE FROM auth_factors WHERE owner_id IN ($1, $2)`, itoaID(u.ID), mb.ID); err != nil {
		t.Fatal(err)
	}

	for _, stmt := range moves {
		if _, err := s.db.Exec(ctx, stmt); err != nil {
			t.Fatalf("the migration statement failed: %v", err)
		}
	}

	for _, want := range []struct {
		kind, id, secret string
		step             int64
	}{
		{OwnerUser, itoaID(u.ID), "SEALED-U", 4242},
		{OwnerMailbox, mb.ID, "SEALED-M", 777},
	} {
		// Factors, not FactorSecrets: the test writes a secret that is not
		// really sealed, and FactorSecrets leaves a row it cannot open out.
		list, err := s.Factors(ctx, want.kind, want.id)
		if err != nil {
			t.Fatal(err)
		}
		var got *Factor
		for _, f := range list {
			if f.Name == "Authenticator" {
				got = f
			}
		}
		if got == nil {
			t.Fatalf("%s %s has no factor after the migration", want.kind, want.id)
		}
		if got.Kind != FactorTOTP || got.LastStep != want.step {
			t.Errorf("%s: kind %q step %d, wanted totp step %d", want.kind, got.Kind, got.LastStep, want.step)
		}
		// The secret is carried over as it stands (it was sealed for this
		// account's own column), so the app on the phone keeps working.
		var raw string
		if err := s.db.QueryRow(ctx, `SELECT secret FROM auth_factors WHERE id=$1`, got.ID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if raw != want.secret {
			t.Errorf("%s: the secret was changed: %q", want.kind, raw)
		}
	}
}
