package store

import (
	"context"
	"strings"
	"testing"
)

// A shared folder stays inside one customer. That is not a rule of
// politeness: every customer runs as its own system user with a 0700 mail
// directory, so a share across customers could not work even if somebody
// wrote it into the database — and a request that tries it must be
// refused here, not only hidden in the panel.
func TestMailboxShares(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	marko, err := f.st.CreateMailbox(ctx, Staff, NewMailbox{DomainID: f.da.ID, LocalPart: "marko", Password: pw})
	must(t, err)
	scopeA := Scope{CustomerID: f.a.ID}

	t.Run("a folder is opened for another mailbox of the customer", func(t *testing.T) {
		owner, with, err := f.st.AddShare(ctx, scopeA, f.ana.ID, marko.ID, "INBOX", ShareWrite)
		must(t, err)
		if owner.ID != f.ana.ID || with.ID != marko.ID {
			t.Fatalf("got %s and %s", owner.Address, with.Address)
		}
		shared, received, err := f.st.SharesOf(ctx, scopeA, f.ana.ID)
		must(t, err)
		if len(shared) != 1 || shared[0].WithAddress != marko.Address || shared[0].Rights != ShareWrite || len(received) != 0 {
			t.Fatalf("ana shares %+v, receives %+v", shared, received)
		}
		shared, received, err = f.st.SharesOf(ctx, scopeA, marko.ID)
		must(t, err)
		if len(received) != 1 || received[0].OwnerAddress != f.ana.Address || len(shared) != 0 {
			t.Fatalf("marko shares %+v, receives %+v", shared, received)
		}
	})

	t.Run("sharing again only changes the rights", func(t *testing.T) {
		_, _, err := f.st.AddShare(ctx, scopeA, f.ana.ID, marko.ID, "INBOX", ShareRead)
		must(t, err)
		shared, _, err := f.st.SharesOf(ctx, scopeA, f.ana.ID)
		must(t, err)
		if len(shared) != 1 || shared[0].Rights != ShareRead {
			t.Fatalf("got %+v", shared)
		}
	})

	t.Run("another customer's mailbox is refused", func(t *testing.T) {
		if _, _, err := f.st.AddShare(ctx, Staff, f.ana.ID, f.berta.ID, "INBOX", ShareRead); err == nil {
			t.Fatal("a folder was shared across customers")
		}
		// and a customer cannot even name a foreign mailbox
		if _, _, err := f.st.AddShare(ctx, scopeA, f.ana.ID, f.berta.ID, "INBOX", ShareRead); err == nil {
			t.Fatal("a customer shared a folder with a foreign mailbox")
		}
	})

	t.Run("a mailbox is not shared with itself", func(t *testing.T) {
		if _, _, err := f.st.AddShare(ctx, scopeA, f.ana.ID, f.ana.ID, "INBOX", ShareRead); err == nil {
			t.Fatal("a mailbox was shared with itself")
		}
	})

	t.Run("a folder name that would break the rights file is refused", func(t *testing.T) {
		for _, name := range []string{"", " ", `In"box`, "In'box", `In\box`, "-u other@a.test", strings.Repeat("x", 200), "In\nbox"} {
			if _, _, err := f.st.AddShare(ctx, scopeA, f.ana.ID, marko.ID, name, ShareRead); err == nil {
				t.Errorf("%q was accepted as a folder", name)
			}
		}
		if _, _, err := f.st.AddShare(ctx, scopeA, f.ana.ID, marko.ID, "INBOX", "admin"); err == nil {
			t.Error("unknown rights were accepted")
		}
	})

	t.Run("every share is listed for the mail server", func(t *testing.T) {
		all, err := f.st.AllShares(ctx)
		must(t, err)
		if len(all) != 1 || all[0].OwnerAddress != f.ana.Address || all[0].WithAddress != marko.Address {
			t.Fatalf("got %+v", all)
		}
	})

	t.Run("closing a folder removes it", func(t *testing.T) {
		if _, _, err := f.st.RemoveShare(ctx, scopeA, f.ana.ID, marko.ID, "INBOX"); err != nil {
			t.Fatal(err)
		}
		if all, _ := f.st.AllShares(ctx); len(all) != 0 {
			t.Fatalf("the share is still there: %+v", all)
		}
		if _, _, err := f.st.RemoveShare(ctx, scopeA, f.ana.ID, marko.ID, "INBOX"); err == nil {
			t.Error("closing a folder twice was not noticed")
		}
	})

	t.Run("a deleted mailbox takes its shares with it", func(t *testing.T) {
		_, _, err := f.st.AddShare(ctx, scopeA, f.ana.ID, marko.ID, "Projects", ShareWrite)
		must(t, err)
		must(t, f.st.DeleteMailbox(ctx, scopeA, marko.ID))
		all, err := f.st.AllShares(ctx)
		must(t, err)
		if len(all) != 0 {
			t.Fatalf("the share of a deleted mailbox is still there: %+v", all)
		}
	})
}

// ShareOf only looks; SharesGoingAway names every share a deletion ends,
// on both sides, for one mailbox or a whole domain, and never another
// customer's.
func TestSharesGoingAway(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	scopeA := Scope{CustomerID: f.a.ID}
	marko, err := f.st.CreateMailbox(ctx, Staff, NewMailbox{DomainID: f.da.ID, LocalPart: "marko", Password: pw})
	must(t, err)
	d2, err := f.st.CreateDomain(ctx, Staff, f.a.ID, "second-a.test", true)
	must(t, err)
	zed, err := f.st.CreateMailbox(ctx, Staff, NewMailbox{DomainID: d2.ID, LocalPart: "zed", Password: pw})
	must(t, err)
	_, _, err = f.st.AddShare(ctx, scopeA, f.ana.ID, marko.ID, "INBOX", ShareRead)
	must(t, err)
	_, _, err = f.st.AddShare(ctx, scopeA, marko.ID, zed.ID, "Sales", ShareWrite)
	must(t, err)

	if _, _, err := f.st.ShareOf(ctx, scopeA, f.ana.ID, marko.ID, "INBOX"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.ShareOf(ctx, scopeA, f.ana.ID, marko.ID, "Other"); err != ErrNotFound {
		t.Fatalf("a share that does not exist: %v", err)
	}
	if _, _, err := f.st.ShareOf(ctx, Scope{CustomerID: f.b.ID}, f.ana.ID, marko.ID, "INBOX"); err == nil {
		t.Fatal("another customer found the share")
	}
	if all, _ := f.st.AllShares(ctx); len(all) != 2 {
		t.Fatalf("ShareOf changed something: %+v", all)
	}

	names := func(list []Share, err error) string {
		t.Helper()
		must(t, err)
		var out []string
		for _, x := range list {
			out = append(out, x.OwnerAddress+">"+x.WithAddress)
		}
		return strings.Join(out, ",")
	}
	if got := names(f.st.SharesGoingAway(ctx, scopeA, marko.ID, "")); got != f.ana.Address+">"+marko.Address+","+marko.Address+">"+zed.Address {
		t.Errorf("marko's deletion ends %q", got)
	}
	if got := names(f.st.SharesGoingAway(ctx, Staff, "", d2.ID)); got != marko.Address+">"+zed.Address {
		t.Errorf("the second domain's deletion ends %q", got)
	}
	if got := names(f.st.SharesGoingAway(ctx, Scope{CustomerID: f.b.ID}, marko.ID, "")); got != "" {
		t.Errorf("another customer sees %q", got)
	}
	if _, err := f.st.SharesGoingAway(ctx, Staff, marko.ID, d2.ID); err == nil {
		t.Error("a mailbox and a domain at once were accepted")
	}
}

// Fanout counts an alias of this server as the distinct addresses it
// reaches, aliases of aliases included, loops and the mailbox's own copy
// handled, an extension stripped the way Postfix does; a mailbox or a
// foreign address is one, and an alias of an unverified domain is not
// expanded by Postfix and so counts once too.
func TestFanout(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	scopeA := Scope{CustomerID: f.a.ID}
	mk := func(local string, dest ...string) {
		t.Helper()
		if _, err := f.st.CreateAlias(ctx, scopeA, f.da.ID, local, dest, false); err != nil {
			t.Fatal(err)
		}
	}
	mk("team", "x1@ext.test", "x2@ext.test", "x3@ext.test", f.ana.Address)
	mk("all", "team@a.test", "x3@ext.test", "y1@ext.test")
	cases := map[string]int{
		f.ana.Address:      1,
		"nobody@ext.test":  1,
		"team@a.test":      4,
		"TEAM+news@a.test": 4,
		"all@a.test":       5, // x1 x2 x3 ana y1: the repeated x3 counts once
	}
	for addr, want := range cases {
		got, err := f.st.Fanout(ctx, []string{addr})
		must(t, err)
		if got != want {
			t.Errorf("%s counts %d, want %d", addr, got, want)
		}
	}
	if got, _ := f.st.Fanout(ctx, []string{"team@a.test", "nobody@ext.test"}); got != 5 {
		t.Errorf("two recipients count %d", got)
	}
}
