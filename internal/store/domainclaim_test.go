package store

import (
	"context"
	"errors"
	"testing"
)

// A name somebody parked without proving it blocks everybody else: the
// unique index is what keeps a name unambiguous for every view and map,
// so two customers holding one name is not an option. The way out is
// that an UNVERIFIED domain carries no mail at all, so it can move to
// whoever proves control (review of 2026-12-23, finding S6/C1).
func TestParkedDomainCanBeTakenOverWithProof(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	// customer A parks a name it does not own and never verifies it
	parked, err := f.st.CreateDomain(ctx, Scope{CustomerID: f.a.ID}, f.a.ID, "takeover.test", false)
	must(t, err)
	// customer B cannot simply add it, but is told it is only parked
	_, err = f.st.CreateDomain(ctx, Scope{CustomerID: f.b.ID}, f.b.ID, "takeover.test", false)
	if !errors.Is(err, ErrParked) {
		t.Fatalf("adding a parked name: %v, want ErrParked", err)
	}
	c, err := f.st.ClaimDomain(ctx, f.b.ID, "takeover.test")
	must(t, err)
	if c.Token == "" || c.DomainID != parked.ID {
		t.Fatalf("the claim is empty or points elsewhere: %+v", c)
	}
	// asking again gives the SAME token, so a record already published
	// does not stop working
	again, err := f.st.ClaimDomain(ctx, f.b.ID, "takeover.test")
	must(t, err)
	if again.Token != c.Token {
		t.Error("a second claim changed the token the customer already published")
	}
	// without the record nothing moves
	if _, _, err := f.st.TakeOverDomain(ctx, f.b.ID, "takeover.test", func(string) bool { return false }); !errors.Is(err, ErrClaimNotProven) {
		t.Fatalf("without the record: %v, want ErrClaimNotProven", err)
	}
	if d, _ := f.st.DomainByID(ctx, Staff, parked.ID); d.CustomerID != f.a.ID {
		t.Fatal("the domain moved although nothing was proven")
	}
	// with the record it moves, verified, and the old holder is reported
	d, old, err := f.st.TakeOverDomain(ctx, f.b.ID, "takeover.test", func(tok string) bool { return tok == c.Token })
	must(t, err)
	if d.CustomerID != f.b.ID || !d.Verified {
		t.Errorf("after the takeover: customer %s verified %v", d.CustomerID, d.Verified)
	}
	if old != f.a.ID {
		t.Errorf("the old holder is reported as %q", old)
	}
	// the claim is spent
	if _, err := f.st.ClaimOf(ctx, f.b.ID, "takeover.test"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the claim is still there after the takeover: %v", err)
	}
}

// A VERIFIED domain is never taken over this way, and neither is a parked
// one that already carries mailboxes or aliases: moving those would move
// somebody's mail, which is a person's decision.
func TestVerifiedAndUsedDomainsAreNotTakenOver(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	// f.da is customer A's verified domain
	if _, err := f.st.ClaimDomain(ctx, f.b.ID, f.da.Name); !errors.Is(err, ErrConflict) {
		t.Errorf("a verified domain can be claimed: %v", err)
	}
	// a parked name that already has a mailbox
	parked, err := f.st.CreateDomain(ctx, Scope{CustomerID: f.a.ID}, f.a.ID, "used.test", false)
	must(t, err)
	_, err = f.st.CreateMailbox(ctx, Scope{CustomerID: f.a.ID}, NewMailbox{DomainID: parked.ID, LocalPart: "x", Password: pw})
	must(t, err)
	if _, err := f.st.ClaimDomain(ctx, f.b.ID, "used.test"); !errors.Is(err, ErrConflict) {
		t.Errorf("a parked domain with a mailbox can be claimed: %v", err)
	}
	// and the ordinary refusal is still the ordinary one
	if _, err := f.st.CreateDomain(ctx, Scope{CustomerID: f.b.ID}, f.b.ID, "used.test", false); !errors.Is(err, ErrConflict) {
		t.Errorf("adding it: %v, want the plain conflict", err)
	}
}
