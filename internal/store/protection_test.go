package store

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/mailconf"
)

func TestOutboundSpamSenders(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	log := func(qid, sender, status, info string, outbound bool) {
		_, err := f.st.db.Exec(ctx, `INSERT INTO mail_log(at, queue_id, sender, recipient, status, info, outbound) VALUES(now(), $1, $2, 'x@gmail.example', $3, $4, $5)`,
			qid, sender, status, info, outbound)
		must(t, err)
	}
	for i, q := range []string{"Q1", "Q2"} {
		log(q, "ana@a.test", "rejected", "5.7.1 Spam message rejected", true)
		_ = i
	}
	log("Q2", "ana@a.test", "rejected", "5.7.1 Spam message rejected", true)  // same message, second recipient
	log("Q9", "ana@a.test", "rejected", "5.7.1 Spam message rejected", false) // incoming: not counted
	log("Q8", "ana@a.test", "rejected", "4.7.1 Try again later", true)        // not spam
	since := time.Now().Add(-time.Hour)
	got, err := f.st.OutboundSpamSenders(ctx, since, 3)
	must(t, err)
	if len(got) != 0 {
		t.Fatalf("two messages are below the threshold: %+v", got)
	}
	log("Q3", "ana@a.test", "rejected", "5.7.1 Virus found", true)
	got, err = f.st.OutboundSpamSenders(ctx, since, 3)
	must(t, err)
	if len(got) != 1 || got[0].MailboxID != f.ana.ID || got[0].Messages != 3 {
		t.Fatalf("ana should be listed with 3 messages: %+v", got)
	}
	if now, err := f.st.BlockSending(ctx, f.ana.ID); err != nil || !now {
		t.Fatalf("block: %v %v", now, err)
	}
	if now, err := f.st.BlockSending(ctx, f.ana.ID); err != nil || now {
		t.Fatalf("second block must say already blocked: %v %v", now, err)
	}
	got, err = f.st.OutboundSpamSenders(ctx, since, 3)
	must(t, err)
	if len(got) != 0 {
		t.Fatalf("a blocked mailbox is listed again: %+v", got)
	}
	// staff lift the block: the old refusals do not block it again
	_, err = f.st.db.Exec(ctx, `UPDATE mailboxes SET send_blocked=false WHERE id=$1`, f.ana.ID)
	must(t, err)
	got, err = f.st.OutboundSpamSenders(ctx, since, 3)
	must(t, err)
	if len(got) != 0 {
		t.Fatalf("old refusals block again after the lift: %+v", got)
	}
	st, err := f.st.MailStatsSince(ctx, since)
	must(t, err)
	if st.RefusedOut != 5 || st.RefusedIn != 1 || st.Spam != 4 || st.Viruses != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestOutboundIPs(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	must(t, f.st.SetCustomerOutboundIP(ctx, f.a.ID, "203.0.113.5"))
	if err := f.st.SetCustomerOutboundIP(ctx, f.a.ID, "203.0.113.5; drop"); err == nil {
		t.Fatal("invalid address accepted")
	}
	var dom, tr string
	must(t, f.st.db.QueryRow(ctx, `SELECT domain, transport FROM mta_sender_transport`).Scan(&dom, &tr))
	// same name as mailconf.TransportName("203.0.113.5")
	if dom != "a.test" || tr != mailconf.TransportName("203.0.113.5")+":" {
		t.Fatalf("view: %s %s", dom, tr)
	}
	c, err := f.st.CustomerByID(ctx, f.a.ID)
	must(t, err)
	if c.OutboundIP != "203.0.113.5" {
		t.Fatalf("customer: %q", c.OutboundIP)
	}
	n, err := f.st.ClearOutboundIPs(ctx, []string{"198.51.100.1"})
	must(t, err)
	if n != 1 {
		t.Fatalf("cleared %d", n)
	}
	at, _, err := f.st.AdminNotice(ctx, "x")
	must(t, err)
	if !at.IsZero() {
		t.Fatal("notice never sent")
	}
	must(t, f.st.SetAdminNotice(ctx, "x", "state"))
	if _, s, _ := f.st.AdminNotice(ctx, "x"); s != "state" {
		t.Fatal("notice state")
	}
}

// A receiver that refuses everything is the one thing the delivery log
// cannot show message by message: our own server was refused by a large
// provider for days while every single attempt stood in the log.
func TestReceivers(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	log := func(rcpt, status, info string, outbound bool) {
		t.Helper()
		_, err := f.st.db.Exec(ctx, `INSERT INTO mail_log(at, queue_id, sender, recipient, status, dsn, info, relay, outbound)
			VALUES(now(), 'Q', 'ana@a.test', $1, $2, '5.7.1', $3, 'mx.example[203.0.113.9]:25', $4)`, rcpt, status, info, outbound)
		must(t, err)
	}
	for i := 0; i < 6; i++ {
		log("user@blocked.example", "bounced", "550 5.7.1 messages from [203.0.113.5] weren't sent (S3140)", true)
	}
	for i := 0; i < 4; i++ {
		log("user@fine.example", "sent", "250 ok", true)
	}
	log("user@fine.example", "deferred", "451 try later", true)
	log("marko@a.test", "sent", "250 ok", false)         // incoming: not ours to judge
	log("ana@a.test", "bounced", "550 no mailbox", true) // a domain of this server

	got, err := f.st.Receivers(ctx, time.Now().Add(-time.Hour), 10)
	must(t, err)
	if len(got) != 2 {
		t.Fatalf("expected two receivers, got %+v", got)
	}
	blocked, fine := got[0], got[1]
	if blocked.Domain != "blocked.example" {
		t.Fatalf("the worst receiver should come first: %+v", got)
	}
	if blocked.Bounced != 6 || blocked.Sent != 0 || !blocked.Blocked() {
		t.Errorf("a receiver that took nothing is not seen as blocked: %+v", blocked)
	}
	if blocked.LastInfo == "" || blocked.LastDSN != "5.7.1" || blocked.LastFail.IsZero() {
		t.Errorf("what the receiver said is missing: %+v", blocked)
	}
	if fine.Domain != "fine.example" || fine.Sent != 4 || fine.Deferred != 1 || fine.Blocked() {
		t.Errorf("a working receiver looks wrong: %+v", fine)
	}
	for _, r := range got {
		if r.Domain == "a.test" {
			t.Error("mail to a domain of this server is counted as outgoing")
		}
	}
}

// Refused attempts count towards the automatic block only since the last
// block or unblock: staff lifting a block must not see it come back with
// the next refused attempt.
func TestRefusedCountsAfterUnblock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		if n, err := f.st.LogRefused(ctx, f.ana.ID, "per hour"); err != nil || n != i {
			t.Fatalf("refused %d: %d %v", i, n, err)
		}
	}
	if now, err := f.st.BlockSending(ctx, f.ana.ID); err != nil || !now {
		t.Fatalf("block: %v %v", now, err)
	}
	must(t, f.st.UpdateMailbox(ctx, Staff, f.ana.ID, MailboxUpdate{QuotaMB: 1000, SendBlocked: false}))
	if n, err := f.st.LogRefused(ctx, f.ana.ID, "per hour"); err != nil || n != 1 {
		t.Fatalf("after the lift the count starts afresh: %d %v", n, err)
	}

	must(t, f.st.SetWebUIDs(ctx, f.a.ID, []int{1000012}))
	for i := 1; i <= 3; i++ {
		if n, err := f.st.LogWebRefused(ctx, 1000012, "per hour"); err != nil || n != i {
			t.Fatalf("web refused %d: %d %v", i, n, err)
		}
	}
	if now, err := f.st.BlockWebSending(ctx, 1000012); err != nil || !now {
		t.Fatalf("web block: %v %v", now, err)
	}
	if now, err := f.st.BlockWebSending(ctx, 1000012); err != nil || now {
		t.Fatalf("web block twice: %v %v", now, err)
	}
	must(t, f.st.SetWebSendBlocked(ctx, Staff, 1000012, false))
	if n, err := f.st.LogWebRefused(ctx, 1000012, "per hour"); err != nil || n != 1 {
		t.Fatalf("web: after the lift the count starts afresh: %d %v", n, err)
	}
}
