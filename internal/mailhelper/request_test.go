package mailhelper

import (
	"errors"
	"fmt"
	"testing"
)

// The helper checks every request before it runs as root. A ban needs a real
// address; 0 minutes lifts the block, "all" lifts every block.
func TestValidateBan(t *testing.T) {
	cases := []struct {
		name    string
		r       Request
		wantErr bool
	}{
		{"block an address", Request{Action: ActionBan, IP: "203.0.113.5", Minutes: 60}, false},
		{"block an IPv6 address", Request{Action: ActionBan, IP: "2001:db8::5", Minutes: 60}, false},
		{"lift one address", Request{Action: ActionBan, IP: "203.0.113.5", Minutes: 0}, false},
		{"lift every block", Request{Action: ActionBan, IP: "all", Minutes: 0}, false},
		{"not an address", Request{Action: ActionBan, IP: "example.com", Minutes: 60}, true},
		{"the server itself", Request{Action: ActionBan, IP: "127.0.0.1", Minutes: 60}, true},
		{"longer than a week", Request{Action: ActionBan, IP: "203.0.113.5", Minutes: 10081}, true},
		{"negative time", Request{Action: ActionBan, IP: "203.0.113.5", Minutes: -1}, true},
		{"all with a time", Request{Action: ActionBan, IP: "all", Minutes: 60}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := c.r
			err := r.Validate()
			if (err != nil) != c.wantErr {
				t.Fatalf("Validate() = %v, want error: %v", err, c.wantErr)
			}
		})
	}
}

// Every action the helper answers has to get through Validate, or the
// panel's call is refused before the helper ever sees it. Found in the
// lab on 2026-11-18: "share" and "expunge" were dispatched by the helper
// and rejected by this check, so a shared folder and the nightly clean-up
// did nothing and the panel only said "the mail server did not take it".
func TestEveryActionGetsThroughTheCheck(t *testing.T) {
	ok := []struct {
		name string
		r    Request
	}{
		{ActionPing, Request{Action: ActionPing}},
		{ActionApply, Request{Action: ActionApply, Hostname: "mail.example.com", MaxMessageMB: 25}},
		{ActionCustomer, Request{Action: ActionCustomer, Customer: "5d26365a-3214-4a9a-8c66-c7b8acba3f13", UID: MinUID}},
		{ActionTrash, Request{Action: ActionTrash, Customer: "5d26365a-3214-4a9a-8c66-c7b8acba3f13", Domain: "example.com", Local: "ana"}},
		{ActionDKIM, Request{Action: ActionDKIM, Domain: "example.com"}}, // without a key: stop signing
		{ActionBan, Request{Action: ActionBan, IP: "203.0.113.5", Minutes: 60}},
		{ActionQueue, Request{Action: ActionQueue, Op: "list"}},
		{ActionStatus, Request{Action: ActionStatus}},
		{ActionNotices, Request{Action: ActionNotices}},
		{ActionNotice, Request{Action: ActionNotice, Domain: "example.com", Local: "ana", Subject: "quota", Body: "full"}},
		{ActionExpunge, Request{Action: ActionExpunge, JunkDays: 30, TrashDays: 14}},
		{ActionShare, Request{Action: ActionShare, Owner: "info@example.com", With: "ana@example.com", Folder: "INBOX", Rights: "write"}},
		{ActionShare + " (closing)", Request{Action: ActionShare, Owner: "info@example.com", With: "ana@example.com", Folder: "INBOX"}},
	}
	for _, c := range ok {
		t.Run(c.name, func(t *testing.T) {
			r := c.r
			if err := r.Validate(); err != nil {
				t.Errorf("a normal request was refused: %v", err)
			}
		})
	}

	bad := map[string]Request{
		"an action nobody knows":  {Action: "rm-rf"},
		"a share with one side":   {Action: ActionShare, Owner: "info@example.com", Folder: "INBOX", Rights: "read"},
		"a share with itself":     {Action: ActionShare, Owner: "info@example.com", With: "info@example.com", Folder: "INBOX", Rights: "read"},
		"a folder that is a flag": {Action: ActionShare, Owner: "info@example.com", With: "ana@example.com", Folder: "-u root", Rights: "read"},
		"a folder with a quote":   {Action: ActionShare, Owner: "info@example.com", With: "ana@example.com", Folder: `In"box`, Rights: "read"},
		"rights nobody knows":     {Action: ActionShare, Owner: "info@example.com", With: "ana@example.com", Folder: "INBOX", Rights: "admin"},
		"a span of ten years":     {Action: ActionExpunge, JunkDays: 4000},
		"a negative span":         {Action: ActionExpunge, TrashDays: -1},
	}
	for name, r := range bad {
		t.Run(name, func(t *testing.T) {
			if err := r.Validate(); err == nil {
				t.Error("the request was accepted")
			}
		})
	}
}

// TestARestoreRequestIsCheckedBeforeAnythingIsWritten: Into becomes a
// directory name in the Maildir, where a dot is the separator of
// Maildir++ and a slash leaves the mailbox altogether. The helper runs
// as root, so this is checked here and not only in the panel.
func TestARestoreRequestIsCheckedBeforeAnythingIsWritten(t *testing.T) {
	const cust = "11111111-2222-3333-4444-555555555555"
	ok := Request{Action: ActionRestore, Customer: cust, Local: "ana", Domain: "write.test",
		Name: "20261229-010000", Folder: "*", Into: "Restored 2026-12-29"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("a good request was refused: %v", err)
	}
	for _, c := range []struct {
		why string
		mod func(*Request)
	}{
		{"a dot in the new folder makes a folder elsewhere in the tree", func(r *Request) { r.Into = "Restored.2026" }},
		{"a slash leaves the mailbox", func(r *Request) { r.Into = "../../etc" }},
		{"an empty new folder", func(r *Request) { r.Into = "" }},
		{"a newline in the new folder", func(r *Request) { r.Into = "Restored\n2026" }},
		{"a quote in the new folder", func(r *Request) { r.Into = `Restored"x` }},
		{"a slash in the folder that was asked for", func(r *Request) { r.Folder = "../secret" }},
		{"a leading dot in the folder that was asked for", func(r *Request) { r.Folder = ".Contracts" }},
		{"an archive name that is not a time", func(r *Request) { r.Name = "../../../etc/passwd" }},
		{"a customer that is not a UUID", func(r *Request) { r.Customer = "x" }},
		{"a local part that is not one", func(r *Request) { r.Local = "a/b" }},
	} {
		r := ok
		c.mod(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("accepted: %s (%+v)", c.why, r)
		}
	}
	// The INBOX alone is an empty folder, and that is allowed.
	r := ok
	r.Folder = ""
	if err := r.Validate(); err != nil {
		t.Errorf("the INBOX alone was refused: %v", err)
	}
}

// TestAnUnknownActionIsRecognised: the helper's answer crosses a socket as
// text, so the panel can only match on the wording. It matters: a helper
// that does not know an action is an update in progress (the new panel
// against the old helper for a few seconds), and the panel must not wake
// the administrators for it. If the wording ever changes, this fails.
func TestAnUnknownActionIsRecognised(t *testing.T) {
	err := (&Request{Action: "no-such-thing"}).Validate()
	if err == nil {
		t.Fatal("an action that does not exist was accepted")
	}
	if !IsUnknownAction(err) {
		t.Errorf("Validate's answer is not recognised: %v", err)
	}
	// The way it really arrives: wrapped by the client the way CallData
	// wraps it, after a round trip through the JSON reply.
	wrapped := fmt.Errorf("mail helper: %s", err.Error())
	if !IsUnknownAction(wrapped) {
		t.Errorf("the answer as the panel sees it is not recognised: %v", wrapped)
	}
	// And an ordinary refusal is NOT mistaken for it.
	if IsUnknownAction(errors.New("mail helper: the spam settings could not be written")) {
		t.Error("an ordinary refusal was taken for an unknown action")
	}
}
