package submit

import "testing"

// R1 of 0.21: the header block really is the header block.
//
// The gate in server.go lets a SWITCHED-OFF mailbox send one thing and
// one thing only - an automatic reply, recognised by RFC 3834
// Auto-Submitted. Until 0.21 the header was cut off with "\n\n", and
// every message on this path carries CRLF, so the cut found nothing and
// the body counted as header too.
func TestAutoRepliedReadsOnlyTheHeader(t *testing.T) {
	for _, tc := range []struct {
		what string
		data string
		want bool
	}{
		{"a real vacation reply (CRLF)",
			"From: ana@lab.test\r\nAuto-Submitted: auto-replied\r\nSubject: away\r\n\r\nI have left.\r\n", true},
		{"a real one with parameters",
			"From: a@b.test\r\nAuto-Submitted: auto-replied; owner-email=\"x@y.test\"\r\n\r\nbody\r\n", true},
		{"a real one with LF only",
			"From: a@b.test\nAuto-Submitted: auto-generated\n\nbody\n", true},
		{"the field in the BODY, not the header (CRLF)",
			"From: a@b.test\r\nSubject: x\r\n\r\nAuto-Submitted: auto-replied\r\nhello\r\n", false},
		{"the field in the BODY, LF only",
			"From: a@b.test\nSubject: x\n\nAuto-Submitted: auto-replied\nhello\n", false},
		{"an ordinary message that says no",
			"From: a@b.test\r\nAuto-Submitted: no\r\n\r\nhello\r\n", false},
		{"an ordinary message",
			"From: a@b.test\r\nSubject: hello\r\n\r\nhello\r\n", false},
		{"a header and no body at all",
			"From: a@b.test\r\nAuto-Submitted: auto-replied\r\n", true},
		{"empty", "", false},
	} {
		if got := autoReplied([]byte(tc.data)); got != tc.want {
			t.Errorf("%s: autoReplied = %v, want %v", tc.what, got, tc.want)
		}
	}
}
