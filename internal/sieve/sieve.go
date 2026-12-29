// Package sieve turns a mail user's auto-reply and filter settings into a
// Sieve script. The settings in the database are the source; the script is
// generated, so user text only ever appears inside escaped Sieve strings.
//
// The script is written into the mail home by the root helper (ActionSieve,
// internal/mailhelper/sieve_linux.go), not installed over ManageSieve: a
// sign-in as the mailbox cannot be had for a switched-off one, which is
// exactly where an auto-reply is wanted.
package sieve

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// AutoReply is the vacation message.
type AutoReply struct {
	On      bool   `json:"on"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
	From    string `json:"from,omitempty"`  // YYYY-MM-DD, optional
	Until   string `json:"until,omitempty"` // YYYY-MM-DD, optional
	Days    int    `json:"days"`            // one reply per sender within this many days
}

// Rule is one filter: if Field contains Value, do Action.
type Rule struct {
	Field  string `json:"field"`  // from, to, subject
	Value  string `json:"value"`  // text to look for
	Action string `json:"action"` // move, read, delete
	Folder string `json:"folder,omitempty"`
}

// Settings are everything of one mailbox.
type Settings struct {
	AutoReply AutoReply `json:"auto_reply"`
	Rules     []Rule    `json:"rules"`
}

var dateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// hasControl reports whether s holds a control character. quote() escapes
// the backslash and the quote, so nothing can break out of a Sieve string -
// but a control character travels into the script and Dovecot then refuses
// the WHOLE script, and the person only reads that the filters could not be
// saved. The folder name was checked since the beginning; the texts were
// not (finding N6). Newlines and tabs are part of an auto-reply text, so
// they are allowed where a text may have several lines.
// HasControl reports whether s carries a control character (newlines
// allowed when allowNewlines). The index of a nightly copy uses it too,
// so that what it counts and what the helper copies agree.
func HasControl(s string, allowNewlines bool) bool {
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			if !allowNewlines {
				return true
			}
		case r < 0x20 || r == 0x7f:
			return true
		}
	}
	return false
}

// Validate checks and normalizes the settings.
func (s *Settings) Validate() error {
	a := &s.AutoReply
	a.Subject = strings.TrimSpace(a.Subject)
	if len(a.Subject) > 200 || len(a.Body) > 10000 {
		return errors.New("the auto-reply is too long")
	}
	if a.On && strings.TrimSpace(a.Body) == "" {
		return errors.New("write the text of the auto-reply")
	}
	if HasControl(a.Subject, false) {
		return errors.New("the subject of the auto-reply may not hold control characters")
	}
	if HasControl(a.Body, true) {
		return errors.New("the text of the auto-reply may not hold control characters")
	}
	for _, d := range []string{a.From, a.Until} {
		if d != "" {
			if _, err := time.Parse("2006-01-02", d); err != nil || !dateRE.MatchString(d) {
				return errors.New("invalid date")
			}
		}
	}
	if a.Days < 1 || a.Days > 30 {
		a.Days = 1
	}
	if len(s.Rules) > 50 {
		return errors.New("at most 50 filters")
	}
	for i := range s.Rules {
		r := &s.Rules[i]
		r.Value = strings.TrimSpace(r.Value)
		r.Folder = strings.TrimSpace(r.Folder)
		switch {
		case r.Field != "from" && r.Field != "to" && r.Field != "subject":
			return errors.New("unknown filter field")
		case r.Value == "" || len(r.Value) > 200:
			return errors.New("each filter needs a text to look for (up to 200 characters)")
		case HasControl(r.Value, false):
			return errors.New("the text of a filter may not hold control characters")
		case r.Action != "move" && r.Action != "read" && r.Action != "delete":
			return errors.New("unknown filter action")
		case r.Action == "move" && (r.Folder == "" || len(r.Folder) > 100 || strings.ContainsAny(r.Folder, "*%") || HasControl(r.Folder, false)):
			return errors.New("choose the folder of the filter")
		}
	}
	return nil
}

// quote makes a Sieve quoted string.
func quote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	// A Sieve quoted string may hold CRLF but NOT a carriage return of its
	// own (RFC 5228), and Dovecot then refuses the whole script. A browser
	// sends CRLF, but the API takes whatever the client wrote, so every
	// line ending becomes CRLF here.
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.ReplaceAll(s, "\n", "\r\n")
	return `"` + s + `"`
}

// Script renders the Sieve script ("" = nothing to do).
func (s *Settings) Script(address string) string {
	var b strings.Builder
	var body strings.Builder
	need := map[string]bool{}
	for _, r := range s.Rules {
		hdr := map[string]string{"from": `"from"`, "to": `["to","cc"]`, "subject": `"subject"`}[r.Field]
		fmt.Fprintf(&body, "if header :contains %s %s {\r\n", hdr, quote(r.Value))
		switch r.Action {
		case "move":
			need["fileinto"], need["mailbox"] = true, true
			fmt.Fprintf(&body, "  fileinto :create %s;\r\n  stop;\r\n", quote(r.Folder))
		case "read":
			need["imap4flags"] = true
			body.WriteString("  addflag \"\\\\Seen\";\r\n")
		case "delete":
			body.WriteString("  discard;\r\n  stop;\r\n")
		}
		body.WriteString("}\r\n")
	}
	a := s.AutoReply
	if a.On {
		need["vacation"] = true
		cond := ""
		if a.From != "" || a.Until != "" {
			need["date"], need["relational"] = true, true
			var parts []string
			if a.From != "" {
				parts = append(parts, fmt.Sprintf(`currentdate :value "ge" "date" %s`, quote(a.From)))
			}
			if a.Until != "" {
				parts = append(parts, fmt.Sprintf(`currentdate :value "le" "date" %s`, quote(a.Until)))
			}
			cond = "allof(" + strings.Join(parts, ", ") + ")"
		}
		subj := a.Subject
		v := fmt.Sprintf("vacation :days %d :addresses [%s] :subject %s %s;\r\n", a.Days, quote(address), quote(subj), quote(a.Body))
		if subj == "" {
			v = fmt.Sprintf("vacation :days %d :addresses [%s] %s;\r\n", a.Days, quote(address), quote(a.Body))
		}
		if cond != "" {
			fmt.Fprintf(&body, "if %s {\r\n  %s}\r\n", cond, v)
		} else {
			body.WriteString(v)
		}
	}
	if body.Len() == 0 {
		return ""
	}
	var req []string
	for _, k := range []string{"fileinto", "mailbox", "imap4flags", "vacation", "date", "relational"} {
		if need[k] {
			req = append(req, `"`+k+`"`)
		}
	}
	b.WriteString("# EmailZit: written from the settings of the mailbox; changes here are overwritten.\r\n")
	if len(req) > 0 {
		b.WriteString("require [" + strings.Join(req, ", ") + "];\r\n")
	}
	b.WriteString(body.String())
	return b.String()
}

// ScriptName is the name of EmailZit's script on the server.
const ScriptName = "emailzit"
