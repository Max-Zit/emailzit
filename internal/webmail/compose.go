package webmail

import (
	"bytes"
	"errors"
	"io"
	"net/mail"
	"strings"
	"time"

	gomail "github.com/emersion/go-message/mail"

	"github.com/max-zit/emailzit/internal/msgid"
)

// Draft is a message written in the webmail.
type Draft struct {
	FromName   string
	From       string
	To, Cc     string // comma-separated addresses
	Bcc        string
	Subject    string
	Text       string
	InReplyTo  string
	References string
	Files      []File
}

// File is an attachment to send.
type File struct {
	Name string
	Type string
	Data []byte
}

// MaxRecipients a webmail message may have (the package may allow fewer).
const MaxRecipients = 100

// ParseAddresses checks a comma-separated address list.
func ParseAddresses(list string) ([]*mail.Address, error) {
	list = strings.TrimSpace(list)
	if list == "" {
		return nil, nil
	}
	l, err := mail.ParseAddressList(list)
	if err != nil {
		return nil, errors.New("an address is not valid")
	}
	return l, nil
}

// Build makes the message and returns it with the envelope recipients.
func (d *Draft) Build(host string) ([]byte, []string, error) {
	to, err := ParseAddresses(d.To)
	if err != nil {
		return nil, nil, err
	}
	cc, err := ParseAddresses(d.Cc)
	if err != nil {
		return nil, nil, err
	}
	bcc, err := ParseAddresses(d.Bcc)
	if err != nil {
		return nil, nil, err
	}
	var rcpts []string
	for _, l := range [][]*mail.Address{to, cc, bcc} {
		for _, a := range l {
			rcpts = append(rcpts, a.Address)
		}
	}
	if len(rcpts) == 0 {
		return nil, nil, errors.New("add at least one recipient")
	}
	if len(rcpts) > MaxRecipients {
		return nil, nil, errors.New("too many recipients")
	}
	var h gomail.Header
	h.SetDate(time.Now())
	h.SetAddressList("From", []*gomail.Address{{Name: d.FromName, Address: d.From}})
	h.SetAddressList("To", conv(to))
	if len(cc) > 0 {
		h.SetAddressList("Cc", conv(cc))
	}
	h.SetSubject(strings.ReplaceAll(strings.ReplaceAll(d.Subject, "\r", ""), "\n", " "))
	h.SetMessageID(msgid.New(host, time.Now()))
	if d.InReplyTo != "" {
		h.Set("In-Reply-To", "<"+strings.Trim(d.InReplyTo, "<> \r\n")+">")
	}
	if refs := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(d.References, "\r", ""), "\n", " ")); refs != "" {
		h.Set("References", refs)
	}
	h.Set("User-Agent", "EmailZit webmail")
	var buf bytes.Buffer
	text := strings.ReplaceAll(d.Text, "\r\n", "\n")
	if len(d.Files) == 0 {
		// The single-part message is written with this very header, so the content
		// type has to be on it: without it a receiver reads the body as us-ascii
		// and every non-ascii letter is broken.
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w, err := gomail.CreateSingleInlineWriter(&buf, h)
		if err != nil {
			return nil, nil, err
		}
		if _, err := io.WriteString(w, text); err != nil {
			return nil, nil, err
		}
		if err := w.Close(); err != nil {
			return nil, nil, err
		}
		return buf.Bytes(), rcpts, nil
	}
	mw, err := gomail.CreateWriter(&buf, h)
	if err != nil {
		return nil, nil, err
	}
	var th gomail.InlineHeader
	th.Set("Content-Type", "text/plain; charset=utf-8")
	tw, err := mw.CreateSingleInline(th)
	if err != nil {
		return nil, nil, err
	}
	if _, err := io.WriteString(tw, text); err != nil {
		return nil, nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, nil, err
	}
	for _, f := range d.Files {
		var ah gomail.AttachmentHeader
		ct := f.Type
		if ct == "" || strings.ContainsAny(ct, "\r\n;") {
			ct = "application/octet-stream"
		}
		ah.Set("Content-Type", ct)
		ah.SetFilename(f.Name)
		aw, err := mw.CreateAttachment(ah)
		if err != nil {
			return nil, nil, err
		}
		if _, err := aw.Write(f.Data); err != nil {
			return nil, nil, err
		}
		if err := aw.Close(); err != nil {
			return nil, nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), rcpts, nil
}

func conv(l []*mail.Address) []*gomail.Address {
	out := make([]*gomail.Address, 0, len(l))
	for _, a := range l {
		out = append(out, &gomail.Address{Name: a.Name, Address: a.Address})
	}
	return out
}

// Quote makes the body of a reply.
func Quote(m *Message) string {
	var b strings.Builder
	b.WriteString("\n\n")
	b.WriteString(m.Date.Format("2006-01-02 15:04") + ", " + m.From + ":\n")
	for _, l := range strings.Split(strings.ReplaceAll(m.Body(), "\r\n", "\n"), "\n") {
		b.WriteString("> " + l + "\n")
	}
	return b.String()
}

// Body is the text of a message (the HTML part reduced to text when there
// is no text part).
func (m *Message) Body() string {
	if m.Text != "" {
		return m.Text
	}
	return HTMLToText(m.HTML)
}

// ReplyCc builds the Cc of a reply to everybody: the original To and Cc
// together, without the addresses in skip (the user's own address and the
// recipient the reply already goes to) and without repeating an address.
// An address that cannot be parsed is left out rather than carried over.
func ReplyCc(origTo, origCc string, skip ...string) string {
	seen := make(map[string]bool, len(skip)+4)
	for _, s := range skip {
		for _, a := range parseLoose(s) {
			seen[strings.ToLower(a.Address)] = true
		}
	}
	var out []string
	for _, list := range []string{origTo, origCc} {
		for _, a := range parseLoose(list) {
			k := strings.ToLower(a.Address)
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, (&mail.Address{Name: a.Name, Address: a.Address}).String())
		}
	}
	return strings.Join(out, ", ")
}

// parseLoose reads what it can out of an address list: a header written by
// somebody else may hold one address we understand next to one we do not.
func parseLoose(list string) []*mail.Address {
	if l, err := ParseAddresses(list); err == nil {
		return l
	}
	var out []*mail.Address
	for _, part := range splitAddressList(list) {
		if l, err := mail.ParseAddressList(part); err == nil {
			out = append(out, l...)
		}
	}
	return out
}

// splitAddressList cuts an address list on the commas that are not inside a
// quoted name or an angle-bracketed address.
func splitAddressList(list string) []string {
	var out []string
	var b strings.Builder
	var quoted, angled bool
	for _, r := range list {
		switch {
		case r == '"' && !angled:
			quoted = !quoted
			b.WriteRune(r)
		case r == '<' && !quoted:
			angled = true
			b.WriteRune(r)
		case r == '>' && !quoted:
			angled = false
			b.WriteRune(r)
		case r == ',' && !quoted && !angled:
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	if s := strings.TrimSpace(b.String()); s != "" {
		out = append(out, s)
	}
	return out
}

// References builds the References header of a reply: what the original
// carried, plus its Message-ID. A message without a Message-ID adds nothing —
// an empty <> in References makes threading worse, not better.
func References(origRefs, origMessageID string) string {
	refs := strings.Join(strings.Fields(strings.ReplaceAll(origRefs, "\r", " ")), " ")
	id := strings.Trim(strings.TrimSpace(origMessageID), "<> ")
	if id == "" {
		return refs
	}
	return strings.TrimSpace(refs + " <" + id + ">")
}
