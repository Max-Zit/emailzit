package webmail

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/client"
)

// Moving mail from another server: every folder of the old mailbox is
// copied into the mailbox on this server (same folder names, the special
// folders mapped by their role), with flags and dates. Messages that are
// already there (same Message-ID) are skipped, so an import can run again
// after a change of the MX record to pick up what came late.

// Source is the old mailbox.
type Source struct {
	Host     string
	Port     int // 993 (TLS) or 143 (STARTTLS)
	Insecure bool
	User     string
	Password string
}

// Progress is called after every folder and every batch.
type Progress func(folders, copied, skipped int)

// ErrPrivate refuses old servers inside private networks (the panel must
// not be usable to probe the networks around it).
var ErrPrivate = errors.New("the old server has a private or local address; only servers on the internet can be imported from")

// dialSource connects to the old server; it must have a public address.
func dialSource(ctx context.Context, src Source, allowPrivate bool) (*client.Client, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", src.Host)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("the name of the old server cannot be found")
	}
	ip := ips[0].Unmap()
	for _, a := range ips {
		a = a.Unmap()
		if !allowPrivate && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)) {
			return nil, ErrPrivate
		}
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(src.Port))
	// #nosec G402 -- only when the administrator says the old server has its own certificate
	cfg := &tls.Config{ServerName: src.Host, InsecureSkipVerify: src.Insecure, MinVersion: tls.VersionTLS12}
	d := &net.Dialer{Timeout: 20 * time.Second}
	var c *client.Client
	if src.Port == 993 {
		c, err = client.DialWithDialerTLS(d, addr, cfg)
	} else {
		c, err = client.DialWithDialer(d, addr)
		if err == nil {
			if err = c.StartTLS(cfg); err != nil {
				_ = c.Logout()
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the old server is not reachable over TLS: %w", err)
	}
	c.Timeout = 2 * time.Minute
	if err := c.Login(src.User, src.Password); err != nil {
		_ = c.Logout()
		return nil, errors.New("the old server refused the user name or password")
	}
	return c, nil
}

// Migrate copies the old mailbox into s.
func (s *Session) Migrate(ctx context.Context, src Source, allowPrivate bool, progress Progress) error {
	old, err := dialSource(ctx, src, allowPrivate)
	if err != nil {
		return err
	}
	defer func() { _ = old.Logout() }()
	ch := make(chan *imap.MailboxInfo, 100)
	done := make(chan error, 1)
	go func() { done <- old.List("", "*", ch) }()
	var folders []*imap.MailboxInfo
	for m := range ch {
		if !hasAttr(m.Attributes, imap.NoSelectAttr) {
			folders = append(folders, m)
		}
	}
	if err := <-done; err != nil {
		return err
	}
	roles := map[string]string{}
	if mine, err := s.Folders(); err == nil {
		for _, f := range mine {
			if f.Special != "" {
				roles[f.Special] = f.Name
			}
		}
	}
	var nf, copied, skipped int
	for _, f := range folders {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		dest := targetFolder(f, old.Mailbox(), roles)
		c, sk, err := s.copyFolder(ctx, old, f.Name, dest, progress, nf, copied, skipped)
		copied, skipped = copied+c, skipped+sk
		if err != nil {
			return fmt.Errorf("folder %s: %w", f.Name, err)
		}
		nf++
		progress(nf, copied, skipped)
	}
	return nil
}

// targetFolder maps a folder of the old server to one here.
func targetFolder(f *imap.MailboxInfo, _ *imap.MailboxStatus, roles map[string]string) string {
	if strings.EqualFold(f.Name, "INBOX") {
		return "INBOX"
	}
	for _, a := range f.Attributes {
		if t, ok := roles[a]; ok {
			return t
		}
	}
	name := f.Name
	if f.Delimiter != "" && f.Delimiter != "/" {
		name = strings.ReplaceAll(name, f.Delimiter, "/")
	}
	// common names of special folders on servers without SPECIAL-USE
	switch strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(name, "INBOX/"), "INBOX.")) {
	case "sent", "sent items", "sent messages", "poslato":
		if t, ok := roles[imap.SentAttr]; ok {
			return t
		}
	case "trash", "deleted items", "deleted messages":
		if t, ok := roles[imap.TrashAttr]; ok {
			return t
		}
	case "junk", "spam", "junk e-mail":
		if t, ok := roles[imap.JunkAttr]; ok {
			return t
		}
	case "drafts":
		if t, ok := roles[imap.DraftsAttr]; ok {
			return t
		}
	}
	return name
}
func (s *Session) copyFolder(ctx context.Context, old *client.Client, from, to string, progress Progress, nf, copiedBefore, skippedBefore int) (int, int, error) {
	st, err := old.Select(from, true)
	if err != nil {
		return 0, 0, err
	}
	// The folder is made first, so an empty folder of the old mailbox comes
	// along too: a user who sorts mail into folders expects to find them all.
	_ = s.c.Create(to) // exists already, or created now
	if st.Messages == 0 {
		return 0, 0, nil
	}
	have, err := s.messageIDs(to)
	if err != nil {
		return 0, 0, err
	}
	// FIRST the sizes, WITHOUT the bodies.
	//
	// go-imap reads a literal into memory whole before this code sees it
	// (read.go: make([]byte, n) with the size the OTHER server declares,
	// then io.ReadFull), and its own guard, Reader.MaxLiteralSize, cannot
	// be reached from outside the package. So checking m.Size after the
	// fetch, as this did until 0.17, is already too late: one huge message
	// takes the panel's memory - and the panel also runs the Postfix policy
	// service and the sign-in guard, so submission stops for everybody,
	// while the import is put back in the queue and starts over. Found in
	// the review of 2026-12-23.
	//
	// Asking for the sizes first costs one more pass over the folder and
	// means a message that is too big is never requested at all.
	plan, skipped, err := s.planFolder(ctx, old, st.Messages, have)
	if err != nil {
		return 0, skipped, err
	}
	copied := 0
	for len(plan) > 0 {
		if ctx.Err() != nil {
			return copied, skipped, ctx.Err()
		}
		// Bodies are fetched in batches built by SIZE, not by count: many
		// small messages still travel together, and a big one goes alone.
		set := new(imap.SeqSet)
		var budget int64
		n := 0
		for n < len(plan) && (n == 0 || budget+plan[n].size <= maxHeldBytes) {
			set.AddNum(plan[n].uid)
			budget += plan[n].size
			n++
		}
		plan = plan[n:]
		section := &imap.BodySectionName{Peek: true}
		ch := make(chan *imap.Message, 4)
		done := make(chan error, 1)
		go func() {
			done <- old.UidFetch(set, []imap.FetchItem{imap.FetchFlags, imap.FetchInternalDate, section.FetchItem()}, ch)
		}()
		var appendErr error
		for m := range ch {
			if appendErr != nil {
				continue // drain, so the fetch can finish and report
			}
			r := m.GetBody(section)
			if r == nil {
				skipped++
				continue
			}
			raw, _ := io.ReadAll(io.LimitReader(r, MaxImportSize))
			var flags []string
			for _, f := range m.Flags {
				if f != imap.RecentFlag {
					flags = append(flags, f)
				}
			}
			if err := s.c.Append(to, flags, m.InternalDate, bytes.NewReader(raw)); err != nil {
				if strings.Contains(strings.ToUpper(err.Error()), "QUOTA") {
					appendErr = errors.New("the mailbox is full; give it more space and start the import again (what is copied stays)")
					continue
				}
				appendErr = err
				continue
			}
			copied++
		}
		if err := <-done; err != nil {
			return copied, skipped, err
		}
		if appendErr != nil {
			return copied, skipped, appendErr
		}
		progress(nf, copiedBefore+copied, skippedBefore+skipped)
	}
	return copied, skipped, nil
}

// planned is one message worth fetching: its UID and how big the other
// server says it is.
//
// The UID, not the sequence number: the two passes are separated in
// time, and the user's own mail program may delete a message from the
// old mailbox in between - every sequence number after it then shifts by
// one and the second pass would fetch the WRONG messages. A UID never
// means another message.
type planned struct {
	uid  uint32
	size int64
}

// planFolder reads the sizes and the Message-IDs of a folder without
// asking for a single body, and returns what is worth fetching. A message
// that is too big, or already here, is counted as skipped and never
// requested.
func (s *Session) planFolder(ctx context.Context, old *client.Client, messages uint32, have map[string]bool) ([]planned, int, error) {
	var out []planned
	skipped := 0
	const batch = 500 // headers only: cheap
	for start := uint32(1); start <= messages; start += batch {
		if ctx.Err() != nil {
			return nil, skipped, ctx.Err()
		}
		set := new(imap.SeqSet)
		set.AddRange(start, min(start+batch-1, messages))
		ch := make(chan *imap.Message, 64)
		done := make(chan error, 1)
		go func() {
			done <- old.Fetch(set, []imap.FetchItem{imap.FetchEnvelope, imap.FetchRFC822Size, imap.FetchUid}, ch)
		}()
		for m := range ch {
			id := msgKey(m)
			if id != "" && have[id] {
				skipped++
				continue
			}
			if m.Size > MaxImportSize {
				skipped++
				continue
			}
			if id != "" {
				have[id] = true
			}
			if m.Uid == 0 {
				// without a UID the message cannot be fetched again safely
				skipped++
				continue
			}
			out = append(out, planned{uid: m.Uid, size: int64(m.Size)})
		}
		if err := <-done; err != nil {
			return nil, skipped, err
		}
	}
	return out, skipped, nil
}

// MaxImportSize is the largest message copied (bigger ones are skipped).
const MaxImportSize = 50 << 20

// messageIDs lists the Message-IDs of a folder here.
func (s *Session) messageIDs(folder string) (map[string]bool, error) {
	out := map[string]bool{}
	st, err := s.c.Select(folder, true)
	if err != nil {
		return out, nil // new folder
	}
	if st.Messages == 0 {
		return out, nil
	}
	set := new(imap.SeqSet)
	set.AddRange(1, st.Messages)
	ch := make(chan *imap.Message, 100)
	done := make(chan error, 1)
	go func() { done <- s.c.Fetch(set, []imap.FetchItem{imap.FetchEnvelope, imap.FetchRFC822Size}, ch) }()
	for m := range ch {
		if k := msgKey(m); k != "" {
			out[k] = true
		}
	}
	return out, <-done
}

// msgKey identifies a message for skipping duplicates: its Message-ID, or
// for messages without one the date, sender, subject and size together.
func msgKey(m *imap.Message) string {
	if m.Envelope == nil {
		return ""
	}
	if m.Envelope.MessageId != "" {
		return m.Envelope.MessageId
	}
	from := ""
	if len(m.Envelope.From) > 0 && m.Envelope.From[0] != nil {
		from = m.Envelope.From[0].Address()
	}
	return fmt.Sprintf("x:%d|%s|%s|%d", m.Envelope.Date.Unix(), from, m.Envelope.Subject, m.Size)
}

// maxHeldBytes is the size budget of ONE body fetch: messages are asked
// for in batches built by their declared size, so many small ones still
// travel together and a big one goes alone. Without it a batch of 50
// messages of up to MaxImportSize each would be 2.5 GB in the panel's
// memory at once - and the panel also runs the Postfix policy service.
const maxHeldBytes = 64 << 20
