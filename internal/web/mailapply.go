package web

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/max-zit/emailzit/internal/mailconf"
	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/store"
)

// HelperMail applies mail changes through the root mail helper. AdminNotice
// (set by main) passes on what the helper did on its own and the
// administrators have to know (Valkey leaving its port) and reports
// whether it reached them; nil = logged by the helper only.
type HelperMail struct {
	C           *mailhelper.Client
	AdminNotice func(ctx context.Context, key, subject, body string) bool
	// retry are the notices whose first delivery failed: each is tried
	// once more with the next delivery, then given up (logged).
	mu    sync.Mutex
	retry []mailhelper.Notice
	// Log is where a notice given up is written (nil = nowhere).
	Log *slog.Logger
}

// deliver passes the helper's notices on, with the ones that failed once
// before them.
func (h *HelperMail) deliver(ctx context.Context, notices []mailhelper.Notice) {
	if h.AdminNotice == nil {
		return
	}
	h.mu.Lock()
	again := h.retry
	h.retry = nil
	h.mu.Unlock()
	for _, n := range again {
		if !h.AdminNotice(ctx, n.Key, n.Subject, n.Body) && h.Log != nil {
			h.Log.Error("a notice for the administrators could not be delivered, given up", "subject", n.Subject)
		}
	}
	var failed []mailhelper.Notice
	for _, n := range notices {
		if !h.AdminNotice(ctx, n.Key, n.Subject, n.Body) {
			failed = append(failed, n)
		}
	}
	if len(failed) > 0 {
		h.mu.Lock()
		h.retry = append(h.retry, failed...)
		h.mu.Unlock()
	}
}

// PollNotices asks the helper for the notices of what it did on its own
// since (a background apply: the resolver check, ClamAV installed later,
// the start of the helper) and passes them on; the ones that failed once
// are tried again here.
func (h *HelperMail) PollNotices(ctx context.Context) error {
	var res mailhelper.ApplyResult
	err := h.C.CallData(ctx, mailhelper.Request{Action: mailhelper.ActionNotices}, &res)
	if err != nil {
		res.Notices = nil // the ones waiting for a retry still go
	}
	h.deliver(ctx, res.Notices)
	return err
}

// Apply writes the server-wide configuration.
func (h *HelperMail) Apply(ctx context.Context, m MailSettings) error {
	req := mailhelper.Request{Action: mailhelper.ActionApply, Hostname: m.Hostname, MaxMessageMB: m.MaxMessageMB, ClamAV: m.ClamAV, IPv4Only: m.IPv4Only,
		AllowRiskyAttachments: m.AllowRiskyAttachments, AllowDMARCFailures: m.AllowDMARCFailures, SpamhausDQS: m.SpamhausDQS, SpamhausOff: m.SpamhausOff, ExtraSignatures: m.ClamAV && m.ExtraSignatures}
	for _, o := range m.OutboundIPs {
		req.OutboundIPs = append(req.OutboundIPs, mailconf.OutboundIP{Address: o.Address, HELO: o.HELO})
	}
	for _, t := range m.Routes {
		if t.User != "" && t.password == "" {
			// without its password the route would sign in with nothing; the
			// rest of the configuration still goes out
			continue
		}
		req.Routes = append(req.Routes, mailconf.Route{Domain: t.Domain, Host: t.Host, Port: t.Port, User: t.User, Password: t.password})
	}
	if m.RelayHost != "" {
		relay, err := m.relay()
		if err != nil {
			return err
		}
		req.Relay = relay
		if m.RelayUser != "" && m.relayPassword != "" {
			req.RelayUser, req.RelayPassword = m.RelayUser, m.relayPassword
		}
	}
	var res mailhelper.ApplyResult
	if err := h.C.CallData(ctx, req, &res); err != nil {
		return err
	}
	h.deliver(ctx, res.Notices)
	return nil
}

// CustomerCreated makes the customer's mail directory.
func (h *HelperMail) CustomerCreated(ctx context.Context, c *store.Customer) error {
	return h.C.Call(ctx, mailhelper.Request{Action: mailhelper.ActionCustomer, Customer: c.ID, UID: c.UID()})
}

// Trash moves the mail of a domain or one mailbox away. It answers without
// doing anything when there is nothing at that path, so it is also the way
// to clear a leftover before a new mailbox gets the path.
func (h *HelperMail) Trash(ctx context.Context, customerID, domain, local string) error {
	return h.C.Call(ctx, mailhelper.Request{Action: mailhelper.ActionTrash, Customer: customerID, Domain: domain, Local: local})
}

// Ping asks whether the helper answers at all.
func (h *HelperMail) Ping(ctx context.Context) error {
	return h.C.Call(ctx, mailhelper.Request{Action: mailhelper.ActionPing})
}

func cutAt(a string) (string, string, bool) {
	for i := len(a) - 1; i >= 0; i-- {
		if a[i] == '@' {
			return a[:i], a[i+1:], true
		}
	}
	return a, "", false
}

// DKIM installs the domain's signing key.
func (h *HelperMail) DKIM(ctx context.Context, k *store.DKIMKey) error {
	return h.C.Call(ctx, mailhelper.Request{Action: mailhelper.ActionDKIM, Domain: k.Domain, Selector: k.Selector, Key: k.Private})
}

// SyncMail gives the helper what only the panel has (the DKIM keys, sealed
// with the server key): at every start, for all domains.
func (s *Server) SyncMail(ctx context.Context) {
	defer s.publishAllDNS(ctx)
	if s.Mail == nil {
		return
	}
	// the helper may still be starting (both services start together)
	for i := 0; i < 30; i++ {
		if err := (&mailhelper.Client{Socket: mailhelper.Socket}).Call(ctx, mailhelper.Request{Action: mailhelper.ActionPing}); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(helperStartWait):
		}
	}
	// after a restore the mail services still carry the configuration of
	// the machine they were installed on; write the settings of the backup
	mark := filepath.Join(s.DataDir, ApplyMailMark)
	if _, err := os.Stat(mark); err == nil {
		// with the sealed passwords opened: after a restore the smart host
		// and the relays of the routes have to sign in as before
		m := s.mailWithSecrets(ctx)
		if err := s.Mail.Apply(ctx, m); err != nil {
			s.log.Error("mail configuration after a restore", "err", err)
		} else {
			s.log.Info("mail configuration written again after a restore", "hostname", m.Hostname)
			_ = os.Remove(mark)
		}
	}
	doms, err := s.store.Domains(ctx, store.Staff, "")
	if err != nil {
		s.log.Error("mail sync", "err", err)
		return
	}
	for _, d := range doms {
		s.installDKIM(ctx, d.ID)
	}
	// mail of deleted mailboxes the helper did not move away earlier
	s.retryMailLeftovers(ctx)
	// the rights of the shared folders live in the mail store, which a
	// backup of the panel does not hold: write them again
	s.syncShares(ctx)
	// The same holds for the spam scripts: they are files in the mail
	// store, and until 0.19 nothing wrote them again, so a setting the
	// helper had refused stayed wrong until somebody saved it once more.
	// An empty customer means every mailbox of the server.
	_ = s.syncSpam(ctx, "", "")
	// The personal scripts too, since 0.20: they are written from the
	// database like the spam ones, so an apply repairs a mailbox whose
	// script the mail server once refused (the half of N3 that 0.19 could
	// not do while ManageSieve was the only writer).
	_ = s.syncSieve(ctx, "", "")
}

// installDKIM makes sure the domain has a key and the helper has it.
func (s *Server) installDKIM(ctx context.Context, domainID string) {
	k, err := s.store.EnsureDKIM(ctx, domainID)
	if err != nil {
		s.log.Error("DKIM key", "domain", domainID, "err", err)
		return
	}
	if s.Mail == nil {
		return
	}
	// A key that is not in the DNS yet makes every signature fail at the
	// receiver, so it waits until the record is published (dkimcheck.go).
	if d, err := s.store.DomainByID(ctx, store.Staff, domainID); err == nil && !d.DKIMPublished {
		return
	}
	if err := s.Mail.DKIM(ctx, k); err != nil {
		s.log.Error("installing the DKIM key", "domain", k.Domain, "err", err)
	}
}

// Unban lifts a firewall block of the mail sign-in guard ("all" clears
// every block). Minutes 0 removes the address from the nftables set.
func (h *HelperMail) Unban(ctx context.Context, ip string) error {
	return h.C.Call(ctx, mailhelper.Request{Action: mailhelper.ActionBan, IP: ip, Minutes: 0, By: "panel"})
}

// ApplyMailMark is the file a restore leaves in the data directory: the
// panel writes the mail configuration of the restored settings at its next
// start and removes the file.
const ApplyMailMark = "apply-mail-settings"

// helperStartWait is how long SyncMail waits between two attempts to reach
// the mail helper at start (a variable so tests do not wait).
var helperStartWait = 2 * time.Second

// DKIMOff stops signing a domain: the helper removes its key and its line
// in the selector map (the DKIM record is not in the DNS).
func (h *HelperMail) DKIMOff(ctx context.Context, domain string) error {
	return h.C.Call(ctx, mailhelper.Request{Action: mailhelper.ActionDKIM, Domain: domain})
}
