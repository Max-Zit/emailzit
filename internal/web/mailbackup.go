package web

// The mail of the customers in the nightly backup.
//
// The console backup holds the database, the keys and the settings — not
// one message. The mail itself lives in /var/vmail, and until now the
// only copy of it was whatever the operator arranged outside EmailZit
// (BackupZit over the whole folder, or the export of a single customer by
// hand). For a small server that is one step too many, and a mail server
// without a copy of the mail is a mail server waiting for a dead disk.
//
// So the nightly run can also export every active customer and put the
// export next to the console backup on the SFTP target, sealed with the
// same passphrase. Nothing new is invented: the export is the one the
// customer page writes, and the import on the customer page reads it back
// — including a sealed file, so a restore needs nothing but the panel and
// the passphrase.
//
// It writes a FULL copy of every customer each night. That is honest for
// a server with a few gigabytes of mail and wrong for a big one, which is
// why it is off by default and the page says so.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/backup"
	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/store"
)

// MailBackup says whether the nightly run also copies the mail of the
// customers, and how many copies of each customer stay on the target.
type MailBackup struct {
	Enabled bool `json:"enabled,omitempty"`
	Keep    int  `json:"keep,omitempty"`
	// Hours is how long the whole nightly run may take (0 = the default,
	// six). A server with more mail than fits is told so every morning
	// instead of quietly backing up the first customers by alphabet.
	Hours int `json:"hours,omitempty"`
	// ResumeAt is the customer the last run did not reach first: the next
	// run starts there, so a run that is cut every night still gets round
	// to everybody instead of always the same first customers.
	ResumeAt string `json:"resume_at,omitempty"`
	// Last* describe the last run.
	LastRun       time.Time `json:"last_run,omitempty"`
	LastCustomers int       `json:"last_customers,omitempty"`
	// LastSize is a tar size, so it is signed; the page's formatter wants
	// an unsigned number and reads it through LastBytes() below. It was
	// called LastBytes until 0.21, which made the template ask the
	// formatter for an int64 and fail at EXECUTION - so the whole backup
	// page answered "internal error" from the first mail export onwards,
	// in every version since 0.12.0. The JSON name stays `last_bytes`:
	// the settings of every installed server already hold it.
	LastSize       int64  `json:"last_bytes,omitempty"`
	LastError      string `json:"last_error,omitempty"`
	LastFailed     int    `json:"last_failed,omitempty"`      // customers whose backup failed
	LastNotReached int    `json:"last_not_reached,omitempty"` // customers the time limit cut off
}

// Limits of the time the nightly run may take.
const (
	backupHoursDefault = 6
	backupHoursMax     = 20
)

// RunHours is the time limit of the nightly run in hours.
func (m MailBackup) RunHours() int {
	if m.Hours < 1 || m.Hours > backupHoursMax {
		return backupHoursDefault
	}
	return m.Hours
}

// LastBytes is the size of the last run for the page, the same way
// BackupSettings.LastBytes is (consolebackup.go). A method, not a field:
// `{{$.Bytes …}}` takes a uint64, and a field of another type is a
// template error nobody sees until the page is rendered with real data.
func (m MailBackup) LastBytes() uint64 { return uint64(max(m.LastSize, 0)) } // #nosec G115 -- non-negative

// backupOneCustomer backs up the mail of one customer (tests replace it:
// the real one needs the root helper).
var backupOneCustomer = (*Server).backupCustomerMail

// resumeOrder puts the customer the last run did not reach first and the
// ones before it at the end, keeping the order otherwise.
func resumeOrder(cs []*store.Customer, at string) []*store.Customer {
	for i, c := range cs {
		if c.ID == at && i > 0 {
			out := make([]*store.Customer, 0, len(cs))
			return append(append(out, cs[i:]...), cs[:i]...)
		}
	}
	return cs
}

// mailBackupPrefix starts the name of a mail backup on the target:
// mail-<customer>-<time>.ezm. The customer is part of the prefix, so the
// pruning of one customer never touches another.
const mailBackupPrefix = "mail-"

// mailBackupName is the file name of one customer's backup.
func mailBackupName(customerID string, at time.Time) string {
	return mailBackupPrefix + customerID + "-" + at.UTC().Format("20060102-150405") + ".ezm"
}

// runMailBackup exports every active customer and copies the export to
// the SFTP target, sealed with the backup passphrase. It returns what to
// write into the settings, and false when not every customer was backed
// up: one failed, the time limit cut the run, or nothing could start.
func (s *Server) runMailBackup(ctx context.Context, b BackupSettings, by string) (MailBackup, bool) {
	out := MailBackup{Enabled: true, Keep: b.Mail.Keep, Hours: b.Mail.Hours, LastRun: s.now()}
	pass, err := s.backupPassphrase(b)
	if err != nil {
		out.LastError = clip(err.Error(), 300)
		out.ResumeAt = b.Mail.ResumeAt
		return out, false
	}
	var notes []string
	if !b.SFTP.Enabled {
		notes = append(notes, "no SFTP target: the exports stay on this server")
	}
	// every customer: a page of 500 left the ones after it without a
	// backup, and nobody noticed
	cs, err := s.store.Customers(ctx, store.CustomerFilter{Limit: store.All})
	if err != nil {
		out.LastError = clip(err.Error(), 300)
		out.ResumeAt = b.Mail.ResumeAt
		return out, false
	}
	cs = resumeOrder(cs, b.Mail.ResumeAt)
	var failed, notReached []string
	cut := -1
	for i, c := range cs {
		if ctx.Err() != nil {
			cut = i
			break
		}
		if c.Status == store.CustomerTerminated {
			continue
		}
		size, err := backupOneCustomer(s, ctx, b, pass, c, by)
		if err != nil {
			if ctx.Err() != nil {
				// the time limit, not this customer: it was not backed up
				// and goes first the next night
				cut = i
				break
			}
			s.log.Error("mail backup of a customer", "customer", c.ID, "err", err)
			failed = append(failed, c.Name)
			continue
		}
		out.LastCustomers++
		out.LastSize += size
	}
	if cut >= 0 {
		// The run did not get round to these. Leaving them out of the
		// count made a cut run look like a good one with fewer customers.
		for _, c := range cs[cut:] {
			if c.Status == store.CustomerTerminated {
				continue
			}
			if out.ResumeAt == "" {
				out.ResumeAt = c.ID
			}
			notReached = append(notReached, c.Name)
		}
		s.log.Error("the nightly mail backup ran out of time", "hours", b.Mail.RunHours(), "not_backed_up", len(notReached))
	}
	out.LastFailed, out.LastNotReached = len(failed), len(notReached)
	var msgs []string
	if len(notReached) > 0 {
		msgs = append(msgs, fmt.Sprintf("stopped after %d h, %d customers not backed up (they go first next time): %s",
			b.Mail.RunHours(), len(notReached), strings.Join(notReached, ", ")))
	}
	if len(failed) > 0 {
		msgs = append(msgs, fmt.Sprintf("%d of %d customers failed: %s", len(failed), len(cs), strings.Join(failed, ", ")))
	}
	if msgs = append(msgs, notes...); len(msgs) > 0 {
		out.LastError = clip(strings.Join(msgs, "; "), 300)
	}
	return out, len(failed) == 0 && len(notReached) == 0
}

// backupCustomerMail exports one customer and copies the export sealed.
func (s *Server) backupCustomerMail(ctx context.Context, b BackupSettings, pass string, c *store.Customer, by string) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, mailhelper.ExportTimeout)
	defer cancel()
	res, err := s.runExport(ctx, c, by)
	if err != nil {
		return 0, err
	}
	if !b.SFTP.Enabled {
		return res.Size, nil // the export on this server is all there is
	}
	sftp, err := s.sftpOf(b)
	if err != nil {
		return 0, err
	}
	local := filepath.Join(s.exportDir(c.ID), res.File)
	f, err := os.Open(local) // #nosec G304 -- our own folder, name from the helper
	if err != nil {
		return 0, err
	}
	defer f.Close()
	pr, pw := io.Pipe()
	go func() {
		w, err := backup.Seal(pw, pass)
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(w, f); err != nil {
			pw.CloseWithError(err)
			return
		}
		pw.CloseWithError(w.Close())
	}()
	name := mailBackupName(c.ID, s.now())
	if err := backup.UploadSFTP(ctx, sftp, name, mailBackupPrefix+c.ID+"-", max(b.Mail.Keep, 1), pr); err != nil {
		return 0, err
	}
	// The index beside it (0.20): which folders each mailbox had and how
	// much is in them, so a restore can offer a choice without reading
	// the whole copy back. It is read off the LOCAL export, which is
	// still here, and sealed like the copy because folder names say
	// plenty. A failure here costs the choice, never the backup.
	if err := s.uploadMailIndex(ctx, sftp, local, name, pass); err != nil {
		s.log.Warn("the index of the nightly mail copy was not written", "customer", c.ID, "err", err)
	}
	// The copy on the target is sealed; the one here is the mail of every
	// mailbox of the customer in plain text, readable by the panel user,
	// and nobody asked for it — the nightly run made it only to upload it.
	// It goes as soon as the upload succeeded. The export a person asks
	// for on the customer page stays where it is.
	_ = f.Close()
	if err := os.Remove(local); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Warn("the nightly mail export could not be removed after the upload", "customer", c.ID, "err", err)
	}
	return res.Size, nil
}

// uploadMailIndex counts the local export and puts the sealed index next
// to the copy on the target.
func (s *Server) uploadMailIndex(ctx context.Context, sftp backup.SFTP, local, name, pass string) error {
	f, err := os.Open(local) // #nosec G304 -- our own folder, name from the helper
	if err != nil {
		return err
	}
	defer f.Close()
	ix, err := buildMailIndex(f, s.now())
	if err != nil {
		return err
	}
	raw, err := ix.bytes()
	if err != nil {
		return err
	}
	pr, pw := io.Pipe()
	go func() {
		w, err := backup.Seal(pw, pass)
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		if _, err := w.Write(raw); err != nil {
			pw.CloseWithError(err)
			return
		}
		pw.CloseWithError(w.Close())
	}()
	return backup.UploadPlainSFTP(ctx, sftp, name+indexSuffix, pr)
}

// backupPassphrase opens the sealed passphrase of the backups.
func (s *Server) backupPassphrase(b BackupSettings) (string, error) {
	if b.Passphrase == "" {
		return "", uiMsg("Set a passphrase for the backups first.")
	}
	pass, err := s.store.OpenSecret(sealBackupKey, b.Passphrase)
	if err != nil {
		return "", uiMsg("The passphrase of the backups cannot be read; set it again.")
	}
	return pass, nil
}
