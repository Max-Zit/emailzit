package web

// Bringing mail back out of a nightly copy.
//
// "I deleted the folder Contracts last week." Trash and Junk are emptied
// by the nightly clean-up and the nightly mail copy could only be taken
// back as a whole customer, so the answer used to be no.
//
// What this does: it reads ONE copy off the backup target, picks the mail
// of ONE mailbox (and of one folder of it, when one is named) out of it,
// and writes it into a NEW folder of that same mailbox. Nothing is
// replaced, nothing is moved, nothing is deleted. If the choice was
// wrong, the folder is deleted again and nobody lost a message.
//
// Four things are deliberate, and each is here because it could go wrong:
//
//  1. The mail of a person who asked to have it deleted can come back.
//     That is not a technical risk, it is a human one, so the folder is
//     named in plain sight, the audit records it, the administrators get
//     a notice - and the OWNER of the mailbox is told as well, in their
//     own mailbox. Mail that reappears with nobody saying so is the kind
//     of surprise that costs trust.
//  2. The copy is the whole customer's mail in plain text once it is
//     unsealed. The nightly run deletes its local export for exactly that
//     reason. So the unsealed file lives in a directory of its own, with
//     0600, and is removed when this returns, when it fails, and at the
//     next start of the panel in case neither happened.
//  3. Room is checked twice: the mailbox's quota, so a restore cannot
//     fill it up, and the free disk, so it cannot fill the server.
//  4. One restore at a time on the server. Two at once would each think
//     the free space was theirs.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/emailzit/internal/backup"
	"github.com/max-zit/emailzit/internal/mailhelper"
	"github.com/max-zit/emailzit/internal/store"
)

// restoreWholeMailbox is the folder value that means "everything".
const restoreWholeMailbox = "*"

// restoreRunning makes sure only one restore runs on this server.
var restoreRunning sync.Mutex

// errRestoreRunning is the answer while another one is on.
var errRestoreRunning = uiMsg("Another restore is running. Wait for it to finish.")

// errNoMailBackups is the answer when there is nothing to restore from.
var errNoMailBackups = uiMsg("This server keeps no nightly copy of the mail, or none has been made yet.")

// mailCopy is one nightly copy of a customer on the target.
type mailCopy struct {
	Name    string    `json:"-"`
	Made    time.Time `json:"made_at"`
	HasIdx  bool      `json:"has_index"`
	Backup  string    `json:"backup"` // what a caller names it: 20261229-010000
	Folders []folderList
}

// restoreDir is where the unsealed copy waits for the helper. It is NOT
// the import directory: an archive there is offered for import on the
// customer page, and this one is nobody's to import.
func (s *Server) restoreDir(customerID string) string {
	return filepath.Join(s.DataDir, "restores", customerID)
}

// SweepRestores removes what a restore left behind: a panel that was
// stopped in the middle would otherwise leave a customer's whole mail
// unsealed on disk. Called once at start.
func (s *Server) SweepRestores() {
	base := filepath.Join(s.DataDir, "restores")
	if err := os.RemoveAll(base); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Warn("the leftovers of a restore could not be removed", "dir", base, "err", err)
	}
}

// mailCopiesOf lists the nightly copies of a customer, newest first.
func (s *Server) mailCopiesOf(ctx context.Context, customerID string) ([]mailCopy, error) {
	b := s.backupSettings(ctx)
	if !b.Mail.Enabled || !b.SFTP.Enabled {
		return nil, errNoMailBackups
	}
	sftp, err := s.sftpOf(b)
	if err != nil {
		return nil, err
	}
	names, err := backup.ListSFTP(ctx, sftp)
	if err != nil {
		return nil, err
	}
	prefix := mailBackupPrefix + customerID + "-"
	has := map[string]bool{}
	for _, n := range names {
		if strings.HasSuffix(n, indexSuffix) {
			has[strings.TrimSuffix(n, indexSuffix)] = true
		}
	}
	var out []mailCopy
	for _, n := range names {
		if !strings.HasPrefix(n, prefix) || strings.HasSuffix(n, indexSuffix) || strings.HasSuffix(n, ".part") {
			continue
		}
		stamp := strings.TrimSuffix(strings.TrimPrefix(n, prefix), ".ezm")
		made, err := time.Parse("20060102-150405", stamp)
		if err != nil {
			continue
		}
		out = append(out, mailCopy{Name: n, Made: made.UTC(), HasIdx: has[n], Backup: stamp})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Made.After(out[j].Made) })
	if len(out) == 0 {
		return nil, errNoMailBackups
	}
	return out, nil
}

// copyByStamp finds one copy of a customer by its 20261229-010000 name.
func (s *Server) copyByStamp(ctx context.Context, customerID, stamp string) (*mailCopy, error) {
	list, err := s.mailCopiesOf(ctx, customerID)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Backup == stamp {
			return &list[i], nil
		}
	}
	return nil, uiMsg("There is no copy of that night. Choose one of the copies that are there.")
}

// indexOf reads the sealed index beside a copy. A copy from before 0.20
// has none: that is not an error, it only means no folder can be chosen.
func (s *Server) indexOf(ctx context.Context, c *mailCopy) (*mailIndex, error) {
	if !c.HasIdx {
		return nil, nil
	}
	b := s.backupSettings(ctx)
	sftp, err := s.sftpOf(b)
	if err != nil {
		return nil, err
	}
	pass, err := s.backupPassphrase(b)
	if err != nil {
		return nil, err
	}
	var buf strings.Builder
	if _, err := backup.DownloadSFTP(ctx, sftp, c.Name+indexSuffix, &buf, 8<<20); err != nil {
		return nil, err
	}
	r, err := backup.Unseal(strings.NewReader(buf.String()), pass)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		return nil, err
	}
	var ix mailIndex
	if err := json.Unmarshal(raw, &ix); err != nil {
		return nil, err
	}
	return &ix, nil
}

// restorePlan is what a restore would do, worked out before it starts.
type restorePlan struct {
	Copy     *mailCopy
	Folder   string // "*" the whole mailbox, "" the INBOX, else the name
	Into     string
	Messages int
	Bytes    int64
}

// planRestore checks the choice and the room. It is the only place that
// decides whether a restore may run, so the page and the API cannot
// disagree about it.
func (s *Server) planRestore(ctx context.Context, m *store.Mailbox, stamp, folder string) (*restorePlan, error) {
	c, err := s.copyByStamp(ctx, m.CustomerID, stamp)
	if err != nil {
		return nil, err
	}
	ix, err := s.indexOf(ctx, c)
	if err != nil {
		return nil, err
	}
	return planFromIndex(m, c, ix, folder)
}

// planFromIndex is the deciding part on its own: what a restore would
// write and whether it fits. It touches nothing, so the page, the API and
// the approval all get the same answer, and a test can ask it directly.
func planFromIndex(m *store.Mailbox, c *mailCopy, ix *mailIndex, folder string) (*restorePlan, error) {
	p := &restorePlan{Copy: c, Folder: folder, Into: restoreFolderName(c.Made)}
	switch {
	case ix == nil && folder != restoreWholeMailbox:
		return nil, uiMsg("This copy was made before the index existed, so a single folder cannot be picked out of it. The whole mailbox can be brought back.")
	case ix == nil:
		// No index: the size is unknown until it runs. The helper checks
		// the free disk as it writes; the quota cannot be checked in
		// advance, so the person is told that.
		return p, nil
	}
	found := false
	for _, f := range ix.foldersOf(m.Address) {
		if folder == restoreWholeMailbox || f.Name == folder {
			p.Messages += f.Messages
			p.Bytes += f.Bytes
			found = true
		}
	}
	if !found {
		return nil, uiMsg("That folder is not in this copy.")
	}
	if p.Messages == 0 {
		return nil, uiMsg("That folder holds no mail in this copy.")
	}
	// The quota, so a restore cannot fill the mailbox up. m.QuotaMB of 0
	// means the package's own limit is not set here: then there is
	// nothing to compare with.
	if quota := int64(m.QuotaMB) << 20; quota > 0 && m.UsedBytes+p.Bytes > quota {
		// No number in the sentence: the flash is translated as a whole
		// string, so a sentence with a value in it would never match a
		// catalog. The size of every folder is on the page above anyway.
		return nil, uiMsg("The mailbox does not have room for this. Make room first, or bring back a smaller folder.")
	}
	return p, nil
}

// restoreFolderName is the folder the mail lands in. The date is the
// NIGHT the copy was made, not today: two restores of two different
// nights then do not pour into one folder.
func restoreFolderName(made time.Time) string {
	return "Restored " + made.Format("2006-01-02")
}

// runMailRestore does it: the copy off the target, unsealed into a
// directory of its own, the helper, and the file gone again.
func (s *Server) runMailRestore(ctx context.Context, m *store.Mailbox, p *restorePlan, by string) (*mailhelper.RestoreResult, error) {
	if !restoreRunning.TryLock() {
		return nil, errRestoreRunning
	}
	defer restoreRunning.Unlock()
	if s.Mail == nil {
		return nil, uiMsg("The mail server helper is not running.")
	}
	b := s.backupSettings(ctx)
	sftp, err := s.sftpOf(b)
	if err != nil {
		return nil, err
	}
	pass, err := s.backupPassphrase(b)
	if err != nil {
		return nil, err
	}
	dir := s.restoreDir(m.CustomerID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// The name the helper opens: <stamp>.tar.gz in its customer folder.
	file := filepath.Join(dir, p.Copy.Backup+".tar.gz")
	defer func() {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.log.Error("the unsealed copy could not be removed after a restore", "file", file, "err", err)
		}
		_ = os.Remove(dir)
	}()
	if err := s.fetchUnsealed(ctx, sftp, p.Copy.Name, pass, file); err != nil {
		return nil, err
	}
	res, err := s.Mail.Restore(ctx, m.CustomerID, m.Address, p.Copy.Backup, p.Folder, p.Into)
	if err != nil {
		return nil, err
	}
	s.afterRestore(ctx, m, p, res, by)
	return res, nil
}

// fetchUnsealed reads a copy off the target and writes it unsealed into
// file, which is created fresh and readable by nobody else.
func (s *Server) fetchUnsealed(ctx context.Context, sftp backup.SFTP, name, pass, file string) error {
	_ = os.Remove(file)
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- our own directory
	if err != nil {
		return err
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		r, err := backup.Unseal(pr, pass)
		if err != nil {
			done <- err
			_, _ = io.Copy(io.Discard, pr) // let the download finish
			return
		}
		// The copy of a whole customer can be gigabytes and the size is
		// not known before it arrives, so the room is looked at while it
		// is written instead of once at the start. A full disk here is
		// the panel's own database partition.
		_, err = io.Copy(&roomWriter{w: f, dir: filepath.Dir(file)}, r)
		done <- err
	}()
	_, derr := backup.DownloadSFTP(ctx, sftp, name, pw, 0)
	_ = pw.CloseWithError(derr)
	uerr := <-done
	cerr := f.Close()
	switch {
	case derr != nil:
		return fmt.Errorf("the copy could not be read from the backup target: %w", derr)
	case uerr != nil:
		return fmt.Errorf("the copy could not be opened with the backup passphrase: %w", uerr)
	}
	return cerr
}

// afterRestore writes it down and tells the people it concerns.
func (s *Server) afterRestore(ctx context.Context, m *store.Mailbox, p *restorePlan, res *mailhelper.RestoreResult, by string) {
	what := p.Folder
	switch what {
	case restoreWholeMailbox:
		what = "the whole mailbox"
	case "":
		what = "the INBOX"
	}
	_ = s.store.Audit(ctx, by, "local", "mailbox.restore", "mailbox:"+m.Address,
		fmt.Sprintf("%s of the copy of %s brought back into %q: %d messages, %s",
			what, p.Copy.Made.Format("2006-01-02"), res.Folder, res.Files, humanBytes(res.Bytes)))
	s.notifyAdmins(ctx, "mail-restore",
		"mail was brought back into "+m.Address,
		"Mail out of the nightly copy of "+p.Copy.Made.Format("2006-01-02")+" was written into the mailbox\n"+
			m.Address+", in the new folder \""+res.Folder+"\".\n\n"+
			"What: "+what+"\nMessages: "+fmt.Sprint(res.Files)+"\nSize: "+humanBytes(res.Bytes)+"\nBy: "+by+"\n\n"+
			"Nothing was replaced or deleted. If this was not wanted, delete that folder.")
	// The owner of the mailbox hears it too. Mail that turns up again
	// without a word is a surprise nobody should have to work out.
	if s.Mail != nil {
		err := s.Mail.Notice(ctx, m.Address, "Mail was brought back into your mailbox",
			"Mail from the backup of "+p.Copy.Made.Format("2006-01-02")+" was written into your mailbox,\n"+
				"in the new folder \""+res.Folder+"\": "+fmt.Sprint(res.Files)+" message(s).\n\n"+
				"Nothing in your other folders was changed. If you did not ask for this,\n"+
				"speak to whoever looks after your mail.")
		if err != nil {
			s.log.Warn("the mailbox was not told about the restore", "mailbox", m.Address, "err", err)
		}
	}
}

// Restore asks the helper to copy the mail out of the unsealed archive.
func (h *HelperMail) Restore(ctx context.Context, customerID, address, name, folder, into string) (*mailhelper.RestoreResult, error) {
	local, domain, _ := cutAt(address)
	req := mailhelper.Request{Action: mailhelper.ActionRestore, Customer: customerID,
		Local: local, Domain: domain, Name: name, Folder: folder, Into: into}
	var res mailhelper.RestoreResult
	if err := h.C.CallData(ctx, req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// restoreErrText turns a failure into one sentence for the page. A
// restore talks to the backup target over SSH, so the raw error can
// carry a host name, a path or a key fingerprint: none of that belongs
// on a page, and the log is where it goes.
func (s *Server) restoreErrText(err error) string {
	var say uiMsg
	if errors.As(err, &say) {
		return say.Error()
	}
	s.log.Error("bringing mail back failed", "err", err)
	// uiMsg, although nothing here is an error any more: it is the only
	// form the catalog extractor reads, and a sentence a person sees in
	// English while the rest of the page is in their language is a bug of
	// its own (R3 of 0.21).
	return uiMsg("The mail could not be brought back. Look at the log of the panel.").Error()
}

// restoreSpaceReserve is how much has to stay free where the unsealed
// copy is written. The same figure the helper keeps free on the mail
// store: a restore must not be the reason a server runs out of disk.
const restoreSpaceReserve = 2 << 30 // 2 GiB

// roomCheckEvery is how much is written between two looks at the room.
const roomCheckEvery = 64 << 20 // 64 MiB

// roomWriter stops writing when the disk is about to fill.
type roomWriter struct {
	w     io.Writer
	dir   string
	since int64
	first bool
}

func (c *roomWriter) Write(p []byte) (int, error) {
	if !c.first {
		c.first = true
		if err := c.room(); err != nil {
			return 0, err
		}
	}
	if c.since += int64(len(p)); c.since >= roomCheckEvery {
		c.since = 0
		if err := c.room(); err != nil {
			return 0, err
		}
	}
	return c.w.Write(p)
}

func (c *roomWriter) room() error {
	free, ok := freeBytes(c.dir)
	if !ok || free >= restoreSpaceReserve {
		return nil
	}
	return uiMsg("There is not enough room on this server to read the copy back. Make room first.")
}
