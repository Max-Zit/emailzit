package web

// Bringing mail back over the API (the right mailboxes:restore).
//
// Asked for by the FullZit routine on 2026-12-28. Everything here is one
// mailbox's own: the caller names a mailbox, a copy and at most a folder,
// and never where the mail goes. The answer never carries a subject, a
// sender or a line of a message - but it does carry the FOLDER NAMES of
// the mailbox, which is new, so the right says so and is off by default.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// restoreNoticeThreshold: more than this many restores through the API
// within an hour and the administrators get a notice naming the token.
// Like the disable notice, it warns and never stands in the way: a real
// incident may need several in a row.
const restoreNoticeThreshold = 3

// apiActionMailboxRestore is the approval this call waits for.
const apiActionMailboxRestore = "api.mailbox.restore"

// apiMailboxBackups lists the nightly copies a mailbox can be restored
// from, and the folders of one of them when ?backup= names it.
func (s *Server) apiMailboxBackups(w http.ResponseWriter, r *http.Request) {
	m := s.apiMailboxOf(w, r)
	if m == nil {
		return
	}
	if stamp := r.URL.Query().Get("backup"); stamp != "" {
		c, err := s.copyByStamp(r.Context(), m.CustomerID, stamp)
		if err != nil {
			s.restoreAPIError(w, err)
			return
		}
		ix, err := s.indexOf(r.Context(), c)
		if err != nil {
			s.restoreAPIError(w, err)
			return
		}
		if ix == nil {
			writeJSON(w, http.StatusOK, map[string]any{"backup": c.Backup, "made_at": c.Made,
				"has_index": false, "folders": []folderList{},
				"note": "this copy was made before the index existed: only the whole mailbox can be brought back"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"backup": c.Backup, "made_at": c.Made,
			"has_index": true, "folders": ix.foldersOf(m.Address)})
		return
	}
	list, err := s.mailCopiesOf(r.Context(), m.CustomerID)
	if err != nil {
		s.restoreAPIError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		out = append(out, map[string]any{"backup": c.Backup, "made_at": c.Made, "has_index": c.HasIdx})
	}
	writeJSON(w, http.StatusOK, map[string]any{"mailbox_id": m.ID, "address": m.Address, "backups": out})
}

// apiMailboxRestore starts a restore. It ALWAYS waits for an
// administrator, whatever the token says: it can fill a mailbox and it
// can bring back what somebody deleted on purpose, so no token decides
// that on its own.
func (s *Server) apiMailboxRestore(w http.ResponseWriter, r *http.Request) {
	key, done := s.apiNeedKey(w, r)
	if done {
		return
	}
	m := s.apiMailboxOf(w, r)
	if m == nil {
		return
	}
	var in struct {
		Backup string  `json:"backup"`
		Folder *string `json:"folder"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	folder := restoreWholeMailbox
	if in.Folder != nil {
		folder = *in.Folder
	}
	// Checked BEFORE the approval is stored, so an administrator is never
	// asked about a restore that cannot run anyway.
	p, err := s.planRestore(r.Context(), m, in.Backup, folder)
	if err != nil {
		s.restoreAPIError(w, err)
		return
	}
	s.apiStoreApproval(w, r, key, apiActionMailboxRestore, "mailbox:"+m.Address,
		fmt.Sprintf("%s of the copy of %s is brought back into %s, in the new folder %q (%d messages, %s)",
			folderWords(folder), p.Copy.Made.Format("2006-01-02"), m.Address, p.Into, p.Messages, humanBytes(p.Bytes)),
		map[string]any{"mailbox_id": m.ID, "backup": in.Backup, "folder": folder})
}

// folderWords says in words what was asked for.
func folderWords(folder string) string {
	switch folder {
	case restoreWholeMailbox:
		return "the whole mailbox"
	case "":
		return "the INBOX"
	}
	return "the folder " + folder
}

// registerRestoreApproval runs the restore once an administrator agreed.
func (s *Server) registerRestoreApproval() {
	s.registerAPIApproval(apiActionMailboxRestore, func(ctx context.Context, a *store.Approval, body []byte) error {
		m, in, err := approvalMailbox(ctx, s, body)
		if err != nil {
			return err
		}
		folder := restoreWholeMailbox
		if f, ok := in["folder"].(string); ok {
			folder = f
		}
		// Worked out again at the moment it runs: the mailbox may have
		// filled up while the approval waited, and the copy may have
		// been pruned off the target.
		p, err := s.planRestore(ctx, m, str(in["backup"]), folder)
		if err != nil {
			return err
		}
		by := "approval"
		if a != nil && a.DecidedBy != "" {
			by = a.DecidedBy
		}
		res, err := s.runMailRestore(ctx, m, p, by)
		if err != nil {
			return err
		}
		// What the console is told afterwards. The FOLDER is the one the
		// helper really used, not the one the request promised: a second
		// restore of the same night goes into "Restored <date> 2", and
		// FullZit saw exactly that happen on a live server.
		if a != nil {
			a.ResultFolder, a.ResultMessages = res.Folder, res.Files
		}
		s.countAPIRestore(ctx, a)
		return nil
	})
}

// countAPIRestore warns the administrators when a token brings mail back
// again and again.
func (s *Server) countAPIRestore(ctx context.Context, a *store.Approval) {
	if a == nil {
		return
	}
	n, err := s.store.CountAuditAction(ctx, "mailbox.restore", s.now().Add(-time.Hour))
	if err != nil || n <= restoreNoticeThreshold {
		return
	}
	s.notifyAdmins(ctx, "mail-restore-many",
		fmt.Sprintf("%d restores of mail within an hour", n),
		fmt.Sprintf("Mail was brought back out of the nightly copies %d times in the last hour.\n\n"+
			"Every one of them was approved by an administrator and nothing was deleted, so this is\n"+
			"not a failure - but it is unusual enough to be worth a look at the audit log.", n))
}

// approvalMailbox reads the mailbox and the body of a stored approval.
func approvalMailbox(ctx context.Context, s *Server, body []byte) (*store.Mailbox, map[string]any, error) {
	var in map[string]any
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, nil, err
	}
	id, _ := in["mailbox_id"].(string)
	m, err := s.store.MailboxByID(ctx, store.Staff, id)
	if err != nil {
		return nil, in, err
	}
	// The same second look as in apiwrite.go: the id was checked when the
	// call came in, and the link may have changed since (R6/R7).
	if !s.ctxServes(ctx, m.CustomerID) {
		return nil, in, errRightGone
	}
	return m, in, nil
}

// restoreAPIError answers a console without handing it the inside of this
// server. A restore talks to the backup target over SSH, so the raw error
// can carry its host name, a path or a key fingerprint; storeAPIError
// would put that straight into the answer. A sentence meant for a person
// (uiMsg) is passed on, because that is what it is for; anything else
// becomes one line and goes to the log.
func (s *Server) restoreAPIError(w http.ResponseWriter, err error) {
	var say uiMsg
	if errors.As(err, &say) {
		apiError(w, http.StatusConflict, "not_possible", say.Error(), "")
		return
	}
	s.log.Error("a restore call failed", "err", err)
	apiError(w, http.StatusBadGateway, "backup_unreachable", "the backup target could not be read", "")
}
