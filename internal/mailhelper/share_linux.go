//go:build linux

package mailhelper

// Shared folders: the rights of one folder of one mailbox for another
// mailbox of the same customer.
//
// Dovecot keeps them in the dovecot-acl file of the folder and in the
// list of shared mailboxes; doveadm writes both, which is why the rights
// are set with doveadm and never by writing those files by hand.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Share rights as doveadm names them.
var shareRights = map[string][]string{
	"read":  {"lookup", "read"},
	"write": {"lookup", "read", "write", "write-seen", "write-deleted", "insert", "post", "expunge", "create", "delete"},
}

var (
	shareAddrRE   = regexp.MustCompile(`^[^\s"'\\]{1,100}@[a-z0-9.-]{1,180}$`)
	shareFolderRE = regexp.MustCompile(`^[^\s"'\\-][^"'\\]{0,119}$`)
)

// share gives another mailbox the rights of a folder, or takes them away
// when the rights are empty.
func (s *Server) share(ctx context.Context, r Request) error {
	owner, with, folder := strings.ToLower(strings.TrimSpace(r.Owner)), strings.ToLower(strings.TrimSpace(r.With)), strings.TrimSpace(r.Folder)
	if !shareAddrRE.MatchString(owner) || !shareAddrRE.MatchString(with) || owner == with {
		return fmt.Errorf("share: not two mailboxes")
	}
	if !shareFolderRE.MatchString(folder) {
		return fmt.Errorf("share: %q is not a folder name", folder)
	}
	if r.Rights == "" {
		out, err := s.Run(ctx, "doveadm", "acl", "delete", "-u", owner, folder, "user="+with)
		if err != nil && ownerUnknown(out, err) {
			// the owner is no mail user any more (a terminated customer):
			// nothing in Dovecot to close, and no list to write again
			s.Log.Info("a shared folder of a mailbox Dovecot no longer knows counts as closed", "owner", owner, "with", with, "folder", folder)
			return nil
		}
		if err != nil && !folderGone(out) {
			return fmt.Errorf("doveadm acl delete: %s", firstLine(out, err))
		}
		s.recalcShares(ctx, owner)
		s.Log.Info("a shared folder was closed", "owner", owner, "with", with, "folder", folder)
		return nil
	}
	rights, ok := shareRights[r.Rights]
	if !ok {
		return fmt.Errorf("share: unknown rights %q", r.Rights)
	}
	args := append([]string{"acl", "set", "-u", owner, folder, "user=" + with}, rights...)
	if out, err := s.Run(ctx, "doveadm", args...); err != nil {
		return fmt.Errorf("doveadm acl set: %s", firstLine(out, err))
	}
	s.recalcShares(ctx, owner)
	s.Log.Info("a folder was shared", "owner", owner, "with", with, "folder", folder, "rights", r.Rights)
	return nil
}

// recalcShares writes the list of shared mailboxes of this customer
// again. Setting the rights alone does not touch it (Dovecot 2.4.1,
// found in the lab): the rights are then in the folder, and the other
// mailbox still sees nothing, because a client is told about a shared
// folder only through that list.
func (s *Server) recalcShares(ctx context.Context, owner string) {
	if out, err := s.Run(ctx, "doveadm", "acl", "recalc", "-u", owner); err != nil {
		s.Log.Warn("the list of shared folders was not written again", "owner", owner, "err", firstLine(out, err))
	}
}

// folderGone tells whether doveadm refused because the folder itself is
// no longer there (the owner deleted it in a mail program). The rights
// went with the folder, so there is nothing left to close: answering an
// error here would keep the share in the panel for good, and a mailbox
// with such a share could never be deleted.
func folderGone(out []byte) bool {
	return strings.Contains(string(out), "Mailbox doesn't exist")
}

// exNoUser is the exit code of doveadm for a user the userdb does not
// know (EX_NOUSER of sysexits.h).
const exNoUser = 67

// ownerUnknown tells whether doveadm refused because the userdb does not
// know the owner. The view of mail users leaves out the mailboxes of a
// customer who is not active (mda_users), so a terminated customer's
// mailbox is no Dovecot user any more, and its rights cannot be closed -
// nor do they need to be: they live in the folders of that mailbox, and
// deleting the mailbox or domain moves those folders to the trash.
// Answering an error here would make such a mailbox or domain impossible
// to delete. Assumed wording (Dovecot 2.3 and 2.4): "User doesn't exist"
// or "Unknown user", with exit code 67; the comparison ignores case, and
// the exit code alone is enough, so a reworded message still counts.
// A userdb that cannot answer ("Internal error", "userdb lookup failed")
// is no unknown user and stays an error.
func ownerUnknown(out []byte, err error) bool {
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) && ec.ExitCode() == exNoUser {
		return true
	}
	t := strings.ToLower(string(out))
	return strings.Contains(t, "user doesn't exist") || strings.Contains(t, "user does not exist") || strings.Contains(t, "unknown user")
}
