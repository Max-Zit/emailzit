package mailhelper

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/max-zit/emailzit/internal/mailimport"
	"github.com/max-zit/emailzit/internal/sieve"
)

// Bringing mail back out of a nightly copy (0.20).
//
// What this does NOT do is as important as what it does:
//
//   - it writes into ONE mailbox, the one named in the request, and into a
//     folder that did not exist a moment ago. Nothing is replaced, nothing
//     is moved and nothing is deleted, so a restore can be wrong without
//     costing anybody a message.
//   - the target folder is built here out of Into, never taken from the
//     archive. An archive entry decides only WHICH messages are copied,
//     never where they land.
//   - the address in the archive must be the mailbox that was asked for.
//     The nightly copy holds a whole customer, so without that check a
//     restore of one mailbox could pour another's mail into it.
//
// The archive is the panel's unsealed copy in RestoreDir; the panel
// removes it again as soon as this returns (web/mailrestore.go).

// maildirFolder maps a path inside a Maildir to the folder it belongs to
// ("" is INBOX) and the name of the message file. ok is false for
// anything that is not a message in cur/ or new/ - the indexes, the
// subscription list, the uid list and whatever tmp/ still holds belong to
// the folder they were written for and must not travel.
func maildirFolder(rel string) (folder, sub, name string, ok bool) {
	parts := strings.Split(rel, "/")
	if len(parts) > 0 && strings.HasPrefix(parts[0], ".") {
		folder, parts = strings.TrimPrefix(parts[0], "."), parts[1:]
		// The folder NAME comes out of the archive and is appended to the
		// new folder's name when a whole mailbox is brought back. os.Root
		// already stops a path leaving the Maildir, so this is the second
		// line and not the first - but a name that is "." or ".." or
		// carries a control character has no business becoming a folder
		// of somebody's mailbox either.
		if folder == "" || folder == "." || folder == ".." || strings.HasPrefix(folder, ".") ||
			strings.ContainsAny(folder, "/\\\x00") || sieve.HasControl(folder, false) {
			return "", "", "", false
		}
	}
	if len(parts) != 2 || (parts[0] != "cur" && parts[0] != "new") {
		return "", "", "", false
	}
	if parts[1] == "" || strings.HasPrefix(parts[1], ".") {
		return "", "", "", false
	}
	return folder, parts[0], parts[1], true
}

// restoreMail copies the messages of one folder (or of the whole mailbox)
// out of an archive into a new folder of the same mailbox.
func (s *Server) restoreMail(ctx context.Context, r Request) (*RestoreResult, error) {
	addr := strings.ToLower(r.Local + "@" + r.Domain)
	var uid int
	var home string
	err := s.DB.QueryRow(ctx, `SELECT uid, home FROM mda_users WHERE username = $1 AND home LIKE $2`,
		addr, "/var/vmail/"+r.Customer+"/%").Scan(&uid, &home)
	if err != nil {
		return nil, errors.New("no such mailbox on this server")
	}
	f, err := openImport(RestoreDir, r.Customer, r.Name+".tar.gz")
	if err != nil {
		return nil, errors.New("the archive is missing")
	}
	defer f.Close()
	if err := s.spaceLeft(); err != nil {
		return nil, err
	}
	md, err := s.prepareMaildir(r.Customer, home, uid)
	if err != nil {
		return nil, err
	}
	rt, err := os.OpenRoot(fdPath(md))
	_ = md.Close()
	if err != nil {
		return nil, err
	}
	defer rt.Close()

	// The folder must really be a NEW one. That is the whole safety of a
	// restore: if the choice was wrong, the folder is deleted again and
	// nobody lost a message. A mailbox that already has a folder of that
	// name - a second restore of the same night, or a folder the person
	// made and called the same thing - gets the next free name, and the
	// answer carries the name that was really used.
	into, err := freeFolderName(rt, r.Into)
	if err != nil {
		return nil, err
	}
	r.Into = into
	res := &RestoreResult{Folder: into}
	made := map[string]bool{}
	var sinceCheck int64
	err = mailimport.Each(f, mailimport.FormatEmailZit, func(a, rel string, h *tar.Header, body io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// The copy holds the whole customer: everybody else's mail is
		// walked past, never written.
		if !strings.EqualFold(a, addr) {
			return nil
		}
		folder, sub, name, ok := maildirFolder(rel)
		if !ok || skipFile(rel) {
			return nil
		}
		// r.Folder is the folder that was asked for; "*" is the whole
		// mailbox, "" is the INBOX alone.
		if r.Folder != "*" && folder != strings.TrimPrefix(r.Folder, ".") {
			return nil
		}
		if sinceCheck += h.Size; sinceCheck >= spaceCheckEvery {
			sinceCheck = 0
			if err := s.spaceLeft(); err != nil {
				return err
			}
		}
		// Where it lands: the new folder, and under it the source folder
		// when the whole mailbox is brought back, so what was apart stays
		// apart. Built from Into and the source NAME; no path from the
		// archive is used.
		target := "." + r.Into
		if r.Folder == "*" && folder != "" {
			target += "." + folder
		}
		if !made[target] {
			if err := makeMaildirFolder(rt, target, uid); err != nil {
				return fmt.Errorf("the folder could not be made: %w", err)
			}
			made[target] = true
		}
		dst := path.Join(target, sub, name)
		out, err := rt.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if errors.Is(err, fs.ErrExist) {
			return nil // the same message twice in one archive
		}
		if err != nil {
			// A message that cannot be written is left out rather than
			// stopping the whole restore, but it is not left silent: the
			// count the person reads would otherwise be short with no
			// explanation anywhere.
			s.Log.Warn("a message could not be written back", "mailbox", addr, "file", dst, "err", err)
			res.Skipped++
			return nil
		}
		_, werr := io.Copy(out, io.LimitReader(body, h.Size))
		if err := out.Chown(uid, uid); werr == nil {
			werr = err
		}
		if err := out.Close(); werr == nil {
			werr = err
		}
		if werr != nil {
			_ = rt.Remove(dst)
			return werr
		}
		_ = rt.Chtimes(dst, h.ModTime, h.ModTime)
		res.Files++
		res.Bytes += h.Size
		return nil
	})
	// R4 of 0.21: nothing written means the folders are taken away again.
	// They are made before the first message of each one, so a restore
	// that writes nothing - every write refused, or a folder that turns
	// out to hold no mail in this copy after all - used to leave an empty
	// ".Restored <date>" in the mailbox, unsubscribed, and the next
	// attempt went to "Restored <date> 2". A folder with SOME mail in it
	// stays: the mail is really there, and the person is told the name.
	if res.Files == 0 {
		for t := range made {
			removeMaildirFolder(rt, t)
		}
		if err != nil {
			return res, err
		}
		return res, errors.New("that folder holds no mail in this copy")
	}
	if err != nil {
		return res, err
	}
	for t := range made {
		if err := subscribeFolder(rt, strings.TrimPrefix(t, "."), uid); err != nil {
			// Not fatal: the mail is there and a client that lists all
			// folders sees it. Most do not, so it is worth a line.
			s.Log.Warn("the restored folder was not subscribed", "mailbox", addr, "folder", t, "err", err)
		}
	}
	_, _ = s.Run(ctx, "doveadm", "quota", "recalc", "-u", addr)
	// Dovecot has to notice a folder somebody else wrote.
	_, _ = s.Run(ctx, "doveadm", "force-resync", "-u", addr, "*")
	return res, nil
}

// removeMaildirFolder takes an EMPTY folder away again. Only ever called
// for a folder this restore made a moment ago and wrote nothing into, so
// the three directories are empty and rt.Remove refuses anything else -
// it cannot delete a folder that holds mail even if it were asked to.
func removeMaildirFolder(rt *os.Root, name string) {
	for _, d := range []string{path.Join(name, "cur"), path.Join(name, "new"), path.Join(name, "tmp"), name} {
		_ = rt.Remove(d)
	}
}

// makeMaildirFolder makes a Maildir++ folder with its three directories.
func makeMaildirFolder(rt *os.Root, name string, uid int) error {
	for _, d := range []string{name, path.Join(name, "cur"), path.Join(name, "new"), path.Join(name, "tmp")} {
		if err := rt.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		_ = rt.Lchown(d, uid, uid)
	}
	return nil
}

// subscribeFolder adds the folder to the mailbox's subscription list, so
// a mail program shows it without the person going looking. The file is
// one folder name per line; a name that is already there is left alone.
func subscribeFolder(rt *os.Root, name string, uid int) error {
	const file = "subscriptions"
	old, err := fs.ReadFile(rt.FS(), file)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, line := range strings.Split(string(old), "\n") {
		if strings.TrimSpace(line) == name {
			return nil
		}
	}
	next := string(old)
	if next != "" && !strings.HasSuffix(next, "\n") {
		next += "\n"
	}
	next += name + "\n"
	tmp := file + ".ez.tmp"
	_ = rt.Remove(tmp)
	f, err := rt.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(next)
	if err := f.Chown(uid, uid); werr == nil {
		werr = err
	}
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		_ = rt.Remove(tmp)
		return werr
	}
	return rt.Rename(tmp, file)
}

// freeFolderName returns name, or name with a number added, so that the
// restore really writes into a folder that did not exist a moment ago.
func freeFolderName(rt *os.Root, name string) (string, error) {
	for i := 1; i <= 20; i++ {
		try := name
		if i > 1 {
			try = fmt.Sprintf("%s %d", name, i)
		}
		if _, err := rt.Lstat("." + try); errors.Is(err, fs.ErrNotExist) {
			return try, nil
		} else if err != nil && !errors.Is(err, fs.ErrExist) {
			// Something is there that cannot be looked at: try the next
			// name rather than write into it.
			continue
		}
	}
	return "", errors.New("this mailbox already has twenty folders of that name")
}
