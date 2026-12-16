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
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/max-zit/emailzit/internal/mailimport"
)

// importMail writes the mail files of an uploaded archive
// (/var/lib/emailzit/imports/<customer>/<name>.tar.gz) into the Maildirs of
// the customer's mailboxes. Only mailboxes of that customer that exist in the
// database are filled; existing files are never overwritten (running it
// again is harmless); every path stays inside the mailbox through os.Root.
func (s *Server) importMail(ctx context.Context, r Request) (*ImportResult, error) {
	rows, err := s.DB.Query(ctx, `SELECT username, uid, home FROM mda_users WHERE home LIKE $1`, "/var/vmail/"+r.Customer+"/%")
	if err != nil {
		return nil, err
	}
	type box struct {
		uid  int
		home string
	}
	boxes := map[string]box{}
	for rows.Next() {
		var a string
		var b box
		if err := rows.Scan(&a, &b.uid, &b.home); err != nil {
			rows.Close()
			return nil, err
		}
		boxes[strings.ToLower(a)] = b
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	f, err := openImport(ImportDir, r.Customer, r.Name+".tar.gz")
	if err != nil {
		return nil, errors.New("the uploaded archive is missing")
	}
	defer f.Close()
	res := &ImportResult{}
	roots := map[string]*os.Root{}
	defer func() {
		for _, rt := range roots {
			_ = rt.Close()
		}
	}()
	unknown := map[string]bool{}
	err = mailimport.Each(f, r.Format, func(addr, rel string, h *tar.Header, body io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, ok := boxes[addr]
		if !ok {
			if !unknown[addr] {
				unknown[addr] = true
				res.UnknownMailboxes = append(res.UnknownMailboxes, addr)
			}
			return nil
		}
		if skipFile(rel) {
			return nil
		}
		rt := roots[addr]
		if rt == nil {
			md, err := s.prepareMaildir(r.Customer, b.home, b.uid)
			if err != nil {
				return fmt.Errorf("%s: %w", addr, err)
			}
			// the root is the directory just checked, not whatever its
			// path leads to by now
			rt, err = os.OpenRoot(fdPath(md))
			_ = md.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", addr, err)
			}
			roots[addr] = rt
		}
		// the folders on the way, owned by the mailbox user
		dir := ""
		for _, p := range strings.Split(path.Dir(rel), "/") {
			if p == "." {
				break
			}
			dir = path.Join(dir, p)
			if err := rt.Mkdir(dir, 0o700); err == nil {
				_ = rt.Lchown(dir, b.uid, b.uid)
			} else if !errors.Is(err, fs.ErrExist) {
				return nil // a name that cannot be a folder here: skip the file
			}
		}
		out, err := rt.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if errors.Is(err, fs.ErrExist) {
			res.Existing++
			return nil
		}
		if err != nil {
			return nil
		}
		_, werr := io.Copy(out, io.LimitReader(body, h.Size))
		if err := out.Chown(b.uid, b.uid); werr == nil {
			werr = err
		}
		if err := out.Close(); werr == nil {
			werr = err
		}
		if werr != nil {
			_ = rt.Remove(rel)
			return werr
		}
		_ = rt.Chtimes(rel, h.ModTime, h.ModTime)
		res.Files++
		res.Bytes += h.Size
		if !contains(res.Mailboxes, addr) {
			res.Mailboxes = append(res.Mailboxes, addr)
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	// Dovecot counts the new mail against the quota
	for _, a := range res.Mailboxes {
		_, _ = s.Run(ctx, "doveadm", "quota", "recalc", "-u", a)
	}
	return res, nil
}

// skipFile leaves out what the old server's Dovecot or cPanel rebuild
// anyway (indexes, quota file); the UID list stays so mail programs keep
// their state.
func skipFile(rel string) bool {
	b := path.Base(rel)
	return strings.HasPrefix(b, "dovecot.index") || strings.HasPrefix(b, "dovecot.list.index") || b == "maildirsize" || strings.HasPrefix(b, ".nfs")
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// prepareMaildir makes the home and its Maildir, owned by the mailbox user,
// and returns the Maildir open (see mailDirs).
func (s *Server) prepareMaildir(customer, home string, uid int) (*os.File, error) {
	base := filepath.Join(s.VMail, customer)
	rel, err := filepath.Rel(base, home)
	parts := strings.Split(rel, string(filepath.Separator))
	if !uuidRE.MatchString(customer) || err != nil || len(parts) != 2 || !domainRE.MatchString(parts[0]) || !localRE.MatchString(parts[1]) {
		return nil, errors.New("unexpected mail home")
	}
	return mailDirs(s.VMail, customer, append(parts, "Maildir"), uid)
}

// openImport opens base/<customer>/<name>. The panel user owns these
// directories, so none of them is followed as a link: root would otherwise
// read any file of the system as the archive.
func openImport(base, customer, name string) (*os.File, error) {
	parent, err := openDir(filepath.Dir(base))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	top, err := openDirAt(parent, filepath.Base(base))
	if err != nil {
		return nil, err
	}
	defer top.Close()
	d, err := openDirAt(top, customer)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	fd, err := unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(d.Name(), name))
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("not a regular file")
	}
	return f, nil
}
