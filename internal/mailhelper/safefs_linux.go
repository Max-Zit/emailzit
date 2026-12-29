package mailhelper

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The panel user owns /var/lib/emailzit (its StateDirectory), so anything
// below it can be swapped for a symbolic link while the helper works there.
// A check by path followed by an action by path (Lstat, then Chown) leaves
// that window open; these functions work on open directory handles instead:
// the starting directory is one whose name only root can change (its parent
// belongs to root, so a link an administrator made there is followed), every
// component below it is opened with O_NOFOLLOW, and what happens inside a
// directory happens relative to its handle (*at calls), so a link planted
// meanwhile is refused, never followed.

// helperStateDir holds what only the root helpers may change (the saved
// resolv.conf, the Sanesecurity downloads). It is not inside the panel's
// data directory on purpose.
const helperStateDir = "/var/lib/emailzit-helper"

// openDir opens a directory whose name only root controls.
func openDir(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openDirAt opens the directory name inside parent; a link is refused.
func openDirAt(parent *os.File, name string) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return nil, fmt.Errorf("%q: not a directory name", name)
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%s is not a directory: %w", filepath.Join(parent.Name(), name), err)
	}
	return os.NewFile(uintptr(fd), filepath.Join(parent.Name(), name)), nil
}

// ensureDirAt creates (when missing) and opens the directory name inside
// parent without following a link. uid >= 0 makes it that user's, through
// the handle: the panel can no longer turn the chown towards another file.
func ensureDirAt(parent *os.File, name string, perm uint32, uid int) (*os.File, error) {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return nil, fmt.Errorf("%q: not a directory name", name)
	}
	if err := unix.Mkdirat(int(parent.Fd()), name, perm); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, &fs.PathError{Op: "mkdir", Path: filepath.Join(parent.Name(), name), Err: err}
	}
	d, err := openDirAt(parent, name)
	if err != nil {
		return nil, err
	}
	if uid >= 0 {
		if err := d.Chown(uid, -1); err != nil {
			_ = d.Close()
			return nil, err
		}
	}
	return d, nil
}

// createAt creates a new file in dir (never an existing one, never through
// a link).
func createAt(dir *os.File, name string, perm uint32) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
	if err != nil {
		return nil, &fs.PathError{Op: "create", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	return os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name)), nil
}

// createTempAt creates a new file with a random name that starts with
// prefix; a name planted in advance cannot be guessed.
func createTempAt(dir *os.File, prefix string, perm uint32) (*os.File, string, error) {
	for range 10 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		name := prefix + hex.EncodeToString(b[:]) + ".tmp"
		f, err := createAt(dir, name, perm)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, name, err
	}
	return nil, "", errors.New("no free temporary name")
}

// readAt reads a regular file in dir without following a link.
func readAt(dir *os.File, name string, limit int64) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name))
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", f.Name())
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s is too large", f.Name())
	}
	return b, err
}

// renameAt and removeAt act on the name inside dir; neither follows a link.
func renameAt(dir *os.File, from, to string) error {
	if err := unix.Renameat(int(dir.Fd()), from, int(dir.Fd()), to); err != nil {
		return &fs.PathError{Op: "rename", Path: filepath.Join(dir.Name(), from), Err: err}
	}
	return nil
}

func removeAt(dir *os.File, name string) error {
	if err := unix.Unlinkat(int(dir.Fd()), name, 0); err != nil {
		return &fs.PathError{Op: "remove", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	return nil
}

// symlinkAt makes a link called name inside dir pointing at target. The
// target is written as given and is never resolved here: it is our own
// relative path inside the same mail home.
func symlinkAt(dir *os.File, target, name string) error {
	if err := unix.Symlinkat(target, int(dir.Fd()), name); err != nil {
		return &fs.PathError{Op: "symlink", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	return nil
}

// lchownAt gives name inside dir to uid WITHOUT following it, so a link
// is given away and never the file it points at.
func lchownAt(dir *os.File, name string, uid int) error {
	if err := unix.Fchownat(int(dir.Fd()), name, uid, uid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &fs.PathError{Op: "chown", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	return nil
}

// namesAt lists the names in dir (sorted).
func namesAt(dir *os.File) ([]string, error) {
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), dir.Name())
	defer d.Close()
	names, err := d.Readdirnames(-1)
	sort.Strings(names)
	return names, err
}

// ensureStateDir creates helperStateDir (root only) and checks that it is
// root's own directory: /var/lib belongs to root, so nobody else can have
// put anything there.
func ensureStateDir(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || int(sys.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not the helper's own directory", path)
	}
	if st.Mode().Perm() != 0o700 {
		return os.Chmod(path, 0o700) // #nosec G302 -- a directory: root alone enters it
	}
	return nil
}

// trustedLegacyFile reads a file the helper itself once wrote into the
// panel's directory, but only when it is still the helper's: a regular
// file of root with one link (the panel user can create files there, but
// not root's; protected_hardlinks keeps it from linking root's files in).
func trustedLegacyFile(path string, limit int64) ([]byte, error) {
	dir, err := openDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || int(sys.Uid) != os.Geteuid() || sys.Nlink != 1 {
		return nil, fmt.Errorf("%s was not written by the helper", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s is too large", path)
	}
	return b, err
}

// mailDirs opens vmail/<customer>/<parts...> as directories of the mailbox
// user uid through handles: the customer's directory must exist and be
// uid's, every part below it is uid's or is created for uid. The mailbox
// user owns all of them, so each is opened without following a link and a
// new one is given away through its handle, never by path.
func mailDirs(vmail, customer string, parts []string, uid int) (*os.File, error) {
	top, err := openDir(vmail)
	if err != nil {
		return nil, err
	}
	d, err := mailDirAt(top, customer, uid, false)
	_ = top.Close()
	if err != nil {
		return nil, err
	}
	for _, p := range parts {
		next, err := mailDirAt(d, p, uid, true)
		_ = d.Close()
		if err != nil {
			return nil, err
		}
		d = next
	}
	return d, nil
}

// mailDirAt opens (with create, makes) the directory name in parent, which
// must belong to uid; one this call created is given to uid.
func mailDirAt(parent *os.File, name string, uid int, create bool) (*os.File, error) {
	created := false
	if create {
		if err := unix.Mkdirat(int(parent.Fd()), name, 0o700); err == nil {
			created = true
		} else if !errors.Is(err, unix.EEXIST) {
			return nil, &fs.PathError{Op: "mkdir", Path: filepath.Join(parent.Name(), name), Err: err}
		}
	}
	d, err := openDirAt(parent, name)
	if err != nil {
		return nil, fmt.Errorf("%s is not a directory of the mailbox's user: %w", filepath.Join(parent.Name(), name), err)
	}
	var sys *syscall.Stat_t
	if st, err := d.Stat(); err == nil {
		sys, _ = st.Sys().(*syscall.Stat_t)
	}
	switch {
	case sys == nil:
	case int(sys.Uid) == uid:
		return d, nil
	case created && int(sys.Uid) == os.Geteuid():
		if err := d.Chown(uid, uid); err == nil {
			return d, nil
		}
	}
	_ = d.Close()
	return nil, fmt.Errorf("%s is not a directory of the mailbox's user", d.Name())
}

// fdPath names an open directory for APIs that take a path (os.OpenRoot):
// the kernel resolves it to that very directory, whatever happened to its
// name meanwhile.
func fdPath(f *os.File) string {
	return fmt.Sprintf("/proc/self/fd/%d", f.Fd())
}

// renameBetween moves name from one open directory into another.
func renameBetween(from, to *os.File, name string) error {
	if err := unix.Renameat(int(from.Fd()), name, int(to.Fd()), name); err != nil {
		return &fs.PathError{Op: "rename", Path: filepath.Join(from.Name(), name), Err: err}
	}
	return nil
}
