package mailhelper

import (
	"bytes"
	"os"
	"path/filepath"
)

// syncPublicCert gives the panel a copy of the mail certificate and key
// (PublicCertDir/public.crt, public.key, owned by the panel user, 0600): the
// panel serves autoconfig, Autodiscover and MTA-STS on port 443 for the
// mail domains, whose names point at the mail host.
func (s *Server) syncPublicCert() error {
	chain, err := os.ReadFile(s.CertFile)
	if err != nil {
		return err
	}
	key, err := os.ReadFile(s.KeyFile)
	if err != nil {
		return err
	}
	return syncPublicCertTo(PublicCertDir, s.AllowUID, chain, key)
}

// syncPublicCertTo writes the copies into dir for uid. The directory
// belongs to the panel user, so it is opened without following a link and
// everything happens through its handle: new files with random names
// (O_EXCL, O_NOFOLLOW), the owner set on the open file, and a rename inside
// the directory, which replaces a planted link, never its target.
func syncPublicCertTo(dir string, uid int, chain, key []byte) error {
	parent, err := openDir(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer parent.Close()
	d, err := ensureDirAt(parent, filepath.Base(dir), 0o700, uid)
	if err != nil {
		return err
	}
	defer d.Close()
	for _, c := range []struct {
		name string
		b    []byte
	}{{"public.crt", chain}, {"public.key", key}} {
		if old, err := readAt(d, c.name, 1<<20); err == nil && bytes.Equal(old, c.b) {
			continue
		}
		f, tmp, err := createTempAt(d, "."+c.name+".", 0o600)
		if err != nil {
			return err
		}
		_, werr := f.Write(c.b)
		if err := f.Chown(uid, -1); werr == nil {
			werr = err
		}
		if err := f.Close(); werr == nil {
			werr = err
		}
		if werr == nil {
			werr = renameAt(d, tmp, c.name)
		}
		if werr != nil {
			_ = removeAt(d, tmp)
			return werr
		}
	}
	return nil
}
