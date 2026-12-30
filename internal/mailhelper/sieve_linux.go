package mailhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/sieve"
)

// The personal Sieve script of a mailbox: the filters the mail user made
// and the auto-reply.
//
// Until 0.19 the panel installed it over ManageSieve, signing in as the
// mailbox with a short-lived webmail token. That had two consequences
// nobody wanted:
//
//   - On a SWITCHED-OFF mailbox it could not be done at all. mda_logins
//     has "AND NOT m.disabled", so Dovecot refuses the sign-in and the
//     call failed - and a switched-off mailbox is exactly when somebody
//     wants an out-of-office reply on the address of a person who left.
//   - Nothing on the server side could write the script again. The spam
//     scripts are rewritten at every apply; these were not, so a script
//     the mail server had refused stayed wrong until a person saved it
//     once more on a good day.
//
// The helper writes the file instead, as root, with no sign-in anywhere -
// the same way it writes the spam scripts. The script is COMPILED first
// (sievec), so a script Dovecot would refuse is refused here, where
// somebody is still looking at an answer, instead of failing silently at
// the next delivery.

// sieveDir is the directory of the personal scripts in a mail home and
// sieveActive the symlink Dovecot reads (dovecot.conf, sieve_script
// personal: path = ~/sieve, active_path = ~/.dovecot.sieve).
const (
	sieveDir    = "sieve"
	sieveActive = ".dovecot.sieve"
	sievecWait  = 20 * time.Second
)

// sievec is the Dovecot compiler (tests replace it).
var sievec = "/usr/bin/sievec"

// writeSieve writes the personal script of every mailbox, of one
// customer's, or of one mailbox, from mda_sieve.
func (s *Server) writeSieve(ctx context.Context, r Request) error {
	q := `SELECT address, customer_id::text, uid, home, settings::text FROM mda_sieve WHERE ($1 = '' OR customer_id::text = $1)`
	args := []any{r.Customer}
	if r.Local != "" {
		q += ` AND address = $2`
		args = append(args, r.Local+"@"+r.Domain)
	}
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return err
	}
	type box struct {
		address, customer, home, settings string
		uid                               int
	}
	var list []box
	for rows.Next() {
		var b box
		if err := rows.Scan(&b.address, &b.customer, &b.uid, &b.home, &b.settings); err != nil {
			rows.Close()
			return err
		}
		list = append(list, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if r.Local != "" && len(list) == 0 {
		return errors.New("no such mailbox")
	}
	var failed int
	var first error
	for _, b := range list {
		var st sieve.Settings
		if b.settings != "" {
			if err := json.Unmarshal([]byte(b.settings), &st); err != nil {
				s.Log.Warn("personal sieve settings", "mailbox", b.address, "err", err)
				failed++
				continue
			}
		}
		if err := s.writeSieveScript(ctx, b.customer, b.home, b.uid, st.Script(b.address)); err != nil {
			failed++
			if first == nil {
				first = err
			}
			s.Log.Warn("personal sieve script", "mailbox", b.address, "err", err)
		}
	}
	// One mailbox: the person is waiting for an answer, so say it went
	// wrong. Many: the ones that worked are written and the log has the
	// rest, as with the spam scripts.
	if failed > 0 && r.Local != "" {
		if first != nil {
			return first
		}
		return errors.New("the filters could not be written")
	}
	return nil
}

// writeSieveScript puts one personal script into a mail home and makes it
// the active one. An empty script (no filters, no auto-reply) takes the
// script away instead, so Dovecot runs nothing at all.
func (s *Server) writeSieveScript(ctx context.Context, customer, home string, uid int, script string) error {
	if uid < MinUID || uid > MaxUID {
		return errors.New("invalid user ID")
	}
	base := filepath.Join(s.VMail, customer)
	rel, err := filepath.Rel(base, home)
	if !uuidRE.MatchString(customer) || err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return errors.New("unexpected mail home")
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) != 2 || !domainRE.MatchString(parts[0]) || !localRE.MatchString(parts[1]) {
		return errors.New("unexpected mail home")
	}
	// The home itself, for the active symlink, and the script directory.
	homeDir, err := mailDirs(s.VMail, customer, parts, uid)
	if err != nil {
		return err
	}
	defer homeDir.Close()
	if strings.TrimSpace(script) == "" {
		// Nothing to run: the symlink goes first, so Dovecot never looks
		// at a script that is about to disappear.
		_ = removeAt(homeDir, sieveActive)
		dir, err := mailDirs(s.VMail, customer, append(parts, sieveDir), uid)
		if err != nil {
			return err
		}
		defer dir.Close()
		_ = removeAt(dir, sieve.ScriptName+".sieve")
		_ = removeAt(dir, sieve.ScriptName+".svbin")
		return nil
	}
	dir, err := mailDirs(s.VMail, customer, append(parts, sieveDir), uid)
	if err != nil {
		return err
	}
	defer dir.Close()
	name := sieve.ScriptName + ".sieve"
	if old, err := readAt(dir, name, 1<<20); err == nil && bytes.Equal(old, []byte(script)) {
		// Unchanged - but the symlink may be missing (a home restored by
		// hand, an older version), so it is set either way below.
		return s.activateSieve(homeDir, uid)
	}
	// Check it BEFORE it goes anywhere near the mail home: a script
	// Dovecot would refuse must not become the active one. ManageSieve
	// used to do this for us.
	//
	// R2 of 0.21: the compiler used to be pointed at the temporary file
	// inside the mailbox's own directory, by PATH. Everything else the
	// helper does in a mail home goes through openat/renameat with
	// O_NOFOLLOW exactly so that a swapped directory cannot steer a root
	// write - and then root ran a compiler that resolved a path in that
	// same directory by name, which drops the rule the rest of the file
	// keeps. Nothing could exploit it (a mail user has no shell, and IMAP
	// cannot make a symlink there), but the fix is simpler than the
	// argument: the compiler now only ever sees a directory root made and
	// root owns.
	if err := s.checkSieve(ctx, script); err != nil {
		return err
	}
	tmp := sieve.ScriptName + ".new.sieve"
	_ = removeAt(dir, tmp)
	f, err := createAt(dir, tmp, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(script)
	if err := f.Chown(uid, uid); werr == nil {
		werr = err
	}
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		_ = removeAt(dir, tmp)
		return werr
	}
	if err := renameAt(dir, tmp, name); err != nil {
		_ = removeAt(dir, tmp)
		return err
	}
	// The old compiled script is older than the new source, so Dovecot
	// compiles it again by itself; removing it only saves that one check.
	_ = removeAt(dir, sieve.ScriptName+".svbin")
	return s.activateSieve(homeDir, uid)
}

// activateSieve points ~/.dovecot.sieve at the script. The link is made
// fresh every time: a link that points somewhere else (an older version,
// a home somebody restored by hand) is replaced, not trusted.
func (s *Server) activateSieve(homeDir *os.File, uid int) error {
	tmp := sieveActive + ".tmp"
	_ = removeAt(homeDir, tmp)
	if err := symlinkAt(homeDir, filepath.Join(sieveDir, sieve.ScriptName+".sieve"), tmp); err != nil {
		return err
	}
	if err := lchownAt(homeDir, tmp, uid); err != nil {
		_ = removeAt(homeDir, tmp)
		return err
	}
	return renameAt(homeDir, tmp, sieveActive)
}

// sieveCheckDir is where a script is compiled before it is written into
// anybody's mail home: root's own directory, 0700, under the panel's
// state directory. The compiler runs as root and resolves the paths it
// is given by name, so the only directory it is ever given is this one.
const sieveCheckDir = "/var/lib/emailzit/sieve-check"

// checkSieve compiles the script in a directory of the helper's own and
// answers what the person reads when the mail server refuses it.
//
// A directory that cannot be made is treated exactly like a compiler
// that cannot be run (see compileSieve): the script is written unchecked
// and the log says why, rather than every save of every mailbox failing.
func (s *Server) checkSieve(ctx context.Context, script string) error {
	if _, err := os.Stat(sievec); err != nil {
		s.Log.Warn("no sieve compiler: the script is not checked", "path", sievec)
		return nil
	}
	if err := os.MkdirAll(sieveCheckDir, 0o700); err != nil {
		s.Log.Warn("the sieve check directory could not be made: the script is not checked", "err", err)
		return nil
	}
	dir, err := os.MkdirTemp(sieveCheckDir, "check")
	if err != nil {
		s.Log.Warn("the sieve check directory could not be made: the script is not checked", "err", err)
		return nil
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			s.Log.Warn("a sieve check directory was left behind", "dir", dir, "err", err)
		}
	}()
	// The name keeps the .sieve ending: the compiler decides from it that
	// this is a script at all.
	src := filepath.Join(dir, "check.sieve")
	if err := os.WriteFile(src, []byte(script), 0o600); err != nil {
		s.Log.Warn("the script could not be written for checking: it is not checked", "err", err)
		return nil
	}
	return s.compileSieve(ctx, src, filepath.Join(dir, "check.svbin"))
}

// compileSieve runs the Dovecot compiler over a script. Its message is
// what the person reads, so the first line of it is kept.
func (s *Server) compileSieve(ctx context.Context, src, out string) error {
	ctx, cancel := context.WithTimeout(ctx, sievecWait)
	defer cancel()
	msgs, err := exec.CommandContext(ctx, sievec, src, out).CombinedOutput() // #nosec G204 -- our own paths
	if err == nil {
		return nil
	}
	// Only a compiler that RAN and said no is a refusal of the script. A
	// compiler that could not be run at all (missing library, no
	// permission, killed by the timeout) must not turn every save of
	// every mailbox into an error: the script is written unchecked, the
	// way it was until 0.19, and the log says why.
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		s.Log.Warn("the sieve compiler could not be run: the script is not checked", "err", err)
		return nil
	}
	msg := strings.TrimSpace(string(msgs))
	if i := strings.IndexByte(msg, '\n'); i > 0 {
		msg = msg[:i]
	}
	if msg == "" {
		msg = err.Error()
	}
	return errors.New("the mail server refuses this script: " + clipLine(msg))
}

// clipLine keeps a compiler message short enough for a page. It counts
// runes, not bytes: a mailbox name or a folder name in the compiler's
// message can be any language, and cutting at a byte would leave half a
// character in a sentence somebody reads.
func clipLine(s string) string {
	const max = 200
	r := []rune(s)
	if len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}
