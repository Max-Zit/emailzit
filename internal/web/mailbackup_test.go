package web

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/backup"
	"github.com/max-zit/emailzit/internal/store"
)

// A backup nobody can read back is not a backup. The nightly copy of the
// customers' mail is sealed with the passphrase of the backups, and the
// import on the customer page has to take it exactly as it takes a plain
// export — otherwise a restore needs a shell and a manual.
func TestSealedMailBackupIsImportedLikeAnExport(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	plain := []byte("this stands for a tar.gz of a customer's mail")

	seal := func(pass string) []byte {
		var buf bytes.Buffer
		w, err := backup.Seal(&buf, pass)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(plain); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	t.Run("a plain archive goes through untouched", func(t *testing.T) {
		r, err := s.unsealIfNeeded(ctx, bytes.NewReader(plain))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r)
		if !bytes.Equal(got, plain) {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("a very short upload is left to the usual error", func(t *testing.T) {
		r, err := s.unsealIfNeeded(ctx, strings.NewReader("ab"))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r)
		if string(got) != "ab" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("a sealed backup without a passphrase says so", func(t *testing.T) {
		if _, err := s.unsealIfNeeded(ctx, bytes.NewReader(seal("the passphrase of the backups"))); err == nil {
			t.Fatal("a sealed file was accepted although no passphrase is set")
		}
	})

	t.Run("a sealed backup is opened with the passphrase of the backups", func(t *testing.T) {
		b := s.backupSettings(ctx)
		b.Passphrase = st.SealSecret(sealBackupKey, "the passphrase of the backups")
		if err := st.SetSetting(ctx, settingBackup, b); err != nil {
			t.Fatal(err)
		}
		if got, perr := s.backupPassphrase(s.backupSettings(ctx)); got != "the passphrase of the backups" {
			t.Fatalf("the passphrase reads back as %q (%v)", got, perr)
		}
		r, err := s.unsealIfNeeded(ctx, bytes.NewReader(seal("the passphrase of the backups")))
		if err != nil {
			t.Fatal(err)
		}
		got, rerr := io.ReadAll(r)
		if rerr != nil {
			t.Fatalf("reading the sealed backup: %v", rerr)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("the archive did not come back: %q", got)
		}
	})

	t.Run("another passphrase does not open it", func(t *testing.T) {
		r, err := s.unsealIfNeeded(ctx, bytes.NewReader(seal("something else entirely")))
		if err != nil {
			return // refused already at the header
		}
		if _, err := io.ReadAll(r); err == nil {
			t.Fatal("a backup opened with the wrong passphrase")
		}
	})

	t.Run("every customer gets its own name on the target", func(t *testing.T) {
		at := time.Date(2026, 11, 18, 2, 30, 0, 0, time.UTC)
		a := mailBackupName("5d26365a-3214-4a9a-8c66-c7b8acba3f13", at)
		b := mailBackupName("11111111-2222-3333-4444-555555555555", at)
		if a == b || !strings.HasPrefix(a, mailBackupPrefix) || !strings.HasSuffix(a, "20261118-023000.ezm") {
			t.Fatalf("names %q and %q", a, b)
		}
	})
}

// TestMailBackupCutByTheTimeLimit: when the time limit ends the nightly
// run, the customers it did not reach are named as not backed up, the
// run counts as failed, the administrators are told, and the next run
// starts with them instead of at the top of the alphabet again.
func TestMailBackupCutByTheTimeLimit(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	s.DataDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.DataDir, "secret.key"), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &store.Package{Slug: "mb", Name: "MB", MaxDomains: 1, MaxMailboxes: 1, MaxAliases: 1, StorageMB: 100, MailboxMB: 50, MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, n := range []string{"Alpha", "Bravo", "Charlie", "Delta"} {
		c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: n, PackageID: p.ID})
		if err != nil {
			t.Fatal(err)
		}
		ids[n] = c.ID
	}
	b := s.backupSettings(ctx)
	b.Passphrase = st.SealSecret(sealBackupKey, "the passphrase of the backups")
	b.Mail.Enabled, b.Mail.Keep, b.Mail.Hours = true, 3, 2
	if err := st.SetSetting(ctx, settingBackup, b); err != nil {
		t.Fatal(err)
	}
	m := s.MailConfig(ctx)
	m.NoticeTo = "admin@ours.test"
	if err := st.SetSetting(ctx, settingMail, m); err != nil {
		t.Fatal(err)
	}
	var notices []string
	s.SystemMail = func(_ context.Context, _ string, _ []string, subject, body string) error {
		notices = append(notices, subject+"\n"+body)
		return nil
	}

	// The fake export takes "time": after two customers the limit is over.
	var order []string
	keep := backupOneCustomer
	defer func() { backupOneCustomer = keep }()
	run := func(budget int) {
		t.Helper()
		order = nil
		rctx, cancel := context.WithCancel(ctx)
		defer cancel()
		backupOneCustomer = func(_ *Server, ctx context.Context, _ BackupSettings, _ string, c *store.Customer, _ string) (int64, error) {
			if len(order) == budget {
				cancel() // the deadline strikes in the middle of this one
				return 0, ctx.Err()
			}
			order = append(order, c.Name)
			return 10, nil
		}
		s.runBackup(rctx, "test")
	}

	run(2)
	got := s.backupSettings(ctx)
	if strings.Join(order, ",") != "Alpha,Bravo" {
		t.Fatalf("backed up %q", order)
	}
	if got.LastOK || got.Mail.LastNotReached != 2 || got.Mail.LastCustomers != 2 || got.Mail.ResumeAt != ids["Charlie"] {
		t.Fatalf("a cut run was recorded as %+v / %+v", got.LastOK, got.Mail)
	}
	for _, want := range []string{"Charlie", "Delta", "not backed up", "2 h"} {
		if !strings.Contains(got.Mail.LastError, want) {
			t.Errorf("the error %q does not say %q", got.Mail.LastError, want)
		}
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "Charlie") {
		t.Fatalf("notices %q", notices)
	}
	if got.Mail.Hours != 2 || !got.Mail.Enabled || got.Mail.Keep != 3 {
		t.Fatalf("the settings were changed by the run: %+v", got.Mail)
	}

	// the next run starts where the last one stopped and goes round
	notices = nil
	run(10)
	got = s.backupSettings(ctx)
	if strings.Join(order, ",") != "Charlie,Delta,Alpha,Bravo" {
		t.Fatalf("the next run went %q", order)
	}
	if !got.LastOK || strings.Contains(got.Mail.LastError, "not backed up") || got.Mail.ResumeAt != "" || got.Mail.LastNotReached != 0 || len(notices) != 0 {
		t.Fatalf("a full run was recorded as %v / %+v, notices %q", got.LastOK, got.Mail, notices)
	}
}

func TestMailBackupRunHours(t *testing.T) {
	for in, want := range map[int]int{0: 6, -1: 6, 1: 1, 12: 12, 20: 20, 21: 6} {
		if got := (MailBackup{Hours: in}).RunHours(); got != want {
			t.Errorf("%d hours: %d", in, got)
		}
	}
}
