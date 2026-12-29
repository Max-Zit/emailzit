package web

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/store"
)

// An EmailZit export is manifest.json + mail/<domain>/<local>/Maildir/…
// in a gzip tar. These tests build one by hand, because what the index
// counts and what the restore may do have to agree with the format, not
// with each other's assumptions.

func exportArchive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	write := func(name, body string) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)),
			ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	write("manifest.json", `{"format":1}`)
	for name, body := range files {
		write(name, body)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestTheIndexCountsTheFoldersOfEachMailbox: the INBOX under the key "",
// a folder under its name, and the files Dovecot rebuilds anyway are not
// counted - a count the restore does not match would be a promise the
// restore breaks.
func TestTheIndexCountsTheFoldersOfEachMailbox(t *testing.T) {
	raw := exportArchive(t, map[string]string{
		"mail/write.test/ana/Maildir/cur/1.msg":            "aaaa",
		"mail/write.test/ana/Maildir/new/2.msg":            "bb",
		"mail/write.test/ana/Maildir/.Contracts/cur/3.msg": "cccccc",
		"mail/write.test/ana/Maildir/.Contracts/cur/4.msg": "dd",
		"mail/write.test/ana/Maildir/dovecot.index.log":    "xxxxxxxx",
		"mail/write.test/ana/Maildir/maildirsize":          "x",
		"mail/write.test/ana/Maildir/.Contracts/tmp/5.msg": "not counted",
		"mail/write.test/ana/Maildir/subscriptions":        "Contracts",
		"mail/write.test/bob/Maildir/cur/9.msg":            "zzz",
	})
	ix, err := buildMailIndex(bytes.NewReader(raw), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fs := ix.foldersOf("ana@write.test")
	if len(fs) != 2 {
		t.Fatalf("folders of ana: %+v", fs)
	}
	if fs[0].Name != "" || fs[0].Messages != 2 || fs[0].Bytes != 6 {
		t.Errorf("the INBOX comes first and holds two messages: %+v", fs[0])
	}
	if fs[1].Name != "Contracts" || fs[1].Messages != 2 || fs[1].Bytes != 8 {
		t.Errorf("Contracts: %+v", fs[1])
	}
	if n, b := ix.total("ana@write.test"); n != 4 || b != 14 {
		t.Errorf("the whole mailbox: %d messages, %d bytes", n, b)
	}
	// Another mailbox of the same customer is in the same copy and stays
	// its own.
	if fs := ix.foldersOf("bob@write.test"); len(fs) != 1 || fs[0].Messages != 1 {
		t.Errorf("folders of bob: %+v", fs)
	}
	if fs := ix.foldersOf("nobody@write.test"); fs != nil {
		t.Errorf("a mailbox that is not in the copy: %+v", fs)
	}
	// It survives a round trip through the sealed file on the target.
	b, err := ix.bytes()
	if err != nil {
		t.Fatal(err)
	}
	var back mailIndex
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if n, _ := back.total("ana@write.test"); n != 4 {
		t.Errorf("after a round trip: %d", n)
	}
}

// TestWhatCountsAsAFolder: the index and the helper have to answer the
// same for every path, so the rule is checked on its own.
func TestWhatCountsAsAFolder(t *testing.T) {
	for _, c := range []struct {
		rel    string
		folder string
		ok     bool
	}{
		{"cur/1.msg", "", true},
		{"new/1.msg", "", true},
		{"tmp/1.msg", "", false}, // half-written mail
		{".Contracts/cur/1.msg", "Contracts", true},
		{".Contracts.2026/new/1.msg", "Contracts.2026", true}, // nested
		{"dovecot-uidlist", "", false},
		{".Contracts/dovecot-uidlist", "", false},
		{"cur/", "", false},
		{"cur/.hidden", "", false},
		{"", "", false},
		{"Maildir/cur/1.msg", "", false}, // a second Maildir inside: not ours
		{"../cur/1.msg", "", false},      // the folder name would be ".."
		{"..x/cur/1.msg", "", false},     // and anything else starting with a dot
		{".A\u0000B/cur/1.msg", "", false},
	} {
		folder, ok := folderOfRel(c.rel)
		if ok != c.ok || (ok && folder != c.folder) {
			t.Errorf("%q: folder %q ok %v, want %q %v", c.rel, folder, ok, c.folder, c.ok)
		}
	}
}

// TestARestoreThatWouldNotFitIsRefused: the mailbox's quota is checked
// before anything is written, so a restore cannot fill a mailbox up.
func TestARestoreThatWouldNotFitIsRefused(t *testing.T) {
	c := &mailCopy{Backup: "20261229-010000", Made: time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC), HasIdx: true}
	ix := &mailIndex{Mailboxes: map[string]boxFolder{
		"ana@write.test": {Folders: map[string]folderCount{
			"":          {Messages: 3, Bytes: 3 << 20},
			"Contracts": {Messages: 2, Bytes: 40 << 20},
		}},
	}}
	m := &store.Mailbox{Address: "ana@write.test", QuotaMB: 50, UsedBytes: 20 << 20}
	// 20 MB used + 40 MB of Contracts does not fit in 50 MB.
	if _, err := planFromIndex(m, c, ix, "Contracts"); err == nil {
		t.Error("a restore that does not fit was allowed")
	} else if !strings.Contains(err.Error(), "does not have room") {
		t.Errorf("the refusal does not say why: %v", err)
	}
	// The INBOX alone fits.
	p, err := planFromIndex(m, c, ix, "")
	if err != nil {
		t.Fatalf("the INBOX: %v", err)
	}
	if p.Messages != 3 || p.Into != "Restored 2026-12-29" {
		t.Errorf("plan: %+v", p)
	}
	// A mailbox with no quota of its own has nothing to compare with.
	free := &store.Mailbox{Address: "ana@write.test", QuotaMB: 0, UsedBytes: 1 << 30}
	if _, err := planFromIndex(free, c, ix, restoreWholeMailbox); err != nil {
		t.Errorf("no quota set: %v", err)
	}
}

// TestARestoreOfAFolderThatIsNotInTheCopy and the copy from before the
// index existed: both are refused with a sentence, not with a surprise.
func TestARestoreOfAFolderThatIsNotInTheCopy(t *testing.T) {
	c := &mailCopy{Backup: "20261229-010000", Made: time.Now(), HasIdx: true}
	ix := &mailIndex{Mailboxes: map[string]boxFolder{
		"ana@write.test": {Folders: map[string]folderCount{"": {Messages: 1, Bytes: 10}}},
	}}
	m := &store.Mailbox{Address: "ana@write.test"}
	if _, err := planFromIndex(m, c, ix, "Contracts"); err == nil {
		t.Error("a folder that is not in the copy was accepted")
	}
	// Another mailbox's folders are not this mailbox's: the copy holds a
	// whole customer, and asking for a folder of somebody else must not
	// find it.
	ix.Mailboxes["bob@write.test"] = boxFolder{Folders: map[string]folderCount{"Secret": {Messages: 5, Bytes: 50}}}
	if _, err := planFromIndex(m, c, ix, "Secret"); err == nil {
		t.Error("a folder of another mailbox of the same customer was accepted")
	}
	// No index: one folder cannot be picked, the whole mailbox can.
	old := &mailCopy{Backup: "20261201-010000", Made: time.Now(), HasIdx: false}
	if _, err := planFromIndex(m, old, nil, "Contracts"); err == nil {
		t.Error("a folder was picked out of a copy with no index")
	}
	if _, err := planFromIndex(m, old, nil, restoreWholeMailbox); err != nil {
		t.Errorf("the whole mailbox out of a copy with no index: %v", err)
	}
}

// TestTheNameOfTheRestoredFolderIsTheNightNotToday: two restores of two
// different nights must not pour into one folder.
func TestTheNameOfTheRestoredFolderIsTheNightNotToday(t *testing.T) {
	a := restoreFolderName(time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC))
	b := restoreFolderName(time.Date(2026, 12, 29, 1, 0, 0, 0, time.UTC))
	if a == b || a != "Restored 2026-12-20" {
		t.Errorf("%q and %q", a, b)
	}
	// And the name must survive the helper's own check of it: no dot (the
	// separator of Maildir++) and no slash.
	if strings.ContainsAny(a, "./\\") {
		t.Errorf("the folder name would be refused by the helper: %q", a)
	}
}
