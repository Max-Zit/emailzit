package mailhelper

import "testing"

// TestTheHelperAndTheIndexAgreeOnWhatAFolderIs: the panel counts the
// messages of a folder out of the index (web/mailindex.go, folderOfRel)
// and promises that number on the page; the helper decides which entries
// are really copied. If the two disagree, the page promises something
// the restore does not do. The cases here are the same list as the
// panel's own test.
func TestTheHelperAndTheIndexAgreeOnWhatAFolderIs(t *testing.T) {
	for _, c := range []struct {
		rel    string
		folder string
		sub    string
		name   string
		ok     bool
	}{
		{"cur/1.msg", "", "cur", "1.msg", true},
		{"new/1.msg", "", "new", "1.msg", true},
		{"tmp/1.msg", "", "", "", false},
		{".Contracts/cur/1.msg", "Contracts", "cur", "1.msg", true},
		{".Contracts.2026/new/1.msg", "Contracts.2026", "new", "1.msg", true},
		{"dovecot-uidlist", "", "", "", false},
		{".Contracts/dovecot-uidlist", "", "", "", false},
		{"cur/", "", "", "", false},
		{"cur/.hidden", "", "", "", false},
		{"", "", "", "", false},
		{"Maildir/cur/1.msg", "", "", "", false},
		{"../cur/1.msg", "", "", "", false},
		{"..x/cur/1.msg", "", "", "", false},
		{".A\u0000B/cur/1.msg", "", "", "", false},
	} {
		folder, sub, name, ok := maildirFolder(c.rel)
		if ok != c.ok || (ok && (folder != c.folder || sub != c.sub || name != c.name)) {
			t.Errorf("%q: %q %q %q ok=%v, want %q %q %q ok=%v",
				c.rel, folder, sub, name, ok, c.folder, c.sub, c.name, c.ok)
		}
	}
}
