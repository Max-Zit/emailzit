package web

// The index of a nightly mail copy.
//
// A copy holds a whole customer in one gzip tar, and gzip has no index:
// finding out which folders a mailbox had in it means reading the whole
// file. For a page that only wants to offer a choice ("which folder, out
// of which night?") that is minutes of waiting and gigabytes off the
// backup target, every time somebody opens it.
//
// So the nightly run writes a small index of its own next to each copy,
// while the export is still a local file: per mailbox, per folder, how
// many messages and how many bytes. It is sealed with the same passphrase
// as the copy, because the FOLDER NAMES of a mailbox are not harmless -
// "Contracts/Lawsuit-Acme" says plenty without a single subject line.
//
// A copy made before 0.20 has no index. Nothing breaks: the page says so
// and offers the whole mailbox, which needs no index.

import (
	"archive/tar"
	"encoding/json"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/max-zit/emailzit/internal/backup"
	"github.com/max-zit/emailzit/internal/mailimport"
	"github.com/max-zit/emailzit/internal/sieve"
)

// indexSuffix is added to a copy's name on the target.
const indexSuffix = backup.IndexSuffix

// mailIndex is what one nightly copy holds.
type mailIndex struct {
	Format    int                  `json:"format"`
	Created   time.Time            `json:"created"`
	Mailboxes map[string]boxFolder `json:"mailboxes"`
}

// boxFolder is one mailbox's folders; the key "" is the INBOX.
type boxFolder struct {
	Folders map[string]folderCount `json:"folders"`
}

type folderCount struct {
	Messages int   `json:"messages"`
	Bytes    int64 `json:"bytes"`
}

// folderOfRel maps a path inside a Maildir to the folder it belongs to
// ("" is the INBOX); ok is false for anything that is not a message in
// cur/ or new/. It has to agree with maildirFolder in the helper, which
// decides what is really copied - a count the restore does not match
// would be a promise the restore breaks.
func folderOfRel(rel string) (folder string, ok bool) {
	parts := strings.Split(rel, "/")
	if len(parts) > 0 && strings.HasPrefix(parts[0], ".") {
		folder, parts = strings.TrimPrefix(parts[0], "."), parts[1:]
		// The same refusals as maildirFolder in the helper, to the
		// letter. A name counted here but skipped there would be a
		// promise on the page that the restore does not keep.
		if folder == "" || folder == "." || folder == ".." || strings.HasPrefix(folder, ".") ||
			strings.ContainsAny(folder, "/\\\x00") || sieve.HasControl(folder, false) {
			return "", false
		}
	}
	if len(parts) != 2 || (parts[0] != "cur" && parts[0] != "new") {
		return "", false
	}
	if parts[1] == "" || strings.HasPrefix(parts[1], ".") {
		return "", false
	}
	return folder, true
}

// buildMailIndex reads an EmailZit export once and counts it.
func buildMailIndex(r io.Reader, at time.Time) (*mailIndex, error) {
	ix := &mailIndex{Format: 1, Created: at.UTC(), Mailboxes: map[string]boxFolder{}}
	err := mailimport.Each(r, mailimport.FormatEmailZit, func(addr, rel string, h *tar.Header, _ io.Reader) error {
		folder, ok := folderOfRel(rel)
		if !ok || skipIndexFile(rel) {
			return nil
		}
		b, seen := ix.Mailboxes[addr]
		if !seen {
			b = boxFolder{Folders: map[string]folderCount{}}
			ix.Mailboxes[addr] = b
		}
		c := b.Folders[folder]
		c.Messages++
		c.Bytes += h.Size
		b.Folders[folder] = c
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ix, nil
}

// skipIndexFile leaves out what the helper's skipFile leaves out, so the
// count and the restore agree.
func skipIndexFile(rel string) bool {
	b := rel
	if i := strings.LastIndex(rel, "/"); i >= 0 {
		b = rel[i+1:]
	}
	return strings.HasPrefix(b, "dovecot.index") || strings.HasPrefix(b, "dovecot.list.index") ||
		b == "maildirsize" || strings.HasPrefix(b, ".nfs")
}

// folderList is one mailbox's folders out of an index, for a page and for
// the API: names, counts and sizes, never a subject and never a sender.
type folderList struct {
	Name     string `json:"folder"` // "" is the INBOX
	Messages int    `json:"messages"`
	Bytes    int64  `json:"bytes"`
}

// foldersOf returns the folders of one mailbox, the INBOX first and the
// rest by name.
func (ix *mailIndex) foldersOf(address string) []folderList {
	b, ok := ix.Mailboxes[strings.ToLower(address)]
	if !ok {
		return nil
	}
	out := make([]folderList, 0, len(b.Folders))
	for name, c := range b.Folders {
		out = append(out, folderList{Name: name, Messages: c.Messages, Bytes: c.Bytes})
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Name == "") != (out[j].Name == "") {
			return out[i].Name == ""
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// total is how much the whole mailbox is in this copy.
func (ix *mailIndex) total(address string) (messages int, bytes int64) {
	for _, f := range ix.foldersOf(address) {
		messages += f.Messages
		bytes += f.Bytes
	}
	return
}

func (ix *mailIndex) bytes() ([]byte, error) { return json.Marshal(ix) }

// Size is Bytes for the page: the layout's byte formatter takes an
// unsigned number, and a tar header's size is signed.
func (f folderList) Size() uint64 {
	if f.Bytes < 0 {
		return 0
	}
	return uint64(f.Bytes)
}
