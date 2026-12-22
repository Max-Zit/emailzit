package webmail

import (
	"bufio"
	"net"
	"strings"
	"sync"
	"testing"
)

// fakeIMAP is just enough of an IMAP server to see WHICH commands the
// webmail sends. It answers every command with OK and records the lines.
type fakeIMAP struct {
	ln   net.Listener
	caps string

	mu   sync.Mutex
	sent []string
}

func newFakeIMAP(t *testing.T, caps string) *fakeIMAP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIMAP{ln: ln, caps: caps}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeIMAP) addr() string { return f.ln.Addr().String() }

func (f *fakeIMAP) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.sent...)
}

func (f *fakeIMAP) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeIMAP) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte("* OK [CAPABILITY IMAP4rev1 " + f.caps + "] ready\r\n"))
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		tag, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		f.mu.Lock()
		f.sent = append(f.sent, rest)
		f.mu.Unlock()
		upper := strings.ToUpper(rest)
		switch {
		case strings.HasPrefix(upper, "LOGIN"):
			_, _ = c.Write([]byte(tag + " OK signed in\r\n"))
		case strings.HasPrefix(upper, "CAPABILITY"):
			_, _ = c.Write([]byte("* CAPABILITY IMAP4rev1 " + f.caps + "\r\n" + tag + " OK done\r\n"))
		case strings.HasPrefix(upper, "SELECT"):
			_, _ = c.Write([]byte("* 3 EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 1] ok\r\n* OK [UIDNEXT 9] ok\r\n" +
				"* FLAGS (\\Seen \\Deleted)\r\n" + tag + " OK [READ-WRITE] done\r\n"))
		case strings.HasPrefix(upper, "LOGOUT"):
			_, _ = c.Write([]byte("* BYE bye\r\n" + tag + " OK done\r\n"))
			return
		default:
			_, _ = c.Write([]byte(tag + " OK done\r\n"))
		}
	}
}

// TestDeleteUsesUIDExpunge: deleting messages in the webmail must remove
// exactly the ones the user picked. A plain EXPUNGE removes every message
// of the folder carrying \Deleted — including ones another mail program
// flagged without expunging and imported messages that came with the flag,
// which is mail loss.
func TestDeleteUsesUIDExpunge(t *testing.T) {
	f := newFakeIMAP(t, "UIDPLUS MOVE")
	s, err := Open(f.addr(), "127.0.0.1:0", "ana@a.test", "token")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("INBOX", []uint32{5, 7}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	var sawUIDExpunge, sawPlainExpunge bool
	for _, c := range f.commands() {
		u := strings.ToUpper(c)
		switch {
		case strings.HasPrefix(u, "UID EXPUNGE"):
			sawUIDExpunge = true
			if !strings.Contains(c, "5") || !strings.Contains(c, "7") {
				t.Errorf("UID EXPUNGE without the picked messages: %q", c)
			}
		case u == "EXPUNGE":
			sawPlainExpunge = true
		}
	}
	if !sawUIDExpunge {
		t.Errorf("no UID EXPUNGE was sent: %v", f.commands())
	}
	if sawPlainExpunge {
		t.Errorf("a plain EXPUNGE was sent: %v", f.commands())
	}
}

// Without UIDPLUS there is nothing better than EXPUNGE, and the messages
// the user picked still go.
func TestDeleteFallsBackWithoutUIDPLUS(t *testing.T) {
	f := newFakeIMAP(t, "MOVE")
	s, err := Open(f.addr(), "127.0.0.1:0", "ana@a.test", "token")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("INBOX", []uint32{5}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	var sawPlainExpunge bool
	for _, c := range f.commands() {
		if strings.ToUpper(c) == "EXPUNGE" {
			sawPlainExpunge = true
		}
	}
	if !sawPlainExpunge {
		t.Errorf("nothing was expunged at all: %v", f.commands())
	}
}

// Moving a message (delete = move to Trash, Junk, back to the Inbox) goes
// through MOVE, which touches nothing else either.
func TestMoveUsesUIDMove(t *testing.T) {
	f := newFakeIMAP(t, "UIDPLUS MOVE")
	s, err := Open(f.addr(), "127.0.0.1:0", "ana@a.test", "token")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Move("INBOX", []uint32{5}, "Trash"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	var sawMove bool
	for _, c := range f.commands() {
		u := strings.ToUpper(c)
		if strings.HasPrefix(u, "UID MOVE") {
			sawMove = true
		}
		if u == "EXPUNGE" {
			t.Errorf("a move expunged the whole folder: %v", f.commands())
		}
	}
	if !sawMove {
		t.Errorf("no UID MOVE was sent: %v", f.commands())
	}
}
