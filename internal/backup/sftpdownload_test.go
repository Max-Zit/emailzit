package backup

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

// Reading a file back from the target is new in 0.20 (the mail restore).
// It talks the same protocol as the upload, so it is driven here against
// a scripted server over a pipe: no SSH, no target, and the answers a
// real server would never send can be tried too.

// fakeSFTP is the server end of a pipe. Each answer is produced from the
// request that arrives.
type fakeSFTP struct {
	t       *testing.T
	in      io.Reader // what the client sends
	out     io.Writer // what the client reads
	file    []byte
	chunk   int  // how much to answer per READ (0: everything asked for)
	overrun bool // answer with MORE than was asked for
}

func (f *fakeSFTP) reply(typ byte, payload []byte) {
	var h [5]byte
	binary.BigEndian.PutUint32(h[:4], uint32(len(payload)+1))
	h[4] = typ
	if _, err := f.out.Write(h[:]); err != nil {
		return
	}
	_, _ = f.out.Write(payload)
}

func (f *fakeSFTP) run() {
	for {
		var h [5]byte
		if _, err := io.ReadFull(f.in, h[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(h[:4])
		p := make([]byte, n-1)
		if _, err := io.ReadFull(f.in, p); err != nil {
			return
		}
		switch h[4] {
		case fxpOpen:
			id := binary.BigEndian.Uint32(p[:4])
			f.reply(fxpHandle, appendString(binary.BigEndian.AppendUint32(nil, id), "h1"))
		case fxpRead:
			// id | handle | offset | length
			id := binary.BigEndian.Uint32(p[:4])
			hl := binary.BigEndian.Uint32(p[4:8])
			rest := p[8+hl:]
			off := binary.BigEndian.Uint64(rest[:8])
			want := int(binary.BigEndian.Uint32(rest[8:12]))
			if off >= uint64(len(f.file)) {
				f.reply(fxpStatus, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, id), fxEOF))
				continue
			}
			end := int(off) + want
			if f.chunk > 0 && int(off)+f.chunk < end {
				end = int(off) + f.chunk
			}
			if end > len(f.file) {
				end = len(f.file)
			}
			data := f.file[off:end]
			if f.overrun {
				// A server that says it is sending more than the client
				// asked for: the length field lies about the body.
				body := binary.BigEndian.AppendUint32(nil, id)
				body = binary.BigEndian.AppendUint32(body, uint32(want)+1)
				body = append(body, data...)
				f.reply(fxpData, body)
				continue
			}
			f.reply(fxpData, appendString(binary.BigEndian.AppendUint32(nil, id), string(data)))
		case fxpClose:
			id := binary.BigEndian.Uint32(p[:4])
			f.reply(fxpStatus, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, id), fxOK))
		default:
			id := binary.BigEndian.Uint32(p[:4])
			f.reply(fxpStatus, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, id), fxOK))
		}
	}
}

// clientTo wires a client to a scripted server.
func clientTo(t *testing.T, f *fakeSFTP) *sftpClient {
	t.Helper()
	toServer, fromClient := io.Pipe()
	toClient, fromServer := io.Pipe()
	f.t, f.in, f.out = t, toServer, fromServer
	go f.run()
	t.Cleanup(func() { _ = fromClient.Close(); _ = fromServer.Close() })
	return &sftpClient{in: fromClient, out: toClient}
}

// TestReadingAFileBackFromTheTarget: a file that needs several reads
// comes back byte for byte.
func TestReadingAFileBackFromTheTarget(t *testing.T) {
	want := bytes.Repeat([]byte("mail-0123456789"), 7000) // ~100 KB, several chunks
	f := &fakeSFTP{file: want, chunk: 4096}
	c := clientTo(t, f)
	var got bytes.Buffer
	n, err := c.download("backups/mail-c1-20261229-010000.ezm", &got)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if int(n) != len(want) || !bytes.Equal(got.Bytes(), want) {
		t.Errorf("got %d bytes of %d, equal=%v", got.Len(), len(want), bytes.Equal(got.Bytes(), want))
	}
}

// TestAnEmptyFileComesBackEmpty: the first read answers EOF at once.
func TestAnEmptyFileComesBackEmpty(t *testing.T) {
	c := clientTo(t, &fakeSFTP{file: nil})
	var got bytes.Buffer
	n, err := c.download("empty", &got)
	if err != nil || n != 0 || got.Len() != 0 {
		t.Errorf("empty file: %d bytes, %v", n, err)
	}
}

// TestATargetThatSendsMoreThanItWasAskedFor is refused instead of being
// written out: the length in the answer is the server's claim, and the
// archive it describes is unpacked afterwards.
func TestATargetThatSendsMoreThanItWasAskedFor(t *testing.T) {
	c := clientTo(t, &fakeSFTP{file: bytes.Repeat([]byte("x"), 100), overrun: true})
	var got bytes.Buffer
	_, err := c.download("liar", &got)
	if err == nil || !strings.Contains(err.Error(), "more than it was asked for") {
		t.Errorf("a lying length was accepted: %v", err)
	}
}

// TestAFileLargerThanExpectedIsCutOff: a restore reads the small index
// beside a copy with a cap, because the backup target is not ours and a
// file that claims to be an index could be anything.
func TestAFileLargerThanExpectedIsCutOff(t *testing.T) {
	c := clientTo(t, &fakeSFTP{file: bytes.Repeat([]byte("x"), 100<<10), chunk: 4096})
	var got bytes.Buffer
	if _, err := c.download("big", &capWriter{w: &got, left: 8 << 10}); err == nil {
		t.Error("a file far larger than expected was read to the end")
	} else if !strings.Contains(err.Error(), "far larger than expected") {
		t.Errorf("the refusal does not say why: %v", err)
	}
}
