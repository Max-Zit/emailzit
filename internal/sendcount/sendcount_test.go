package sendcount

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Parallel checks against the same old database count: only as many pass
// as the limit allows.
func TestParallelHolds(t *testing.T) {
	p := &Pending{}
	const limit, dbCount = 10, 3
	var passed atomic.Int32
	var wg sync.WaitGroup
	var holds sync.Map
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m := p.Mark()
			h := p.Hold(Mailbox("m1"), Customer("c1"))
			if h.Set(m, 1, func(o map[string]int) bool { return dbCount+o[Mailbox("m1")]+1 <= limit }) {
				passed.Add(1)
				holds.Store(i, h)
			}
		}(i)
	}
	wg.Wait()
	if passed.Load() != limit-dbCount {
		t.Fatalf("%d passed, want %d", passed.Load(), limit-dbCount)
	}
	// released holds free the room, another key is not touched
	holds.Range(func(_, h any) bool { h.(*Hold).Release(); return true })
	h := p.Hold(Mailbox("m1"))
	if !h.Set(p.Mark(), 7, func(o map[string]int) bool { return o[Mailbox("m1")] == 0 && o[Customer("c1")] == 0 }) {
		t.Fatal("released holds still count")
	}
}

// A hold logged after the mark counts (the database read may have missed
// it); one logged before the mark does not (the read saw it).
func TestMark(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p := &Pending{now: func() time.Time { return now }}
	k := Web(1000012)
	before := p.Hold(k)
	before.Set(p.Mark(), 4, func(map[string]int) bool { return true })
	before.Logged()
	m := p.Mark()
	after := p.Hold(k)
	after.Set(p.Mark(), 2, func(map[string]int) bool { return true })
	after.Logged()
	var got int
	p.Hold(k).Set(m, 1, func(o map[string]int) bool { got = o[k]; return true })
	if got != 2 {
		t.Fatalf("others %d, want 2", got)
	}
	now = now.Add(keep + time.Second)
	p.Hold(k).Set(m, 1, func(o map[string]int) bool { got = o[k]; return true })
	if got != 1 { // the one held just above, not logged
		t.Fatalf("after keep: %d", got)
	}
	if len(p.logged) != 0 {
		t.Fatal("logged holds not dropped")
	}
	if Mailbox("") != "" || Customer("") != "" {
		t.Fatal("empty keys")
	}
}
