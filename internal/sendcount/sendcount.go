// Package sendcount holds the recipients of messages that passed the
// sending limits but are not in send_log yet. The limits are checked when
// a message is accepted and counted only when it is logged (at DATA, or
// after Postfix took it), so without this several parallel sessions of
// one stolen mailbox or hacked website would all see the same old count
// and all pass. The policy service, the website submit server and the
// relay run in one process and share one Pending, so the customer limit
// sees the messages of all three.
//
// Use: m := p.Mark() BEFORE reading the counts from the database, then
// h.Set(m, n, fits) checks and holds under one lock; h.Logged() once the
// message is in the log, h.Release() when it was not sent.
package sendcount

import (
	"sort"
	"strconv"
	"sync"
	"time"
)

// keep is how long a logged hold is remembered for checks whose database
// read began before it was logged (such a read may or may not have seen
// the row, so the hold still counts for it). A count query takes far less.
const keep = 2 * time.Minute

// Keys of the counted things; "" when there is nothing to count.
func Mailbox(id string) string  { return key("mb:", id) }
func Web(uid int) string        { return key("web:", strconv.Itoa(uid)) }
func Customer(id string) string { return key("cust:", id) }
func Domain(name string) string { return key("dom:", name) }

func key(kind, id string) string {
	if id == "" {
		return ""
	}
	return kind + id
}

// Pending counts the held recipients per key. The zero value is ready.
type Pending struct {
	mu     sync.Mutex
	held   map[string]int
	seq    uint64
	logged []logged         // ordered by seq
	now    func() time.Time // tests
}

type logged struct {
	keys []string
	n    int
	seq  uint64
	at   time.Time
}

// Shared is the Pending of the process: the policy service, the website
// submit server and the relay use it unless a test gives them their own.
var Shared = &Pending{}

// Mark is the moment a database read began.
type Mark uint64

// Mark is taken before the counts are read from the database: holds
// logged after it count again in Set, as the read may have missed them.
func (p *Pending) Mark() Mark {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Mark(p.seq)
}

func (p *Pending) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// Hold is the recipients of one message (or SMTP transaction) for its keys.
type Hold struct {
	p    *Pending
	keys []string
	n    int
	done bool
}

// Hold starts an empty hold for the keys ("" keys are left out).
func (p *Pending) Hold(keys ...string) *Hold {
	var k []string
	for _, x := range keys {
		if x != "" {
			k = append(k, x)
		}
	}
	return &Hold{p: p, keys: k}
}

// Set makes the hold n recipients if fits allows it. fits gets, per key,
// what OTHER messages hold or logged after the mark (a key not given to
// Hold reads 0) and decides with the database counts and n. Check and
// hold happen under one lock, so two sessions cannot both take the last
// room.
func (h *Hold) Set(m Mark, n int, fits func(others map[string]int) bool) bool {
	p := h.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held == nil {
		p.held = map[string]int{}
	}
	p.expire()
	others := make(map[string]int, len(h.keys))
	for _, k := range h.keys {
		others[k] = p.held[k] - h.n
	}
	from := sort.Search(len(p.logged), func(i int) bool { return p.logged[i].seq > uint64(m) })
	for _, l := range p.logged[from:] {
		for _, k := range l.keys {
			if _, ok := others[k]; ok {
				others[k] += l.n
			}
		}
	}
	if !fits(others) {
		return false
	}
	for _, k := range h.keys {
		p.add(k, n-h.n)
	}
	h.n = n
	return true
}

// Release drops the hold: the message was not sent.
func (h *Hold) Release() { h.end(false) }

// Logged ends the hold of a message that is now in the log.
func (h *Hold) Logged() { h.end(true) }

func (h *Hold) end(isLogged bool) {
	if h == nil || h.done {
		return
	}
	h.done = true
	p := h.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if h.n == 0 {
		return
	}
	for _, k := range h.keys {
		p.add(k, -h.n)
	}
	if isLogged {
		p.seq++
		p.logged = append(p.logged, logged{keys: h.keys, n: h.n, seq: p.seq, at: p.clock()})
	}
	h.n = 0
}

func (p *Pending) add(k string, n int) {
	if p.held[k] += n; p.held[k] <= 0 {
		delete(p.held, k)
	}
}

func (p *Pending) expire() {
	old := p.clock().Add(-keep)
	i := 0
	for i < len(p.logged) && p.logged[i].at.Before(old) {
		i++
	}
	p.logged = p.logged[i:]
}
