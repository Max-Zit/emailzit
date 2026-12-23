package authpolicy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func call(t *testing.T, g *Guard, cmd, body, token string) reply {
	t.Helper()
	r := httptest.NewRequest("POST", "/?command="+cmd, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		return reply{Status: -999}
	}
	var rep reply
	_ = json.NewDecoder(w.Body).Decode(&rep)
	return rep
}

func TestGuard(t *testing.T) {
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	var banned []netip.Addr
	g := &Guard{Token: "tok", Now: func() time.Time { return now }, Ban: func(ip netip.Addr, d time.Duration) { banned = append(banned, ip) }}
	if call(t, g, "allow", `{"login":"a@x.test","remote":"203.0.113.5"}`, "wrong").Status != -999 {
		t.Fatal("wrong token accepted")
	}
	fail := `{"login":"a@x.test","remote":"203.0.113.5","success":false,"fail_type":"credentials"}`
	for i := 0; i < IPFailures-1; i++ {
		call(t, g, "report", fail, "tok")
	}
	if call(t, g, "allow", `{"login":"b@x.test","remote":"203.0.113.5"}`, "tok").Status != 0 {
		t.Fatal("blocked too early")
	}
	call(t, g, "report", fail, "tok")
	if call(t, g, "allow", `{"login":"b@x.test","remote":"203.0.113.5"}`, "tok").Status >= 0 || len(banned) != 1 {
		t.Fatal("address not blocked")
	}
	if call(t, g, "allow", `{"login":"b@x.test","remote":"203.0.113.6"}`, "tok").Status != 0 {
		t.Fatal("other address blocked")
	}
	now = now.Add(IPBan + time.Minute)
	if call(t, g, "allow", `{"login":"b@x.test","remote":"203.0.113.5"}`, "tok").Status != 0 {
		t.Fatal("block did not end")
	}
	// an account attacked from many addresses is slowed down, not locked
	for i := 0; i < AccountFailures; i++ {
		call(t, g, "report", `{"login":"c@x.test","remote":"198.51.100.`+string(rune('1'+i%9))+`","success":false,"fail_type":"credentials"}`, "tok")
	}
	if s := call(t, g, "allow", `{"login":"c@x.test","remote":"192.0.2.1"}`, "tok").Status; s != AccountDelay {
		t.Fatalf("account status %d", s)
	}
	// loopback (webmail) is never blocked
	for i := 0; i < 20; i++ {
		call(t, g, "report", `{"login":"d@x.test","remote":"127.0.0.1","success":false,"fail_type":"credentials"}`, "tok")
	}
	if call(t, g, "allow", `{"login":"e@x.test","remote":"127.0.0.1"}`, "tok").Status != 0 {
		t.Fatal("loopback blocked")
	}
}

// TestSenderCheck: the endpoint Rspamd asks for the From header. Only a
// known login with an address it may not use refuses a message; anything
// else lets it through, because a mail server that cannot ask must not
// stop mail.
func TestSenderCheck(t *testing.T) {
	g := &Guard{Token: "tok", Sender: func(login string, from []string) (bool, bool) {
		if login != "ana@a.test" {
			return false, false // not a mailbox of this server
		}
		for _, a := range from {
			if a != "ana@a.test" {
				return true, false
			}
		}
		return true, len(from) > 0
	}}
	ask := func(body string) senderReply {
		t.Helper()
		r := httptest.NewRequest("POST", SenderPath, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("the sender check answered %d", w.Code)
		}
		var rep senderReply
		if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if rep := ask(`{"login":"ana@a.test","from":["ana@a.test"]}`); !rep.Known || !rep.Allowed {
		t.Errorf("her own address: %+v", rep)
	}
	if rep := ask(`{"login":"ana@a.test","from":["sef@a.test"]}`); !rep.Known || rep.Allowed {
		t.Errorf("a colleague's address: %+v", rep)
	}
	// a login that is not a mailbox here, and an empty one: not refused
	for _, b := range []string{`{"login":"wordpress-7","from":["x@a.test"]}`, `{"login":"","from":["x@a.test"]}`, `{"from":["x@a.test"]}`} {
		if rep := ask(b); rep.Known {
			t.Errorf("%s counts as a mailbox: %+v", b, rep)
		}
	}
	// without a check wired up nothing is refused
	off := &Guard{Token: "tok"}
	r := httptest.NewRequest("POST", SenderPath, strings.NewReader(`{"login":"ana@a.test","from":["sef@a.test"]}`))
	r.Header.Set("Authorization", "Bearer tok")
	w := httptest.NewRecorder()
	off.ServeHTTP(w, r)
	var rep senderReply
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Known || !rep.Allowed {
		t.Errorf("with the check off: %+v", rep)
	}
	// and the wrong token reaches nothing
	r = httptest.NewRequest("POST", SenderPath, strings.NewReader(`{"login":"ana@a.test","from":["sef@a.test"]}`))
	r.Header.Set("Authorization", "Bearer wrong")
	w = httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("a wrong token answered %d", w.Code)
	}
}

// TestSenderCheckReadsEveryAddress: a header that names a colleague next
// to the sender must be refused. 0.16.0 read only the first address.
func TestSenderCheckReadsEveryAddress(t *testing.T) {
	var got []string
	g := &Guard{Token: "tok", Sender: func(login string, from []string) (bool, bool) {
		got = from
		for _, a := range from {
			if a != "ana@a.test" {
				return true, false
			}
		}
		return true, true
	}}
	ask := func(body string) senderReply {
		t.Helper()
		r := httptest.NewRequest("POST", SenderPath, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		var rep senderReply
		_ = json.Unmarshal(w.Body.Bytes(), &rep)
		return rep
	}
	if rep := ask(`{"login":"ana@a.test","from":["ana@a.test","sef@a.test"]}`); !rep.Known || rep.Allowed {
		t.Errorf("a colleague next to the sender: known %v allowed %v, want known and refused", rep.Known, rep.Allowed)
	}
	if len(got) != 2 {
		t.Errorf("the check was asked about %d addresses, want both", len(got))
	}
	// an empty list decides nothing, so the message goes through
	if rep := ask(`{"login":"ana@a.test","from":[]}`); rep.Known || !rep.Allowed {
		t.Errorf("no usable address: known %v allowed %v, want the message through", rep.Known, rep.Allowed)
	}
}
