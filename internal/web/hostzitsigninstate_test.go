package web

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

// TestSigninUsedStates: a used state is refused again until its cookie
// would have run out, and however many returns come, the memory stays
// bounded and a new sign-in is never refused for it (review of 2026-12-24:
// the old store of STARTED sign-ins could be filled from one IPv6 /64, and
// then nobody could sign in).
func TestSigninUsedStates(t *testing.T) {
	st := &signinUsedStore{m: map[string]time.Time{}}
	now := time.Now()
	if !st.use("a", now.Add(signinStateTTL), now) {
		t.Fatal("a fresh state was refused")
	}
	if st.use("a", now.Add(signinStateTTL), now.Add(time.Minute)) {
		t.Fatal("a used state was taken again")
	}
	// after its cookie ran out it may be forgotten (the cookie is refused
	// for its age before this store is asked)
	if !st.use("a", now.Add(2*signinStateTTL), now.Add(signinStateTTL+time.Second)) {
		t.Fatal("an expired entry still counted")
	}
	for i := 0; i < signinUsedMax+500; i++ {
		if !st.use(fmt.Sprintf("s%d", i), now.Add(signinStateTTL), now) {
			t.Fatalf("return %d was refused for a full store", i)
		}
	}
	if len(st.m) > signinUsedMax {
		t.Fatalf("%d states kept, the most is %d", len(st.m), signinUsedMax)
	}
	// expired entries go at the next sweep
	st.use("late", now.Add(3*signinStateTTL), now.Add(2*signinStateTTL+time.Second))
	if len(st.m) != 1 {
		t.Fatalf("%d states after all ran out, want 1", len(st.m))
	}
}

// TestSigninLimitPerIPv6Network: the starts and returns of the sign-in
// count per IPv6 /64, so one machine cannot get a fresh bucket per address
// of its network; IPv4 addresses count apart.
func TestSigninLimitPerIPv6Network(t *testing.T) {
	s := &Server{now: time.Now}
	req := func(ip string) bool {
		r := httptest.NewRequest("GET", signinStart, nil)
		r.RemoteAddr = ip
		return s.signinLimited("start", r)
	}
	for i := 0; i < signinTriesPerMinute; i++ {
		if req(fmt.Sprintf("[2001:db8:1:2::%x]:443", i+1)) {
			t.Fatalf("try %d of the network was refused", i+1)
		}
	}
	if !req("[2001:db8:1:2:ffff::1]:443") {
		t.Fatal("another address of the same /64 got a fresh bucket")
	}
	if req("[2001:db8:1:3::1]:443") {
		t.Fatal("the next /64 was refused")
	}
	for i := 0; i < signinTriesPerMinute; i++ {
		if req("192.0.2.1:443") {
			t.Fatalf("IPv4 try %d refused", i+1)
		}
	}
	if req("192.0.2.2:443") {
		t.Fatal("another IPv4 address shared the bucket")
	}
}
