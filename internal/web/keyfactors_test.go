package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/emailzit/internal/auth"
	"github.com/max-zit/emailzit/internal/store"
	"github.com/max-zit/emailzit/internal/webauthn"
)

// ---- a software security key, as small as this test needs (ES256)

func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func cborInt(v int64) []byte {
	if v >= 0 {
		return cborHead(0, int(v))
	}
	return cborHead(1, int(-1-v))
}

func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }

func cborMap(pairs ...[]byte) []byte {
	out := cborHead(5, len(pairs)/2)
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

type testKey struct {
	ec   *ecdsa.PrivateKey
	id   []byte
	sign uint32
}

func newTestKey(t testing.TB) *testKey {
	k := &testKey{id: make([]byte, 16)}
	if _, err := rand.Read(k.id); err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k.ec = ec
	return k
}

func (k *testKey) cose() []byte {
	raw, err := k.ec.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return cborMap(cborInt(1), cborInt(2), cborInt(3), cborInt(-7),
		cborInt(-1), cborInt(1), cborInt(-2), cborBytes(raw[1:33]), cborInt(-3), cborBytes(raw[33:]))
}

func (k *testKey) authData(rpID string, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte(nil), h[:]...)
	flags := byte(0x01 | 0x04) // touched and verified
	if attested {
		flags |= 0x40
	}
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, k.sign)
	if attested {
		b = append(b, make([]byte, 16)...) // aaguid
		b = binary.BigEndian.AppendUint16(b, uint16(len(k.id)))
		b = append(b, k.id...)
		b = append(b, k.cose()...)
	}
	return b
}

func (k *testKey) clientJSON(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

func (k *testKey) registration(rpID, origin, challenge string) map[string]string {
	ad := k.authData(rpID, true)
	ao := cborMap(cborText("fmt"), cborText("none"), cborText("attStmt"), cborMap(),
		cborText("authData"), cborBytes(ad))
	return map[string]string{
		"id":          webauthn.B64.EncodeToString(k.id),
		"client_data": webauthn.B64.EncodeToString(k.clientJSON("webauthn.create", challenge, origin)),
		"attestation": webauthn.B64.EncodeToString(ao),
	}
}

func (k *testKey) assertion(rpID, origin, challenge string) map[string]string {
	k.sign++
	ad := k.authData(rpID, false)
	cd := k.clientJSON("webauthn.get", challenge, origin)
	h := sha256.Sum256(cd)
	msg := append(append([]byte(nil), ad...), h[:]...)
	d := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, k.ec, d[:])
	if err != nil {
		panic(err)
	}
	return map[string]string{
		"id":                 webauthn.B64.EncodeToString(k.id),
		"client_data":        webauthn.B64.EncodeToString(cd),
		"authenticator_data": webauthn.B64.EncodeToString(ad),
		"signature":          webauthn.B64.EncodeToString(sig),
	}
}

// An account whose only second factor is a security key must be able to add
// a SECOND key: it proves the change with the key it already has (one
// touch) and registers the new one (another touch). Both steps keep a
// challenge at the same time, and until 0.19 they shared one cookie, so the
// second step always failed - although the page promised exactly this.
func TestASecondKeyForAnAccountThatHasOnlyAKey(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()

	u, err := st.CreateUser(ctx, store.NewUser{Username: "keyonly", Role: store.RoleAdmin, Password: factorPassword})
	if err != nil {
		t.Fatal(err)
	}
	owner := strconv.FormatInt(u.ID, 10)
	old := newTestKey(t)
	first := old.registration("example.com", "https://example.com", "c2V0dXA")
	cred, err := webauthn.VerifyRegistration(webauthn.Registration{
		ID: first["id"], ClientDataJSON: first["client_data"], AttestationObject: first["attestation"],
	}, mustB64(t, "c2V0dXA"), "example.com", []string{"https://example.com"})
	if err != nil {
		t.Fatalf("the test key did not register: %v", err)
	}
	if _, err := st.AddKeyFactor(ctx, store.OwnerUser, owner, "Keyring", cred.ID, cred.PublicKey, cred.Alg, 0); err != nil {
		t.Fatal(err)
	}

	tok, _, err := st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: "ezsession", Value: tok}
	jar := map[string]*http.Cookie{}

	postJSON := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Origin", "http://example.com")
		r.Header.Set("Content-Type", "application/json")
		r.Host = "example.com"
		r.AddCookie(session)
		for _, c := range jar {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		for _, c := range w.Result().Cookies() {
			if c.MaxAge < 0 {
				delete(jar, c.Name)
				continue
			}
			jar[c.Name] = c
		}
		return w
	}
	challengeOf := func(w *httptest.ResponseRecorder) string {
		var out struct {
			Challenge string `json:"challenge"`
			Allow     []string
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("answer %q: %v", w.Body.String(), err)
		}
		if out.Challenge == "" {
			t.Fatalf("no challenge in %q", w.Body.String())
		}
		return out.Challenge
	}

	// 1. the old key proves the change
	w := postJSON("/account/factors/key/prove-start", "{}")
	if w.Code != http.StatusOK {
		t.Fatalf("prove-start: %d %s", w.Code, w.Body.String())
	}
	proof := old.assertion("example.com", "https://example.com", challengeOf(w))

	// 2. the new key is registered - the challenge of step 1 must survive it
	w = postJSON("/account/factors/key/start", "{}")
	if w.Code != http.StatusOK {
		t.Fatalf("key/start: %d %s", w.Code, w.Body.String())
	}
	fresh := newTestKey(t)
	reg := fresh.registration("example.com", "https://example.com", challengeOf(w))

	body, _ := json.Marshal(map[string]any{
		"name": "Second key", "password": factorPassword, "code": "",
		"assertion": string(mustJSON(t, proof)), "registration": reg,
	})
	if w = postJSON("/account/factors/key", string(body)); w.Code != http.StatusOK {
		t.Fatalf("adding the second key: %d %s", w.Code, w.Body.String())
	}
	n, err := st.CountFactors(ctx, store.OwnerUser, owner, store.FactorKey)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("%d security keys after adding one", n)
	}
}

func mustB64(t testing.TB, s string) []byte {
	b, err := webauthn.B64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustJSON(t testing.TB, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The mail user's own page uses the same handlers as the panel account
// page, with the mailbox as the owner. Nothing drove that half before, and
// it has its own page, its own error path and its own template block, so
// this walks it: the list, adding a second app with the password and a code
// of the first, and the last factor that cannot be removed.
func TestTheSecondFactorsOfAMailbox(t *testing.T) {
	ctx := context.Background()
	s, st := testServer(t)
	h := s.Handler()

	p := &store.Package{Slug: "mf", Name: "MF", MaxDomains: 2, MaxMailboxes: 2, MaxAliases: 2,
		StorageMB: 100, MailboxMB: 10, MaxMailboxMB: 50, SendPerHour: 1, SendPerDay: 1, CustomerPerHour: 1, RcptPerMsg: 1}
	if err := st.SavePackage(ctx, p); err != nil {
		t.Fatal(err)
	}
	c, err := st.CreateCustomer(ctx, store.NewCustomer{Name: "MF C", PackageID: p.ID})
	if err != nil {
		t.Fatal(err)
	}
	d, err := st.CreateDomain(ctx, store.Staff, c.ID, "factors.test", true)
	if err != nil {
		t.Fatal(err)
	}
	mb, err := st.CreateMailbox(ctx, store.Staff, store.NewMailbox{DomainID: d.ID, LocalPart: "ana", Password: factorPassword})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddTOTPFactor(ctx, store.OwnerMailbox, mb.ID, "Phone", factorSecretA, 0); err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateMailSession(ctx, mb.ID, store.StageFull, time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	ck := &http.Cookie{Name: "ezmail", Value: tok}

	clock := time.Now()
	s.SetClock(func() time.Time { return clock })
	code := func(secret string) string {
		v, err := auth.TOTPCode(secret, clock.Unix()/30)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	post := func(path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Origin", "http://example.com")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Host = "example.com"
		r.AddCookie(ck)
		for _, x := range cookies {
			r.AddCookie(x)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// the page offers the set-up and keeps the new secret in its cookie
	w := post("/mail/factors/app/start", "")
	if w.Code != http.StatusOK {
		t.Fatalf("starting the set-up on the mail page: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Two-factor sign-in") {
		t.Error("the mail user's page does not show the second factors")
	}
	var pending *http.Cookie
	for _, x := range w.Result().Cookies() {
		if strings.Contains(x.Name, "ezfactorapp") {
			pending = x
		}
	}
	if pending == nil {
		t.Fatal("no cookie with the new secret")
	}
	secret := ""
	for _, line := range strings.Split(w.Body.String(), "\n") {
		if i := strings.Index(line, `class="secret"`); i >= 0 {
			rest := line[i:]
			if a, b := strings.Index(rest, ">"), strings.Index(rest, "</code>"); a >= 0 && b > a {
				secret = strings.TrimSpace(rest[a+1 : b])
			}
		}
	}
	if len(secret) < 16 {
		t.Fatalf("the page did not show the key as text (%q)", secret)
	}

	// the password alone is not enough
	body := url.Values{"name": {"Desk"}, "password": {factorPassword}, "code": {""}, "new_code": {code(secret)}}.Encode()
	if w := post("/mail/factors/app", body, pending); w.Code != http.StatusBadRequest {
		t.Errorf("the password alone gave %d", w.Code)
	}
	if n, _ := st.CountFactors(ctx, store.OwnerMailbox, mb.ID, ""); n != 1 {
		t.Fatalf("%d factors after the refused try", n)
	}

	clock = clock.Add(31 * time.Second)
	body = url.Values{"name": {"Desk"}, "password": {factorPassword},
		"code": {code(factorSecretA)}, "new_code": {code(secret)}}.Encode()
	if w := post("/mail/factors/app", body, pending); w.Code != http.StatusSeeOther {
		t.Fatalf("adding the second app: %d %s", w.Code, w.Body.String())
	}
	list, err := st.Factors(ctx, store.OwnerMailbox, mb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[1].Name != "Desk" {
		t.Fatalf("factors after adding: %+v", list)
	}

	// the second app goes again, proved with a code of the first
	clock = clock.Add(31 * time.Second)
	body = url.Values{"password": {factorPassword}, "code": {code(factorSecretA)}}.Encode()
	if w := post("/mail/factors/"+strconv.FormatInt(list[1].ID, 10)+"/delete", body); w.Code != http.StatusSeeOther {
		t.Fatalf("removing the second app of the mailbox: %d %s", w.Code, w.Body.String())
	}

	// and the one that is left cannot go: a mailbox without a second
	// factor could not sign in at all
	clock = clock.Add(31 * time.Second)
	body = url.Values{"password": {factorPassword}, "code": {code(factorSecretA)}}.Encode()
	w = post("/mail/factors/"+strconv.FormatInt(list[0].ID, 10)+"/delete", body)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "last second factor") {
		t.Fatalf("removing the last factor gave %d: %s", w.Code, w.Body.String())
	}
	left, _ := st.CountFactors(ctx, store.OwnerMailbox, mb.ID, "")
	if left != 1 {
		t.Fatalf("%d factors left; exactly the last one must stay", left)
	}
}
