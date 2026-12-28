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
	"strconv"
	"strings"
	"testing"
	"time"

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
