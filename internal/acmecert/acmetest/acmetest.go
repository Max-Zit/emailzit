// Package acmetest is a small ACME directory (RFC 8555) for tests only.
package acmetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// CA trusts the JWS without checking signatures, asks the challenge
// responder directly instead of over the network, and signs with its own
// CA. Nothing here talks to a real certificate authority.
type CA struct {
	t      testing.TB
	srv    *httptest.Server
	ch     http.Handler
	Refuse map[string]bool // names whose challenge fails
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate

	mu       sync.Mutex
	Accounts int
	Orders   int
	authz    map[string]*fakeAuthz
	order    map[string]*fakeOrder
	certs    map[string][]byte
}

type fakeAuthz struct {
	name, token, status string
}

type fakeOrder struct {
	names  []string
	authz  []string
	status string
	cert   string
}

// New starts the directory at URL("/dir"); ch answers /.well-known/acme-challenge/<token>.
func New(t testing.TB, ch http.Handler) *CA {
	t.Helper()
	f := &CA{t: t, ch: ch, Refuse: map[string]bool{}, authz: map[string]*fakeAuthz{}, order: map[string]*fakeOrder{}, certs: map[string][]byte{}}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fake ACME CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	f.caKey = k
	f.caCert, _ = x509.ParseCertificate(der)
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// URL is an address of the directory server.
func (f *CA) URL(p string) string { return f.srv.URL + p }

func (f *CA) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", fmt.Sprintf("n%d", time.Now().UnixNano()))
	if r.URL.Path == "/dir" {
		writeJSON(w, 200, map[string]any{"newNonce": f.URL("/nonce"), "newAccount": f.URL("/acct"), "newOrder": f.URL("/new-order"),
			"revokeCert": f.URL("/revoke"), "keyChange": f.URL("/key"), "meta": map[string]any{"termsOfService": f.URL("/terms")}})
		return
	}
	if r.URL.Path == "/nonce" {
		w.WriteHeader(http.StatusOK)
		return
	}
	payload := jwsPayload(f.t, r)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch p := r.URL.Path; {
	case p == "/acct":
		var a struct {
			TermsOfServiceAgreed bool `json:"termsOfServiceAgreed"`
			OnlyReturnExisting   bool `json:"onlyReturnExisting"`
		}
		_ = json.Unmarshal(payload, &a)
		if !a.TermsOfServiceAgreed && !a.OnlyReturnExisting {
			problem(w, 400, "agreementRequired", "terms not agreed")
			return
		}
		w.Header().Set("Location", f.URL("/acct/1"))
		if a.OnlyReturnExisting {
			writeJSON(w, 200, map[string]any{"status": "valid"})
			return
		}
		f.Accounts++
		writeJSON(w, 201, map[string]any{"status": "valid"})
	case strings.HasPrefix(p, "/acct/"):
		writeJSON(w, 200, map[string]any{"status": "valid"})
	case p == "/new-order":
		var o struct {
			Identifiers []struct{ Value string } `json:"identifiers"`
		}
		_ = json.Unmarshal(payload, &o)
		f.Orders++
		id := fmt.Sprint(f.Orders)
		ord := &fakeOrder{status: "pending"}
		for i, x := range o.Identifiers {
			aid := id + "-" + fmt.Sprint(i)
			f.authz[aid] = &fakeAuthz{name: x.Value, token: "tok" + aid, status: "pending"}
			ord.names = append(ord.names, x.Value)
			ord.authz = append(ord.authz, aid)
		}
		f.order[id] = ord
		w.Header().Set("Location", f.URL("/order/"+id))
		writeJSON(w, 201, f.orderJSON(id))
	case strings.HasPrefix(p, "/order/"):
		writeJSON(w, 200, f.orderJSON(strings.TrimPrefix(p, "/order/")))
	case strings.HasPrefix(p, "/authz/"):
		writeJSON(w, 200, f.authzJSON(strings.TrimPrefix(p, "/authz/")))
	case strings.HasPrefix(p, "/chal/"):
		aid := strings.TrimPrefix(p, "/chal/")
		a := f.authz[aid]
		if a == nil {
			problem(w, 404, "malformed", "no such challenge")
			return
		}
		// the "HTTP request" to the server: what the panel would answer
		rec := httptest.NewRecorder()
		f.ch.ServeHTTP(rec, httptest.NewRequest("GET", "/.well-known/acme-challenge/"+a.token, nil))
		if f.Refuse[a.name] || rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), a.token+".") {
			a.status = "invalid"
		} else {
			a.status = "valid"
		}
		writeJSON(w, 200, f.chalJSON(aid))
	case strings.HasPrefix(p, "/finalize/"):
		id := strings.TrimPrefix(p, "/finalize/")
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payload, &req)
		der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			problem(w, 400, "badCSR", err.Error())
			return
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: csr.DNSNames[0]}, DNSNames: csr.DNSNames,
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			KeyUsage: x509.KeyUsageDigitalSignature}
		leaf, err := x509.CreateCertificate(rand.Reader, tpl, f.caCert, csr.PublicKey, f.caKey)
		if err != nil {
			problem(w, 500, "serverInternal", err.Error())
			return
		}
		var b strings.Builder
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: leaf})
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: f.caCert.Raw})
		f.certs[id] = []byte(b.String())
		f.order[id].status, f.order[id].cert = "valid", f.URL("/cert/"+id)
		writeJSON(w, 200, f.orderJSON(id))
	case strings.HasPrefix(p, "/cert/"):
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(f.certs[strings.TrimPrefix(p, "/cert/")])
	default:
		problem(w, 404, "malformed", "unknown "+p)
	}
}

func (f *CA) orderJSON(id string) map[string]any {
	o := f.order[id]
	if o.status == "pending" {
		ready := true
		for _, a := range o.authz {
			switch f.authz[a].status {
			case "invalid":
				o.status = "invalid"
			case "valid":
			default:
				ready = false
			}
		}
		if ready && o.status == "pending" {
			o.status = "ready"
		}
	}
	var ids []map[string]string
	var az []string
	for i, n := range o.names {
		ids = append(ids, map[string]string{"type": "dns", "value": n})
		az = append(az, f.URL("/authz/"+o.authz[i]))
	}
	m := map[string]any{"status": o.status, "identifiers": ids, "authorizations": az, "finalize": f.URL("/finalize/" + id)}
	if o.cert != "" {
		m["certificate"] = o.cert
	}
	return m
}

func (f *CA) chalJSON(aid string) map[string]any {
	a := f.authz[aid]
	st := a.status
	m := map[string]any{"type": "http-01", "url": f.URL("/chal/" + aid), "token": a.token, "status": st}
	if st == "invalid" {
		m["error"] = map[string]any{"type": "urn:ietf:params:acme:error:connection", "detail": "fake: no answer for " + a.name}
	}
	return m
}

func (f *CA) authzJSON(aid string) map[string]any {
	a := f.authz[aid]
	return map[string]any{"status": a.status, "identifier": map[string]string{"type": "dns", "value": a.name}, "challenges": []any{f.chalJSON(aid)}}
}

func jwsPayload(t testing.TB, r *http.Request) []byte {
	b, _ := io.ReadAll(r.Body)
	var j struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return nil
	}
	p, _ := base64.RawURLEncoding.DecodeString(j.Payload)
	return p
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, code int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail})
}
