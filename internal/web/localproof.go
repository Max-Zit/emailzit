package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// The proof that a call comes from the HostZit on THIS server (review of
// 2026-12-24). An address is no such proof: behind 1:1 NAT the HostZit on
// this server comes back through the router with the public address, and
// the public address the mail host name resolves to can be any machine's
// when a linked HostZit on another server holds that zone, or when two
// machines share one NAT address. What only this machine has is HostZit's
// local API socket: it answers only root and the emailzit user (SO_PEERCRED),
// and over it HostZit hands out the key it signs its calls to this server
// with. A HostZit on another machine never sees the key.
//
// The calls carry two headers:
//
//	X-Zit-Local-Time:  the Unix time of the call
//	X-Zit-Local-Proof: base64url(HMAC-SHA256(key, "zit-local-v1\n" + method +
//	                   "\n" + path + "\n" + time + "\n" + hex(SHA-256(body))))
//
// A proof is good for localProofSkew either way; a replay inside that time
// is the very same call with the very same body, which the HostZit on this
// server made itself.
const (
	localProofHeader     = "X-Zit-Local-Proof"
	localProofTimeHeader = "X-Zit-Local-Time"
	localProofSkew       = 5 * time.Minute
	// localProofKeyPath is where the socket hands out the key.
	localProofKeyPath = "/api/v1/zit/local-proof"
)

// hostzitLocalSocket is HostZit's local API socket (INTEGRATION.md); a
// variable for the tests.
var hostzitLocalSocket = "/run/hostzit-api/api.sock"

// localProofMAC is the proof of one call under key.
func localProofMAC(key []byte, method, path, ts string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, key)
	m.Write([]byte("zit-local-v1\n" + method + "\n" + path + "\n" + ts + "\n" + hex.EncodeToString(sum[:])))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// localKeyCache keeps the key of the local HostZit for a while. HostZit
// makes a new key at every start, so a proof that does not match the kept
// key asks the socket again, at most every localKeyRetry.
type localKeyCache struct {
	mu      sync.Mutex
	key     []byte
	at      time.Time
	tried   time.Time
	fetcher func(ctx context.Context) ([]byte, error) // tests; nil = the socket
}

const (
	localKeyLife  = 10 * time.Minute
	localKeyRetry = 10 * time.Second
)

// get returns the kept key, or reads it (fresh: even when one is kept).
func (c *localKeyCache) get(ctx context.Context, now time.Time, fresh bool) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key != nil && !fresh && now.Sub(c.at) < localKeyLife {
		return c.key, nil
	}
	if !c.tried.IsZero() && now.Sub(c.tried) < localKeyRetry {
		if c.key == nil {
			return nil, logOnlyErr("the local HostZit was asked a moment ago")
		}
		return c.key, nil
	}
	c.tried = now
	f := c.fetcher
	if f == nil {
		f = fetchLocalProofKey
	}
	k, err := f(ctx)
	if err != nil {
		return nil, err
	}
	c.key, c.at = k, now
	return k, nil
}

// fetchLocalProofKey asks HostZit's local socket for its key.
func fetchLocalProofKey(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", hostzitLocalSocket)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://hostzit"+localProofKeyPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, logOnlyErr("the local HostZit answered " + strconv.Itoa(resp.StatusCode))
	}
	var out struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&out); err != nil {
		return nil, err
	}
	k, err := base64.StdEncoding.DecodeString(out.Key)
	if err != nil || len(k) < 32 {
		return nil, logOnlyErr("the local HostZit's key cannot be used")
	}
	return k, nil
}

// localProofOK reports whether a call carries a good proof of the HostZit
// on this server for this body.
func (s *Server) localProofOK(r *http.Request, body []byte) bool {
	proof, ts := r.Header.Get(localProofHeader), r.Header.Get(localProofTimeHeader)
	if proof == "" || ts == "" {
		return false
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	now := s.now()
	if d := now.Sub(time.Unix(sec, 0)); err != nil || d > localProofSkew || d < -localProofSkew {
		return false
	}
	match := func(key []byte) bool {
		return hmac.Equal([]byte(proof), []byte(localProofMAC(key, r.Method, r.URL.Path, ts, body)))
	}
	key, err := s.localKey.get(r.Context(), now, false)
	if err == nil && match(key) {
		return true
	}
	// HostZit may have started again since (a new key): ask once more
	if key, err = s.localKey.get(r.Context(), now, true); err != nil {
		s.log.Info("the local HostZit's key cannot be read", "err", err)
		return false
	}
	return match(key)
}

// logOnlyErr is an error that only goes into the log, never onto a page
// (so it is no text of the catalogs).
func logOnlyErr(s string) error { return errors.New(s) }
