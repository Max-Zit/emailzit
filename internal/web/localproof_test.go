package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"testing"
)

// TestFetchLocalProofKey reads the key from a socket that answers like
// HostZit's local API socket, and refuses a key that is too short.
func TestFetchLocalProofKey(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "api.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("no unix sockets here: %v", err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != localProofKeyPath {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"key": base64.StdEncoding.EncodeToString(key)})
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	old := hostzitLocalSocket
	hostzitLocalSocket = sock
	defer func() { hostzitLocalSocket = old }()
	got, err := fetchLocalProofKey(context.Background())
	if err != nil || string(got) != string(key) {
		t.Fatalf("key %q, %v", got, err)
	}
	key = []byte("short")
	if _, err := fetchLocalProofKey(context.Background()); err == nil {
		t.Fatal("a short key was taken")
	}
}
