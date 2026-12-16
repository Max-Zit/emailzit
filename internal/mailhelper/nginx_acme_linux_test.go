package mailhelper

import (
	"strings"
	"testing"
)

// The drop-in passes the certificate authority's challenges for EmailZit's
// names on to the panel, on port 80 only (HTTP-01 is never asked on 443).
func TestNginxDropInPassesACMEChallenges(t *testing.T) {
	c := string(nginxConf("mail.x.test", "8444", "/c.pem", "/k.pem"))
	http80, https443, ok := strings.Cut(c, "listen 443 ssl;")
	if !ok {
		t.Fatal("no 443 server")
	}
	loc := "location ^~ /.well-known/acme-challenge/ { proxy_pass https://127.0.0.1:8444;"
	if !strings.Contains(http80, loc) {
		t.Fatalf("port 80 server without the challenge location:\n%s", http80)
	}
	if strings.Contains(https443, "acme-challenge") {
		t.Fatal("challenge location on 443")
	}
	if strings.Index(http80, loc) > strings.Index(http80, "location / {") {
		t.Fatal("challenge location after the catch-all")
	}
}
