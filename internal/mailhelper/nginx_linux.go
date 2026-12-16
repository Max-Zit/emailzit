package mailhelper

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// With HostZit on the same server its nginx owns the ports 80 and 443 and
// includes EmailZit's drop-ins (INTEGRATION P5). EmailZit's drop-in answers
// for the names mail programs ask (autoconfig., autodiscover., mta-sts. of
// every domain) and only on the paths they use, proxied to the panel's
// listener; the panels themselves are never published this way.

const (
	nginxDropInDir  = "/etc/nginx/zit.d/emailzit"
	nginxDropIn     = nginxDropInDir + "/public.conf"
	nginxSharedLock = "/run/zit-nginx.lock"
)

func nginxConf(host, panelPort, cert, key string) []byte {
	locations := `    location = /mail/config-v1.1.xml { proxy_pass https://127.0.0.1:` + panelPort + `; include /etc/nginx/zit.d/emailzit/proxy.inc; }
    location ^~ /.well-known/autoconfig/ { proxy_pass https://127.0.0.1:` + panelPort + `; include /etc/nginx/zit.d/emailzit/proxy.inc; }
    location = /.well-known/mta-sts.txt { proxy_pass https://127.0.0.1:` + panelPort + `; include /etc/nginx/zit.d/emailzit/proxy.inc; }
    location ^~ /autodiscover/ { proxy_pass https://127.0.0.1:` + panelPort + `; include /etc/nginx/zit.d/emailzit/proxy.inc; }
    location ^~ /Autodiscover/ { proxy_pass https://127.0.0.1:` + panelPort + `; include /etc/nginx/zit.d/emailzit/proxy.inc; }
    location / { return 302 https://` + host + `:` + panelPort + `/mail; }
`
	// port 80 only: the certificate authority asks for EmailZit's names
	// here (HTTP-01); the panel answers from memory while an order runs
	challenge := `    location ^~ /.well-known/acme-challenge/ { proxy_pass https://127.0.0.1:` + panelPort + `; include /etc/nginx/zit.d/emailzit/proxy.inc; }
`
	names := `~^(mail|autoconfig|autodiscover|mta-sts)\. ` + host
	return []byte(`# EmailZit: written by the mail helper; changes are overwritten.
# Automatic setup of mail programs and the MTA-STS policy for all mail
# domains (the names point at this server); everything else leads to webmail.
server {
    listen 80;
    listen [::]:80;
    server_name ` + names + `;
` + challenge + locations + `}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name ` + names + `;
    ssl_certificate ` + cert + `;
    ssl_certificate_key ` + key + `;
` + locations + `}
`)
}

const nginxProxyInc = `# EmailZit: written by the mail helper.
proxy_ssl_verify off;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_connect_timeout 5s;
proxy_read_timeout 30s;
`

// writeNginx keeps EmailZit's nginx drop-in current when HostZit's nginx
// includes the folder; it changes nothing when the folder is missing.
func (s *Server) writeNginx(ctx context.Context, host string) {
	if st, err := os.Lstat(nginxDropInDir); err != nil || !st.IsDir() {
		return
	}
	want := map[string][]byte{
		nginxDropIn: nginxConf(host, "8444", s.CertFile, s.KeyFile),
		filepath.Join(nginxDropInDir, "proxy.inc"): []byte(nginxProxyInc),
	}
	changed := false
	for p, b := range want {
		if old, err := os.ReadFile(p); err != nil || !bytes.Equal(old, b) { // #nosec G304 -- fixed paths
			changed = true
		}
	}
	if !changed {
		return
	}
	unlock, err := lockNginx()
	if err != nil {
		s.Log.Warn("nginx lock", "err", err)
		return
	}
	defer unlock()
	old := map[string][]byte{}
	for p := range want {
		if b, err := os.ReadFile(p); err == nil { // #nosec G304 -- fixed paths
			old[p] = b
		}
	}
	for p, b := range want {
		if err := writeFile(p, b, 0o644); err != nil {
			s.Log.Warn("nginx drop-in", "err", err)
			return
		}
	}
	restore := func() {
		for p := range want {
			if b, ok := old[p]; ok {
				_ = writeFile(p, b, 0o644)
			} else {
				_ = os.Remove(p)
			}
		}
	}
	if out, err := s.Run(ctx, "nginx", "-t"); err != nil {
		restore()
		s.Log.Warn("nginx refused EmailZit's drop-in; the previous one stays", "err", firstLine(out, err))
		return
	}
	if out, err := s.Run(ctx, "systemctl", "reload", "nginx"); err != nil {
		s.Log.Warn("nginx reload", "err", fmt.Sprint(firstLine(out, err)))
		return
	}
	s.Log.Info("nginx drop-in for autoconfig, Autodiscover and MTA-STS written")
}

// lockNginx takes the lock HostZit and EmailZit share: they change and
// reload nginx one at a time.
func lockNginx() (func(), error) {
	lf, err := os.OpenFile(nginxSharedLock, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	// at most a minute: a HostZit that hangs inside its lock must not stop
	// the mail helper for good (HostZit waits the same way for us)
	deadline := time.Now().Add(60 * time.Second)
	for {
		err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK || time.Now().After(deadline) {
			_ = lf.Close()
			return nil, fmt.Errorf("the nginx lock shared with HostZit: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		_ = lf.Close()
	}, nil
}

// reloadNginxCert makes HostZit's nginx load a new mail certificate. The
// drop-in names the certificate files, which keep their names, so it is not
// written again; nginx keeps serving the certificate it read at its last
// reload (after an automatic renewal until it expires) unless it is
// reloaded. Nothing happens without the drop-in.
func (s *Server) reloadNginxCert(ctx context.Context) {
	if st, err := os.Lstat(nginxDropIn); err != nil || !st.Mode().IsRegular() {
		return
	}
	unlock, err := lockNginx()
	if err != nil {
		s.Log.Warn("nginx lock", "err", err)
		return
	}
	defer unlock()
	if out, err := s.Run(ctx, "nginx", "-t"); err != nil {
		s.Log.Warn("nginx refused its configuration; it keeps the previous mail certificate", "err", firstLine(out, err))
		return
	}
	if out, err := s.Run(ctx, "systemctl", "reload", "nginx"); err != nil {
		s.Log.Warn("nginx reload", "err", firstLine(out, err))
		return
	}
	s.Log.Info("nginx reloaded for the new mail certificate")
}
