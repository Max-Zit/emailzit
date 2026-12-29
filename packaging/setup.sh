#!/bin/sh
# EmailZit: set up the mail server on Debian 13 (idempotent; run as root).
# Installs Postfix, Dovecot and PostgreSQL from Debian, creates the
# database and its roles, a first certificate, the services, and starts
# them. The binary must already be at /usr/bin/emailzit-server.
#
#   sh setup.sh [--hostname mail.example.com]
set -eu

HOSTNAME_ARG=""
FROM_PKG=""
while [ $# -gt 0 ]; do
    case "$1" in
        --hostname) HOSTNAME_ARG="$2"; shift 2 ;;
        --from-package) FROM_PKG=1; shift ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
. /etc/os-release
if [ "${ID:-}" != debian ] || [ "${VERSION_ID:-0}" -lt 13 ]; then
    echo "EmailZit needs Debian 13 or newer (found ${PRETTY_NAME:-unknown})." >&2
    exit 1
fi
[ -x /usr/bin/emailzit-server ] || { echo "/usr/bin/emailzit-server is missing" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
if [ -z "$FROM_PKG" ]; then
echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections
apt-get -q update
apt-get -yq install --no-install-recommends postfix postfix-pgsql dovecot-core dovecot-imapd dovecot-pop3d \
    dovecot-lmtpd dovecot-pgsql dovecot-sieve dovecot-managesieved postgresql openssl ca-certificates rspamd nftables \
    unbound dns-root-data gpgv
# Rspamd keeps greylisting and rate data in Valkey (Redis on older systems)
apt-get -yq install --no-install-recommends valkey-server 2>/dev/null || apt-get -yq install --no-install-recommends redis-server
fi

# ---- the server's name and its neighbours
# A mail server needs a stable fully qualified name: it is the HELO name and
# it ends up in every Received line. Cloud images (Contabo and others) write
# the provider's name into /etc/hosts and the hostname at every boot, so
# cloud-init is told to leave both alone.
H="${HOSTNAME_ARG:-$(hostname -f)}"
if [ -d /etc/cloud ]; then
    printf 'preserve_hostname: true\nmanage_etc_hosts: false\n' > /etc/cloud/cloud.cfg.d/99-emailzit.cfg
fi
if [ -n "$HOSTNAME_ARG" ] && [ "$(hostname -f 2>/dev/null)" != "$H" ]; then
    hostnamectl set-hostname "$H" 2>/dev/null || hostname "$H" 2>/dev/null || true
fi
if ! grep -qE "(^|[[:space:]])$H([[:space:]]|$)" /etc/hosts 2>/dev/null; then
    S=${H%%.*}
    for A in $(ip -4 -o route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p') \
             $(ip -6 -o route get 2606:4700:4700::1111 2>/dev/null | sed -n 's/.* src \([0-9a-f:]*\).*/\1/p'); do
        printf '%s %s %s\n' "$A" "$H" "$S" >> /etc/hosts
    done
fi
# Another mail server in the image (exim4 on Contabo's Debian) would fight
# with Postfix over port 25 and over local mail.
for M in exim4 sendmail nullmailer opensmtpd; do
    if systemctl is-enabled "$M" >/dev/null 2>&1 || systemctl is-active --quiet "$M" 2>/dev/null; then
        # separate steps: "disable --now" leaves a SysV service (exim4)
        # running on Debian
        systemctl stop "$M" >/dev/null 2>&1 || true
        systemctl disable "$M" >/dev/null 2>&1 || true
        echo "stopped and disabled $M (EmailZit uses Postfix)"
    fi
done
# LLMNR and mDNS answer name questions from the local network; a server on
# the internet has no use for them (and they are one more open port).
if [ -d /etc/systemd/resolved.conf.d ] || systemctl list-unit-files systemd-resolved.service >/dev/null 2>&1; then
    mkdir -p /etc/systemd/resolved.conf.d
    printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > /etc/systemd/resolved.conf.d/10-emailzit.conf
    systemctl is-active --quiet systemd-resolved 2>/dev/null && systemctl restart systemd-resolved || true
fi

# ---- users and directories
if ! getent passwd emailzit >/dev/null; then
    useradd --system --home-dir /var/lib/emailzit --shell /usr/sbin/nologin emailzit
fi
install -d -m 0700 -o emailzit -g emailzit /var/lib/emailzit
install -d -m 0755 -o root -g root /etc/emailzit /var/vmail
install -d -m 0700 -o root -g root /var/vmail/.trash
# the root helpers' own state (the saved resolv.conf, Sanesecurity)
install -d -m 0700 -o root -g root /var/lib/emailzit-helper
# the appliance marker moved out of the panel's directory, which the panel
# user could write: only root's own old marker (no link, one name) counts
old=/var/lib/emailzit/.appliance
if [ -f "$old" ] && [ ! -L "$old" ] && [ "$(stat -c %u:%h "$old")" = "0:1" ]; then
    touch /etc/emailzit/appliance
fi
rm -f "$old"
# the certificate is public (the panel shows it); the key stays 0600
install -d -m 0755 -o root -g root /etc/emailzit/tls
[ -f /etc/emailzit/server.env ] || install -m 0640 -o root -g emailzit /usr/share/emailzit/server.env /etc/emailzit/server.env 2>/dev/null \
    || printf 'EMAILZIT_DB=postgres:///emailzit?host=/var/run/postgresql\n' > /etc/emailzit/server.env
chown root:emailzit /etc/emailzit/server.env
chmod 640 /etc/emailzit/server.env

# ---- database: owner emailzit; postfix, dovecot and root (the mail helper)
# only read what the panel grants them (peer authentication, no passwords)
systemctl enable --now postgresql >/dev/null
for r in emailzit postfix dovecot root; do
    su postgres -c "psql -qtAc \"SELECT 1 FROM pg_roles WHERE rolname='$r'\"" | grep -q 1 \
        || su postgres -c "psql -qc 'CREATE ROLE \"$r\" LOGIN'"
done
su postgres -c "psql -qtAc \"SELECT 1 FROM pg_database WHERE datname='emailzit'\"" | grep -q 1 \
    || su postgres -c "createdb -O emailzit -E UTF8 emailzit"
su postgres -c "psql -qc 'REVOKE ALL ON DATABASE emailzit FROM PUBLIC'"
for r in emailzit postfix dovecot root; do
    su postgres -c "psql -qc 'GRANT CONNECT ON DATABASE emailzit TO \"$r\"'"
done

# ---- first certificate (self-signed; replace with a real one or use the
# panel's certificate page)
if [ ! -f /etc/emailzit/tls/mail.crt ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
        -subj "/CN=$H" -addext "subjectAltName=DNS:$H" \
        -keyout /etc/emailzit/tls/mail.key -out /etc/emailzit/tls/mail.crt 2>/dev/null
    chmod 600 /etc/emailzit/tls/mail.key
fi

# ---- services
[ -n "$FROM_PKG" ] || install -m 0644 /usr/share/emailzit/emailzit-server.service /etc/systemd/system/ 2>/dev/null || true
[ -n "$FROM_PKG" ] || install -m 0644 /usr/share/emailzit/emailzit-mail-helper.service /etc/systemd/system/ 2>/dev/null || true
[ -n "$FROM_PKG" ] || install -m 0644 /usr/share/emailzit/emailzit-submit.socket /etc/systemd/system/ 2>/dev/null || true
systemctl daemon-reload
# the panel creates the tables and grants the read-only roles
systemctl enable --now emailzit-server
for _ in $(seq 1 30); do
    su postgres -c "psql -qtAd emailzit -c \"SELECT 1 FROM information_schema.views WHERE table_name='mda_users'\"" 2>/dev/null | grep -q 1 && break
    sleep 1
done
systemctl restart emailzit-server
systemctl enable --now emailzit-mail-helper
if ! systemctl is-active --quiet emailzit-submit.socket; then
    # mail from websites; systemd starts the socket only while the server is stopped
    systemctl enable emailzit-submit.socket
    systemctl stop emailzit-server
    systemctl start emailzit-submit.socket
    systemctl start emailzit-server
fi
systemctl enable postfix dovecot >/dev/null
# An upgrade is not a first install: the setup token exists only while the
# server has no user at all, and telling an administrator to "finish the
# setup" after every update sends them looking for a file that is not there.
USERS="$(su postgres -c "psql -qtAd emailzit -c 'SELECT count(*) FROM users'" 2>/dev/null || echo 0)"
if [ "${USERS:-0}" = 0 ]; then
    echo "EmailZit is running. Open https://$H:8444 and finish the setup (token in /var/lib/emailzit/setup-token.txt)."
else
    echo "EmailZit is running. Open https://$H:8444 and sign in."
fi
