#!/bin/sh
# EmailZit installer for Debian 13: downloads the newest (or a given)
# release, VERIFIES IT WITH THE EMAILZIT RELEASE KEY, installs the package
# with its dependencies (Postfix, Dovecot, Rspamd, PostgreSQL …) and sets
# everything up.
#
#   curl -fsSLO https://github.com/Max-Zit/emailzit/releases/latest/download/install.sh
#   sudo sh install.sh [--version 0.7.1] [--hostname mail.example.com]
#
# The signature is checked the same way the running server checks an update:
# manifest.json with manifest.json.sig against the embedded public key, and
# only then the package's hash against that signed manifest. A checksum file
# fetched from the same place as the package proves nothing — whoever can
# replace one can replace the other.
set -eu

VERSION=""
HOSTNAME_ARG=""
SOURCE="${EMAILZIT_SOURCE:-https://github.com/Max-Zit/emailzit/releases}"
while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --hostname) HOSTNAME_ARG="$2"; shift 2 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done

[ "$(id -u)" = 0 ] || { echo "run as root (sudo sh install.sh)" >&2; exit 1; }
# read in a subshell: os-release sets VERSION, which would replace ours
OS=$(. /etc/os-release && echo "${ID:-}|${VERSION_ID:-0}|${PRETTY_NAME:-unknown}")
OS_ID=${OS%%|*} OS_VER=${OS#*|} OS_VER=${OS_VER%%|*} OS_NAME=${OS##*|}
if [ "$OS_ID" != debian ] || [ "${OS_VER%%.*}" -lt 13 ] 2>/dev/null; then
    echo "EmailZit needs Debian 13 or newer (found $OS_NAME)." >&2
    exit 1
fi
case "$(uname -m)" in
    x86_64) ARCH=amd64 ;;
    aarch64) ARCH=arm64 ;;
    *) echo "unsupported processor $(uname -m)" >&2; exit 1 ;;
esac
command -v curl >/dev/null || { apt-get -q update && apt-get -yq install curl ca-certificates; }
command -v openssl >/dev/null || { apt-get -q update && apt-get -yq install openssl; }

# The EmailZit release keys (public keys, not secrets): the same list the
# server has built in (internal/update, TrustedKeys).
KEYS="ZMnkL/DV+UsLuIUuqQQmEDrTTwPW7VTP4mpUlt8QsEI=" # public key, not a secret  gitleaks:allow
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
if [ -n "$VERSION" ]; then
    case "$VERSION" in
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) echo "a version looks like 0.16.0, not '$VERSION'" >&2; exit 1 ;;
    esac
    BASE="$SOURCE/download/v$VERSION"
else
    BASE="$SOURCE/latest/download"
fi
# EMAILZIT_SOURCE is the releases ROOT, as the default above shows, and a
# mirror mirrors that layout (download/v<version>/… and latest/download/…).
# It is not a flat directory: changing that silently would send an existing
# mirror looking in the wrong place.

echo "Fetching the signed release manifest …"
curl -fsSL -o "$TMP/manifest.json" "$BASE/manifest.json" || { echo "could not find a release at $BASE" >&2; exit 1; }
curl -fsSL -o "$TMP/manifest.json.sig" "$BASE/manifest.json.sig" || { echo "the release has no signature" >&2; exit 1; }
base64 -d "$TMP/manifest.json.sig" > "$TMP/sig.bin"
OK=0
for k in $KEYS; do
    printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' "$k" > "$TMP/key.pem"
    openssl pkeyutl -verify -pubin -inkey "$TMP/key.pem" -rawin -in "$TMP/manifest.json" -sigfile "$TMP/sig.bin" >/dev/null 2>&1 && OK=1 && break
done
[ $OK = 1 ] || { echo "the release is not signed with an EmailZit release key" >&2; exit 1; }

# What the signed manifest says the package for this processor is.
eval "$(awk -v arch="linux-$ARCH" '
    /^  "version":/ { ver = $2; gsub(/[",]/, "", ver) }
    /^    \{/ { name = kind = format = sum = plat = "" }
    /"name":/ { name = $2; gsub(/[",]/, "", name) }
    /"kind":/ { kind = $2; gsub(/[",]/, "", kind) }
    /"format":/ { format = $2; gsub(/[",]/, "", format) }
    /"platform":/ { plat = $2; gsub(/[",]/, "", plat) }
    /"sha256":/ { sum = $2; gsub(/[",]/, "", sum) }
    /^    \}/ { if (kind == "server" && format == "deb" && plat == arch) { pkg = name; pkgsum = sum } }
    END { printf "REL_VERSION=%s\nDEB=%s\nDEB_SHA=%s\n", ver, pkg, pkgsum }
' "$TMP/manifest.json")"
case "$REL_VERSION" in *[!0-9.]*|"") echo "the release manifest has no valid version" >&2; exit 1 ;; esac
# A mirror may serve one release whatever --version asks for, and an old
# signed manifest stays valid: install only the version that was asked for.
if [ -n "$VERSION" ] && [ "$REL_VERSION" != "$VERSION" ]; then
    echo "the release source offers version $REL_VERSION, not $VERSION" >&2; exit 1
fi
VERSION=$REL_VERSION
case "$DEB" in ""|*/*|*..*) echo "the release has no package for $ARCH" >&2; exit 1 ;; esac
case "$DEB_SHA" in [0-9a-f]*) ;; *) echo "the signed manifest holds no checksum for $DEB" >&2; exit 1 ;; esac
echo "Downloading EmailZit $VERSION ($ARCH) …"
curl -fsSL -o "$TMP/$DEB" "$BASE/$DEB"
echo "$DEB_SHA  $TMP/$DEB" | sha256sum -c - >/dev/null || { echo "the checksum of $DEB does not match the signed release" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
echo "postfix postfix/main_mailer_type select No configuration" | debconf-set-selections
apt-get -q update
apt-get -yq install --no-install-recommends "$TMP/$DEB"
if [ -n "$HOSTNAME_ARG" ]; then
    sh /usr/share/emailzit/setup.sh --from-package --hostname "$HOSTNAME_ARG"
fi
echo
# The same question setup.sh asks, and for the same reason: this script
# has its own copy of the closing lines, so the fix that stopped setup.sh
# saying "finish the setup" on an upgrade did not reach here. Seen again
# on the e1 upgrade to 0.20.0, on a server set up weeks earlier.
EZ_USERS="$(su postgres -c "psql -qtAd emailzit -c 'SELECT count(*) FROM users'" 2>/dev/null || echo 0)"
if [ "${EZ_USERS:-0}" = 0 ]; then
    echo "EmailZit $VERSION is installed. Open https://${HOSTNAME_ARG:-$(hostname -f)}:8444 and finish the setup."
    echo "The setup token is in /var/lib/emailzit/setup-token.txt."
else
    echo "EmailZit $VERSION is installed. Open https://${HOSTNAME_ARG:-$(hostname -f)}:8444 and sign in."
fi
echo "Only private networks may reach port 8444 until you change it under Network and access;"
echo "from elsewhere use an SSH tunnel: ssh -L 8444:127.0.0.1:8444 root@<this server>, then https://127.0.0.1:8444"
