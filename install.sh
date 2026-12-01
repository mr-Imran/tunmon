#!/bin/sh
# tunmon installer.
#
#   curl -fsSL https://github.com/OWNER/tunmon/releases/latest/download/install.sh | sh
#
# Downloads the right build for this machine, checks it, and runs
# `tunmon setup`, which installs for the current user only: no sudo, and
# nothing else to install. Remove it later with `tunmon uninstall`.
#
# Environment overrides:
#   TUNMON_REPO     GitHub repository to download from (owner/name)
#   TUNMON_VERSION  release tag to install, e.g. v0.1.0 (default: latest)
#   TUNMON_ARCHIVE  install from a local .tar.gz instead of downloading
#   TUNMON_NO_OPEN  set to 1 to skip opening the window afterwards
set -eu

REPO="${TUNMON_REPO:-OWNER/tunmon}"
VERSION="${TUNMON_VERSION:-latest}"

say() { printf '%s\n' "$*"; }
die() { printf 'tunmon install: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "this build is for Linux. macOS and Windows are not supported yet."
[ "$(id -u)" != "0" ] || die "run this as your normal user, without sudo. tunmon installs into your home folder."

case "$(uname -m)" in
  x86_64 | amd64) ARCH=x86_64 ;;
  aarch64 | arm64) ARCH=aarch64 ;;
  *) die "no build for $(uname -m) yet (x86_64 and aarch64 are available)." ;;
esac
ASSET="tunmon-${ARCH}-linux.tar.gz"

if [ "$VERSION" = "latest" ]; then
  BASE="https://github.com/${REPO}/releases/latest/download"
else
  BASE="https://github.com/${REPO}/releases/download/${VERSION}"
fi

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    die "needs curl or wget to download."
  fi
}

TMP="$(mktemp -d 2>/dev/null || mktemp -d -t tunmon)"
trap 'rm -rf "$TMP"' EXIT INT TERM

if [ -n "${TUNMON_ARCHIVE:-}" ]; then
  cp "$TUNMON_ARCHIVE" "$TMP/$ASSET"
else
  say "Downloading tunmon for ${ARCH} Linux..."
  fetch "$BASE/$ASSET" "$TMP/$ASSET" || die "download failed: $BASE/$ASSET"
  if fetch "$BASE/$ASSET.sha256" "$TMP/$ASSET.sha256" 2>/dev/null; then
    want="$(cut -d' ' -f1 < "$TMP/$ASSET.sha256")"
    if command -v sha256sum >/dev/null 2>&1; then
      got="$(sha256sum "$TMP/$ASSET" | cut -d' ' -f1)"
    elif command -v shasum >/dev/null 2>&1; then
      got="$(shasum -a 256 "$TMP/$ASSET" | cut -d' ' -f1)"
    else
      got="$want"
    fi
    [ "$got" = "$want" ] || die "checksum mismatch; the download is damaged. Try again."
  fi
fi

tar -xzf "$TMP/$ASSET" -C "$TMP" || die "could not unpack $ASSET"
[ -x "$TMP/tunmon" ] || die "the archive does not contain tunmon"

if [ "${TUNMON_NO_OPEN:-0}" = "1" ]; then
  "$TMP/tunmon" setup --no-open
else
  "$TMP/tunmon" setup
fi
