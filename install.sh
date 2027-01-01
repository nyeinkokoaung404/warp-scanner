#!/bin/bash
set -u

REPO="nyeinkokoaung404/warp-scanner"
BINARY="channel404-warp-scanner"

fail() { echo "❌ $*" >&2; exit 1; }
info() { echo "ℹ️ $*"; }

OS=$(uname -s)
[ "$OS" = "Linux" ] || fail "This script only supports Linux/Android platforms."

ARCH=$(uname -m)
case "$ARCH" in
    aarch64|arm64) ARCH="arm64" ;;
    armv7*|armv8*) ARCH="arm" ;;
    x86_64)        ARCH="amd64" ;;
    i386|i686)     ARCH="386" ;;
    *)             fail "Unsupported architecture: ${ARCH}" ;;
esac

TAG=""
if [ -n "${1:-}" ]; then
    case "$1" in
        v*)        TAG="$1"; shift ;;
        [0-9]*)    TAG="v$1"; shift ;;
    esac
fi

ARCHIVE="${BINARY}-linux-${ARCH}.tar.gz"

if [ -n "$TAG" ]; then
    DOWNLOAD_BASE="https://github.com/${REPO}/releases/download/${TAG}"
    info "Installing Channel404 Warp Scanner ${TAG} (${ARCH})..."
else
    TAG=$(curl -fsSL "https://raw.githubusercontent.com/${REPO}/main/VERSION") || fail "Could not fetch the latest version."
    DOWNLOAD_BASE="https://github.com/${REPO}/releases/latest/download"
    info "Installing Channel404 Warp Scanner ${TAG} (${ARCH})..."
fi

if [ -x "./${BINARY}" ] && [ -x "./core/xray" ]; then
    INSTALLED_VERSION=$("./${BINARY}" --version 2>/dev/null || echo "")
    if [ "${INSTALLED_VERSION}" = "${TAG}" ]; then
        info "Scanner ${TAG} is already installed. Running..."
        exec "./${BINARY}" "$@"
    fi
    [ -n "${INSTALLED_VERSION}" ] && info "Installed version: ${INSTALLED_VERSION}"
fi

TMP_ARCHIVE=$(mktemp "./.warp-scanner-download.XXXXXX.tar.gz") || fail "Cannot create a temporary file."
trap 'rm -f "$TMP_ARCHIVE" "$TMP_ARCHIVE.sha256sums"' EXIT

info "Downloading ${ARCHIVE}..."
curl -fL -# -o "$TMP_ARCHIVE" "${DOWNLOAD_BASE}/${ARCHIVE}" || fail "Download failed: ${DOWNLOAD_BASE}/${ARCHIVE} — is the ${TAG} release published yet?"

if curl -fsSL -o "$TMP_ARCHIVE.sha256sums" "${DOWNLOAD_BASE}/SHA256SUMS" 2>/dev/null; then
    EXPECTED=$(awk -v f="$ARCHIVE" '$2 == f { print $1 }' "$TMP_ARCHIVE.sha256sums")
    if [ -n "$EXPECTED" ]; then
        info "Verifying checksum..."
        if command -v sha256sum >/dev/null 2>&1; then
            echo "${EXPECTED}  ${TMP_ARCHIVE}" | sha256sum -c - >/dev/null 2>&1 || fail "Checksum mismatch — the download may be corrupted. Aborting."
        elif command -v shasum >/dev/null 2>&1; then
            echo "${EXPECTED}  ${TMP_ARCHIVE}" | shasum -a 256 -c - >/dev/null 2>&1 || fail "Checksum mismatch — the download may be corrupted. Aborting."
        else
            info "No sha256 tool found, skipping checksum verification."
        fi
        info "Checksum OK."
    else
        case "$TAG" in
            *-dev*) fail "No checksum entry for ${ARCHIVE} in the ${TAG} SHA256SUMS." ;;
            *) info "No checksum entry for ${ARCHIVE}, skipping verification." ;;
        esac
    fi
else
    case "$TAG" in
        *-dev*) fail "Could not download SHA256SUMS for ${TAG}." ;;
        *) info "No SHA256SUMS in this release, skipping verification." ;;
    esac
fi

tar xzf "$TMP_ARCHIVE" || fail "Could not extract ${ARCHIVE}."
chmod +x "./${BINARY}" ./core/xray 2>/dev/null || true
rm -f "$TMP_ARCHIVE" "$TMP_ARCHIVE.sha256sums"
trap - EXIT

info "Running Channel404 Warp Scanner ${TAG}..."
exec "./${BINARY}" "$@"
