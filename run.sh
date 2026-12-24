#!/usr/bin/env bash
# =============================================================================
# VeloxUnlock Ephemeral Launcher — by VeloxSpace (License: GNU AGPL-3.0)
# https://github.com/VeloxSpace/VeloxUnlock
#
# Runs the latest Go binary (with Chrome uTLS fingerprint) inside a temporary
# directory and DELETES EVERYTHING automatically on exit (0% residue, zero install).
# =============================================================================

set -euo pipefail

REPO="VeloxSpace/VeloxUnlock"
TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t 'velox')"

cleanup() {
  rm -rf "$TMP_DIR" 2>/dev/null || true
}
trap cleanup EXIT INT TERM HUP

detect_os() {
  case "$(uname -s)" in
    Linux*)   echo "linux" ;;
    Darwin*)  echo "darwin" ;;
    *)        echo "unsupported" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)   echo "amd64" ;;
    aarch64|arm64)  echo "arm64" ;;
    *)              echo "unsupported" ;;
  esac
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
BIN_NAME="velox-unlock-${OS}-${ARCH}"
BIN_PATH="${TMP_DIR}/velox-unlock"

if [[ "$OS" == "unsupported" || "$ARCH" == "unsupported" ]]; then
  echo "[VeloxUnlock] Unsupported platform ($(uname -s)/$(uname -m)). Build from source with Go >= 1.24." >&2
  exit 2
fi

URL="https://github.com/${REPO}/releases/latest/download/${BIN_NAME}"
if ! curl -fsSL --connect-timeout 5 --max-time 30 "$URL" -o "$BIN_PATH"; then
  echo "[VeloxUnlock] Failed to download ${URL}." >&2
  echo "[VeloxUnlock] Push a git tag (e.g. git tag v2.0.0 && git push --tags) to publish release binaries." >&2
  exit 1
fi

chmod +x "$BIN_PATH"
"$BIN_PATH" "$@"
