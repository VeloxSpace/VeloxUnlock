#!/usr/bin/env bash
# =============================================================================
# VeloxUnlock Ephemeral Launcher — by VeloxSpace (License: GNU AGPL-3.0)
# https://github.com/VeloxSpace/VeloxUnlock
#
# Downloads the static Go binary AND its .sha256 checksum into a temp directory,
# verifies SHA-256 BEFORE executing, and deletes everything on exit (0% residue).
#
# Optional env vars:
#   VELOXUNLOCK_VERSION=v2.0.2   Pin a specific release tag (default: latest)
#   VELOXUNLOCK_BASE_URL=...     Override download base URL (testing / mirrors)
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

verify_sha256() {
  local bin_file="$1" sum_file="$2" expected actual
  expected="$(awk '{print $1; exit}' "$sum_file" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    echo "[VeloxUnlock] Invalid SHA-256 file contents." >&2
    return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$bin_file" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$bin_file" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
  else
    echo "[VeloxUnlock] Neither sha256sum nor shasum found; aborting without running unverified binary." >&2
    return 1
  fi
  if [[ "$actual" != "$expected" ]]; then
    echo "[VeloxUnlock] SHA-256 mismatch! expected=${expected} actual=${actual}. Aborting." >&2
    return 1
  fi
  return 0
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
BIN_NAME="velox-unlock-${OS}-${ARCH}"
BIN_PATH="${TMP_DIR}/${BIN_NAME}"
SUM_PATH="${TMP_DIR}/${BIN_NAME}.sha256"

if [[ "$OS" == "unsupported" || "$ARCH" == "unsupported" ]]; then
  echo "[VeloxUnlock] Unsupported platform ($(uname -s)/$(uname -m)). Build from source with Go >= 1.24." >&2
  exit 2
fi

if [[ -n "${VELOXUNLOCK_BASE_URL:-}" ]]; then
  BASE_URL="${VELOXUNLOCK_BASE_URL%/}"
elif [[ -n "${VELOXUNLOCK_VERSION:-}" ]]; then
  BASE_URL="https://github.com/${REPO}/releases/download/${VELOXUNLOCK_VERSION}"
else
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
fi

BIN_URL="${BASE_URL}/${BIN_NAME}"
SUM_URL="${BASE_URL}/${BIN_NAME}.sha256"

echo "[VeloxUnlock] Downloading ${BIN_NAME} (${VELOXUNLOCK_VERSION:-latest}) and verifying SHA-256..." >&2
if ! curl -fsSL --connect-timeout 5 --max-time 30 "$BIN_URL" -o "$BIN_PATH"; then
  echo "[VeloxUnlock] Failed to download binary: ${BIN_URL}" >&2
  exit 1
fi
if ! curl -fsSL --connect-timeout 5 --max-time 15 "$SUM_URL" -o "$SUM_PATH"; then
  echo "[VeloxUnlock] Failed to download checksum: ${SUM_URL}" >&2
  exit 1
fi

verify_sha256 "$BIN_PATH" "$SUM_PATH" || exit 1

chmod +x "$BIN_PATH"
"$BIN_PATH" "$@"
