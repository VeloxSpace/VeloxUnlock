#!/usr/bin/env bash
# shellcheck disable=SC2329
# =============================================================================
# VeloxUnlock v2.0.7 — Emergency Bash + curl Fallback by VeloxSpace
# Repository: https://github.com/VeloxSpace/VeloxUnlock
# License: GNU AGPL-3.0 (c) 2026 VeloxSpace
# NOTE: This script is a lightweight fallback ONLY. The Go binary (run.sh)
#       is the canonical implementation (uTLS Chrome131, exact API parsers, JSON v1).
# =============================================================================

set -u
VERSION="2.0.7"
OWNER="VeloxSpace"
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"
IOS_UA="ChatGPT/1.2025.120 (iOS 18.4; iPhone16,2; build 100420)"

PRESET="all"
PROXY=""
AUTO_WARP=0
COMPARE=0
SOCKS_LOCAL_DNS=0
IP_MODE="auto"
SOURCE_IP=""
TIMEOUT=7
WATCHDOG=""
WATCHDOG_SET=0
CONCURRENCY=10
FORMAT="table"
SAVE_FILE=""
NO_COLOR=0
VERBOSE=0

TMP_DIR=""
CHILD_PIDS=()
WATCHDOG_PID=""

cleanup() {
  local rc=$?
  trap - EXIT INT TERM HUP
  [[ -n "${WATCHDOG_PID:-}" ]] && kill -9 "$WATCHDOG_PID" 2>/dev/null || true
  for pid in "${CHILD_PIDS[@]:-}"; do
    [[ -n "$pid" ]] && kill -TERM "$pid" 2>/dev/null || true
  done
  sleep 0.05 2>/dev/null || true
  for pid in "${CHILD_PIDS[@]:-}"; do
    [[ -n "$pid" ]] && kill -9 "$pid" 2>/dev/null || true
  done
  [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]] && rm -rf "$TMP_DIR" 2>/dev/null || true
  exit "$rc"
}
trap cleanup EXIT INT TERM HUP

usage() {
  cat <<EOF
VeloxUnlock v${VERSION} — by ${OWNER} (https://github.com/VeloxSpace/VeloxUnlock)
Zero-dependency Bash + curl | 0% residual CPU | SOCKS5h & WARP | API-level checks

Usage:
  bash velox-unlock.sh [options]

Core Options:
  -p, --preset <name>     all | quick | ai | media | global | asia | jp | tw | hk | kr | ip
  -x, --proxy, --socks5   Proxy URL (socks5://, socks5h://, http://, https://)
                          socks5:// automatically enforces --socks5-hostname (remote DNS)
      --warp              Auto-discover local WARP / SOCKS5 ports (40000/10808/10809/7890/1080/2080)
      --compare           Side-by-side Direct vs Proxy/WARP diff with fake-proxy alert
      --probe-only        Fast egress IP / WARP check only
      --socks-local-dns   Force local DNS resolution on SOCKS5 (disabled by default)

Network & Exit Guarantees:
  -m, -M <4|6|auto>       IP version (default: auto)
  -I <ip|iface>           Bind source IP or network interface
  -t, --timeout <sec>     Per-request hard timeout in seconds (default: 7)
      --watchdog <sec>    Global hard watchdog timeout (default: 90 all / 120 compare / 45 others)
  -c, --concurrency <n>   Max concurrent probes (default: 10)

Output:
      --json | --md       Structured JSON or Markdown report
      --save <file>       Save output to file
      --verbose           Print evidence chain per probe
      --no-color          Disable ANSI colors
  -v, --version           Show version and exit
  -h, --help              Show help and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    -v|--version) echo "VeloxUnlock v${VERSION} by ${OWNER}"; exit 0 ;;
    -p|--preset|-region|--region) PRESET="${2:-all}"; shift 2 ;;
    -x|--proxy|--socks5|-socks-proxy|-http-proxy) PROXY="${2:-}"; shift 2 ;;
    --warp) AUTO_WARP=1; shift ;;
    --compare) COMPARE=1; shift ;;
    --probe-only) PRESET="ip"; shift ;;
    --socks-local-dns) SOCKS_LOCAL_DNS=1; shift ;;
    -m|-M|--ip-version) IP_MODE="${2:-auto}"; shift 2 ;;
    -I|--source-ip) SOURCE_IP="${2:-}"; shift 2 ;;
    -t|--timeout) TIMEOUT="${2:-7}"; shift 2 ;;
    --watchdog) WATCHDOG="${2:-45}"; WATCHDOG_SET=1; shift 2 ;;
    -c|--concurrency) CONCURRENCY="${2:-10}"; shift 2 ;;
    --json) FORMAT="json"; shift ;;
    --md|--markdown) FORMAT="md"; shift ;;
    --save) SAVE_FILE="${2:-}"; shift 2 ;;
    --verbose) VERBOSE=1; shift ;;
    --no-color) NO_COLOR=1; shift ;;
    *) echo "Unknown option: $1 (use --help)" >&2; exit 2 ;;
  esac
done

# Validate preset tokens exactly (no substring matching); invalid exits 2.
_preset_lc="$(echo "$PRESET" | tr '[:upper:]' '[:lower:]')"
IFS=',' read -ra _preset_tokens <<< "$_preset_lc"
for _tok in "${_preset_tokens[@]}"; do
  _tok="$(echo "$_tok" | tr -d '[:space:]')"
  case "$_tok" in
    all|quick|ai|media|global|globe|0|asia|apac|jp|tw|hk|kr|ip) ;;
    *) echo "Preset error: invalid preset \"${_tok}\" (valid values: all, quick, ai, media, global, globe, 0, asia, apac, jp, tw, hk, kr, ip)" >&2; exit 2 ;;
  esac
done
# Default watchdog scales with preset size (explicit --watchdog wins).
if [[ "$WATCHDOG_SET" -eq 0 ]]; then
  if [[ "$COMPARE" -eq 1 ]]; then WATCHDOG=120
  elif [[ ",${_preset_lc}," == *",all,"* || ",${_preset_lc}," == *",media,"* ]]; then WATCHDOG=90
  elif [[ ",${_preset_lc}," == *",ai,"* && ( ",${_preset_lc}," == *",global,"* || ",${_preset_lc}," == *",asia,"* ) ]]; then WATCHDOG=90
  else WATCHDOG=45; fi
fi

command -v curl >/dev/null 2>&1 || { echo "Error: curl is required" >&2; exit 2; }
TMP_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t 'velox')"

if [[ "$NO_COLOR" -eq 0 && -t 1 && "$FORMAT" == "table" ]]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
  C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'; C_RED=$'\033[31m'
  C_MAGENTA=$'\033[35m'; C_CYAN=$'\033[36m'; C_GRAY=$'\033[90m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_GREEN=""; C_YELLOW=""
  C_RED=""; C_MAGENTA=""; C_CYAN=""; C_GRAY=""
fi

SELF_PID=$$
(
  sleep "$WATCHDOG" 2>/dev/null || exit 0
  if kill -0 "$SELF_PID" 2>/dev/null; then
    echo "[VeloxUnlock] Global watchdog expired (${WATCHDOG}s); cleaning up and exiting." >&2
    kill -TERM "$SELF_PID" 2>/dev/null || true
    sleep 1
    kill -9 "$SELF_PID" 2>/dev/null || true
  fi
) &
WATCHDOG_PID=$!

build_proxy_args() {
  local p="$1"
  CURL_PROXY_ARGS=()
  [[ -z "$p" ]] && return 0
  [[ "$p" != *"://"* ]] && p="socks5h://${p}"
  [[ "$p" == socks5://* && "$SOCKS_LOCAL_DNS" -eq 0 ]] && p="socks5h://${p#socks5://}"
  if [[ "$p" == socks5h://* ]]; then
    CURL_PROXY_ARGS=(--socks5-hostname "${p#socks5h://}")
  elif [[ "$p" == socks5://* ]]; then
    CURL_PROXY_ARGS=(--socks5 "${p#socks5://}")
  else
    CURL_PROXY_ARGS=(-x "$p")
  fi
}

fetch() {
  local url="$1" body_file="$2" hdr_file="$3"
  shift 3
  local args=(
    -sS -L --max-redirs 5 --compressed
    --connect-timeout 4 --max-time "$TIMEOUT" --max-filesize 524288
    -A "$UA" -H "Accept-Language: en-US,en;q=0.9"
    -D "$hdr_file" -o "$body_file"
    -w "%{http_code}|%{url_effective}|%{time_total}"
  )
  [[ "$IP_MODE" == "4" ]] && args+=(-4)
  [[ "$IP_MODE" == "6" ]] && args+=(-6)
  [[ -n "$SOURCE_IP" ]] && args+=(--interface "$SOURCE_IP")
  [[ ${#CURL_PROXY_ARGS[@]} -gt 0 ]] && args+=("${CURL_PROXY_ARGS[@]}")
  args+=("$@" "$url")
  curl "${args[@]}" 2>/dev/null || echo "000|$url|0"
}

time_to_ms() { awk -v t="${1:-0}" 'BEGIN { printf "%d", t * 1000 }'; }

detect_cf() {
  local code="$1" hdr="$2" body="$3"
  if grep -qiE '^cf-mitigated:.*challenge' "$hdr" 2>/dev/null; then echo "cf-mitigated:challenge"; return 0; fi
  if grep -qiE 'Just a moment\.\.\.|_cf_chl_opt|challenge-platform/h/|cf-turnstile|Enable JavaScript and cookies' "$body" 2>/dev/null; then
    echo "CF Turnstile / JS Challenge"; return 0
  fi
  if grep -qiE 'Attention Required! \| Cloudflare|Sorry, you have been blocked' "$body" 2>/dev/null; then
    echo "CF WAF Block"; return 0
  fi
  if grep -qi '^server:.*cloudflare' "$hdr" 2>/dev/null && [[ "$code" == "403" || "$code" == "503" || "$code" == "429" ]]; then
    echo "CF ${code}"; return 0
  fi
  echo ""
}

write_res() {
  local out="$1"; shift
  printf '%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$@" > "$out"
}

discover_warp() {
  for port in 40000 10808 10809 7890 1080 2080; do
    local body="$TMP_DIR/wp_${port}"
    if curl -sS --max-time 2 --connect-timeout 1 --socks5-hostname "127.0.0.1:${port}" \
      "https://www.cloudflare.com/cdn-cgi/trace" -o "$body" 2>/dev/null; then
      grep -q '^ip=' "$body" 2>/dev/null && { echo "socks5h://127.0.0.1:${port}"; return 0; }
    fi
  done
  return 1
}

# ---------------- API-Level Probes ----------------

probe_chatgpt() {
  local out="$1" d="$TMP_DIR/cg_$$"; mkdir -p "$d"
  local w_m i_m a_m
  fetch "https://chatgpt.com/cdn-cgi/trace" "$d/tb" "$d/th" >/dev/null
  w_m=$(fetch "https://chatgpt.com/" "$d/wb" "$d/wh")
  i_m=$(fetch "https://ios.chat.openai.com/public-api/mobile/server_status/v1" "$d/ib" "$d/ih" -A "$IOS_UA" -H "Accept: application/json")
  a_m=$(fetch "https://api.openai.com/v1/models" "$d/ab" "$d/ah" -H "Accept: application/json")
  local loc warp wc ic ac lat cf w_s="err" i_s="err" a_s="err"
  loc=$(awk -F= '/^loc=/{print $2; exit}' "$d/tb" 2>/dev/null | tr -d '\r')
  warp=$(awk -F= '/^warp=/{print $2; exit}' "$d/tb" 2>/dev/null | tr -d '\r')
  wc="${w_m%%|*}"; ic="${i_m%%|*}"; ac="${a_m%%|*}"; lat=$(time_to_ms "${w_m##*|}")
  cf=$(detect_cf "$wc" "$d/wh" "$d/wb")
  if [[ -n "$cf" ]]; then w_s="challenge"
  elif grep -qiE 'unsupported_country|not available in your country' "$d/wb" 2>/dev/null; then w_s="region"
  elif [[ "$wc" =~ ^[23] ]]; then w_s="ok"
  elif [[ "$wc" == "403" || "$wc" == "429" ]]; then w_s="blocked"; fi
  if grep -qiE 'unsupported_country|not available' "$d/ib" 2>/dev/null; then i_s="region"
  elif grep -qiE 'vpn|disallowed|Request is not allowed' "$d/ib" 2>/dev/null || [[ "$ic" == "403" ]]; then i_s="blocked"
  elif [[ "$ic" =~ ^2 ]]; then i_s="ok"; fi
  if grep -qiE 'unsupported_country_code|country.*not supported' "$d/ab" 2>/dev/null; then a_s="region"
  elif [[ "$ac" == "401" ]] || grep -qiE 'invalid_api_key|missing_authorization' "$d/ab" 2>/dev/null; then a_s="ok"
  elif [[ "$ac" == "403" ]]; then a_s="blocked"; fi
  local ok=()
  [[ "$w_s" == "ok" ]] && ok+=("Web")
  [[ "$i_s" == "ok" ]] && ok+=("App")
  [[ "$a_s" == "ok" ]] && ok+=("API")
  local ev="trace=${loc:-?}(warp=${warp:-off}); web=${wc}; ios=${ic}; api=${ac}"
  if [[ ${#ok[@]} -eq 3 ]]; then write_res "$out" ai chatgpt "ChatGPT (Web+App+API)" UNLOCKED "${loc:-}" high "$lat" "Web + App + API" "$ev"
  elif [[ ${#ok[@]} -gt 0 ]]; then write_res "$out" ai chatgpt "ChatGPT (Web+App+API)" PARTIAL "${loc:-}" high "$lat" "$(IFS=+; echo "${ok[*]}") only" "$ev"
  elif [[ "$w_s" == "region" || "$i_s" == "region" || "$a_s" == "region" ]]; then write_res "$out" ai chatgpt "ChatGPT (Web+App+API)" REGION_BLOCK "${loc:-}" high "$lat" "Unsupported region" "$ev"
  elif [[ "$w_s" == "challenge" ]]; then write_res "$out" ai chatgpt "ChatGPT (Web+App+API)" CHALLENGE "${loc:-}" high "$lat" "CF challenge / Turnstile" "$ev"
  elif [[ "$w_s" == "blocked" || "$i_s" == "blocked" || "$a_s" == "blocked" ]]; then write_res "$out" ai chatgpt "ChatGPT (Web+App+API)" IP_BLOCKED "${loc:-}" medium "$lat" "VPN / IP blocked" "$ev"
  else write_res "$out" ai chatgpt "ChatGPT (Web+App+API)" ERROR "${loc:-}" low "$lat" "Probe failed" "$ev"; fi
  rm -rf "$d"
}

probe_claude() {
  local out="$1" d="$TMP_DIR/cl_$$"; mkdir -p "$d"
  local w_m a_m
  fetch "https://claude.ai/cdn-cgi/trace" "$d/tb" "$d/th" >/dev/null
  w_m=$(fetch "https://claude.ai/login" "$d/wb" "$d/wh")
  a_m=$(fetch "https://api.anthropic.com/v1/messages" "$d/ab" "$d/ah" -X POST -H "Content-Type: application/json" -H "anthropic-version: 2023-06-01" -d '{}')
  local loc wc ac lat cf w_s="err" a_s="err"
  loc=$(awk -F= '/^loc=/{print $2; exit}' "$d/tb" 2>/dev/null | tr -d '\r')
  wc="${w_m%%|*}"; ac="${a_m%%|*}"; lat=$(time_to_ms "${w_m##*|}")
  cf=$(detect_cf "$wc" "$d/wh" "$d/wb")
  if grep -qiE 'app-unavailable-in-region|unavailable in your region' "$d/wb" 2>/dev/null; then w_s="region"
  elif [[ -n "$cf" ]]; then w_s="challenge"
  elif [[ "$wc" == "403" ]]; then w_s="blocked"
  elif [[ "$wc" =~ ^[23] ]]; then w_s="ok"; fi
  if [[ "$ac" == "403" ]] && grep -qiE 'region|not available|country' "$d/ab" 2>/dev/null; then a_s="region"
  elif [[ "$ac" == "401" ]] || grep -qiE 'authentication_error|x-api-key' "$d/ab" 2>/dev/null; then a_s="ok"
  elif [[ "$ac" == "403" ]]; then a_s="blocked"; fi
  local ev="trace=${loc:-?}; web=${wc}; api=${ac}"
  if [[ "$w_s" == "ok" && "$a_s" == "ok" ]]; then write_res "$out" ai claude "Claude (Web+API)" UNLOCKED "${loc:-}" high "$lat" "Web + API" "$ev"
  elif [[ "$w_s" == "ok" ]]; then write_res "$out" ai claude "Claude (Web+API)" PARTIAL "${loc:-}" high "$lat" "Web only (API:${a_s})" "$ev"
  elif [[ "$a_s" == "ok" ]]; then write_res "$out" ai claude "Claude (Web+API)" PARTIAL "${loc:-}" high "$lat" "API only (Web:${w_s})" "$ev"
  elif [[ "$w_s" == "region" || "$a_s" == "region" ]]; then write_res "$out" ai claude "Claude (Web+API)" REGION_BLOCK "${loc:-}" high "$lat" "Unsupported region" "$ev"
  elif [[ "$w_s" == "challenge" ]]; then write_res "$out" ai claude "Claude (Web+API)" CHALLENGE "${loc:-}" high "$lat" "CF challenge / Turnstile" "$ev"
  elif [[ "$w_s" == "blocked" || "$a_s" == "blocked" ]]; then write_res "$out" ai claude "Claude (Web+API)" IP_BLOCKED "${loc:-}" high "$lat" "Anthropic WAF / 403" "$ev"
  else write_res "$out" ai claude "Claude (Web+API)" ERROR "${loc:-}" low "$lat" "Probe failed" "$ev"; fi
  rm -rf "$d"
}

probe_gemini() {
  local out="$1" d="$TMP_DIR/gm_$$"; mkdir -p "$d"
  local w_m a_m wc eff lat a3
  w_m=$(fetch "https://gemini.google.com/?hl=en" "$d/wb" "$d/wh")
  a_m=$(fetch "https://generativelanguage.googleapis.com/v1beta/models" "$d/ab" "$d/ah" -H "Accept: application/json")
  wc="${w_m%%|*}"; eff=$(echo "$w_m" | cut -d'|' -f2); lat=$(time_to_ms "${w_m##*|}")
  a3=$(grep -oE ',2,1,200,"[A-Z]{3}"' "$d/wb" 2>/dev/null | head -n1 | grep -oE '[A-Z]{3}' || true)
  if echo "$eff" | grep -qi 'sorry/index'; then write_res "$out" ai gemini "Google Gemini" CHALLENGE "${a3:-}" high "$lat" "Google captcha" "web=${wc}"
  elif echo "$eff" | grep -qi 'google\.com\.hk'; then write_res "$out" ai gemini "Google Gemini" REGION_BLOCK "HK" high "$lat" "Redirected to HK" "web=${wc}"
  elif grep -qi 'User location is not supported' "$d/ab" 2>/dev/null; then
    if [[ "$wc" =~ ^[23] ]]; then
      write_res "$out" ai gemini "Google Gemini" PARTIAL "${a3:-}" high "$lat" "Web only (API blocked)" "reg=${a3}"
    else
      write_res "$out" ai gemini "Google Gemini" REGION_BLOCK "${a3:-}" high "$lat" "API geo-blocked" "reg=${a3}"
    fi
  elif [[ "$a3" == "CHN" || "$a3" == "HKG" || "$a3" == "RUS" || "$a3" == "MAC" ]]; then
    write_res "$out" ai gemini "Google Gemini" REGION_BLOCK "$a3" high "$lat" "Unsupported (${a3})" "reg=${a3}"
  elif [[ "$wc" =~ ^[23] ]]; then
    write_res "$out" ai gemini "Google Gemini" UNLOCKED "${a3:-}" high "$lat" "Web + API" "reg=${a3}"
  else
    write_res "$out" ai gemini "Google Gemini" ERROR "${a3:-}" low "$lat" "HTTP ${wc}" "web=${wc}"
  fi
  rm -rf "$d"
}

probe_copilot() {
  local out="$1" d="$TMP_DIR/cp_$$"; mkdir -p "$d"
  local meta code lat reg
  meta=$(curl -sS --connect-timeout 4 --max-time "$TIMEOUT" -A "$UA" -D "$d/h" -o "$d/b" -w "%{http_code}|%{time_total}" ${CURL_PROXY_ARGS[@]+"${CURL_PROXY_ARGS[@]}"} "https://copilot.microsoft.com/c/api/user?api-version=2" 2>/dev/null || echo "000|0")
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  if [[ "$code" == "302" ]] && grep -qi '^location:[[:space:]]*/[[:space:]]*$' "$d/h" 2>/dev/null; then
    write_res "$out" ai copilot "Microsoft Copilot" IP_BLOCKED "" high "$lat" "Redirected to / (blocked)" "http=302"
  elif [[ "$code" == "403" ]]; then
    write_res "$out" ai copilot "Microsoft Copilot" REGION_BLOCK "" high "$lat" "Unsupported (403)" "http=403"
  elif [[ "$code" == "200" ]]; then
    reg=$(grep -oiE '"regionCode":"[A-Za-z]{2}"' "$d/b" 2>/dev/null | head -n1 | grep -oiE '[A-Za-z]{2}$' | tr '[:lower:]' '[:upper:]' || true)
    write_res "$out" ai copilot "Microsoft Copilot" UNLOCKED "${reg:-}" high "$lat" "API unlocked" "regionCode=${reg}"
  else
    write_res "$out" ai copilot "Microsoft Copilot" ERROR "" low "$lat" "HTTP ${code}" "http=${code}"
  fi
  rm -rf "$d"
}

probe_netflix() {
  local out="$1" d="$TMP_DIR/nf_$$"; mkdir -p "$d"
  local ma mb mo ca cb co ua ub uo lat reg
  ma=$(fetch "https://www.netflix.com/title/70143836" "$d/a" "$d/ah")
  mb=$(fetch "https://www.netflix.com/title/81280792" "$d/b" "$d/bh")
  mo=$(fetch "https://www.netflix.com/title/80018499" "$d/o" "$d/oh")
  ca="${ma%%|*}"; cb="${mb%%|*}"; co="${mo%%|*}"; lat=$(time_to_ms "${ma##*|}")
  ua=$(echo "$ma" | cut -d'|' -f2); ub=$(echo "$mb" | cut -d'|' -f2); uo=$(echo "$mo" | cut -d'|' -f2)
  reg=$(echo "$ua $ub $uo" | grep -oiE 'netflix\.com/[a-z]{2}(-[a-z]{2})?/title/' | head -n1 | sed -E 's|.*netflix\.com/([a-z]{2}).*|\1|' | tr '[:lower:]' '[:upper:]' || true)
  local ao=0 bo=0 oo=0
  [[ "$ca" == "200" ]] && ! grep -qiE 'Oh no!|page cannot be found' "$d/a" && ao=1
  [[ "$cb" == "200" ]] && ! grep -qiE 'Oh no!|page cannot be found' "$d/b" && bo=1
  [[ "$co" == "200" ]] && ! grep -qiE 'Oh no!|page cannot be found' "$d/o" && oo=1
  local ev="70143836=${ca}; 81280792=${cb}; 80018499=${co}"
  if [[ "$ao" -eq 1 && "$bo" -eq 1 ]]; then write_res "$out" global netflix "Netflix" UNLOCKED "${reg:-US}" high "$lat" "Full catalog (dual-ID)" "$ev"
  elif [[ "$ao" -eq 1 || "$bo" -eq 1 ]]; then write_res "$out" global netflix "Netflix" UNLOCKED "${reg:-US}" medium "$lat" "Full catalog (1/2 IDs)" "$ev"
  elif [[ "$oo" -eq 1 ]]; then write_res "$out" global netflix "Netflix" PARTIAL "${reg:-}" high "$lat" "Originals only" "$ev"
  elif [[ "$ca" == "403" || "$cb" == "403" ]]; then write_res "$out" global netflix "Netflix" IP_BLOCKED "" high "$lat" "IP blocked (403)" "$ev"
  else write_res "$out" global netflix "Netflix" REGION_BLOCK "" medium "$lat" "Unavailable in region" "$ev"; fi
  rm -rf "$d"
}

probe_disney() {
  local out="$1" d="$TMP_DIR/dp_$$"; mkdir -p "$d"
  local meta code lat cc
  meta=$(fetch "https://disney.api.edge.bamgrid.com/devices" "$d/b" "$d/h" -X POST \
    -H "Authorization: Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84" \
    -H "Content-Type: application/json; charset=UTF-8" \
    -d '{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}')
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  cc=$(grep -oiE '"countryCode":"[A-Z]{2}"' "$d/b" 2>/dev/null | head -n1 | grep -oiE '[A-Z]{2}$' || true)
  if [[ "$code" == "200" ]] && grep -q '"inSupportedLocation":true' "$d/b" 2>/dev/null; then
    write_res "$out" global disneyplus "Disney+" UNLOCKED "${cc:-}" high "$lat" "BAMTECH API unlocked" "cc=${cc}"
  elif [[ "$code" == "200" ]] && grep -q '"inSupportedLocation":false' "$d/b" 2>/dev/null; then
    write_res "$out" global disneyplus "Disney+" REGION_BLOCK "${cc:-}" high "$lat" "Unsupported region" "cc=${cc}"
  elif [[ "$code" == "403" ]]; then
    write_res "$out" global disneyplus "Disney+" IP_BLOCKED "" high "$lat" "VPN/proxy detected" "bamgrid=403"
  else
    write_res "$out" global disneyplus "Disney+" ERROR "" low "$lat" "HTTP ${code}" "bamgrid=${code}"
  fi
  rm -rf "$d"
}

probe_youtube() {
  local out="$1" d="$TMP_DIR/yt_$$"; mkdir -p "$d"
  local meta code lat gl
  meta=$(fetch "https://www.youtube.com/premium" "$d/b" "$d/h" -H "Cookie: CONSENT=YES+1")
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  gl=$(grep -oiE '"INNERTUBE_CONTEXT_GL":"[A-Z]{2}"' "$d/b" 2>/dev/null | head -n1 | grep -oiE '[A-Z]{2}$' || true)
  if [[ "$gl" == "CN" ]]; then write_res "$out" global youtube-premium "YouTube Premium" REGION_BLOCK "CN" high "$lat" "Routed to CN (geo-shifted!)" "GL=CN"
  elif grep -qiE 'Premium is not available in your country' "$d/b" 2>/dev/null; then write_res "$out" global youtube-premium "YouTube Premium" REGION_BLOCK "${gl:-}" high "$lat" "Premium unavailable" "GL=${gl}"
  elif [[ "$code" == "200" ]]; then write_res "$out" global youtube-premium "YouTube Premium" UNLOCKED "${gl:-}" high "$lat" "Premium eligible" "GL=${gl}"
  else write_res "$out" global youtube-premium "YouTube Premium" ERROR "${gl:-}" low "$lat" "HTTP ${code}" "http=${code}"; fi
  rm -rf "$d"
}

probe_spotify() {
  local out="$1" d="$TMP_DIR/sp_$$"; mkdir -p "$d"
  local rand_id meta code lat cc
  rand_id="vx_$(date +%s%N 2>/dev/null || echo $$)"
  meta=$(fetch "https://spclient.wg.spotify.com/signup/public/v1/account" "$d/b" "$d/h" -X POST \
    -H "Content-Type: application/x-www-form-urlencoded" -H "Accept: application/json" \
    -H "Origin: https://www.spotify.com" -H "Referer: https://www.spotify.com/" \
    -d "birth_day=15&birth_month=06&birth_year=1998&collect_personal_info=undefined&creation_flow=&creation_point=https%3A%2F%2Fwww.spotify.com%2F&displayname=${rand_id}&gender=neutral&iagree=1&key=a1e486e2729f46d6bb368d6b2bcda326&platform=www&referrer=&send-email=0&thirdpartyemail=0&identifier_token=${rand_id}${rand_id}")
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  cc=$(grep -oiE '"country" *: *"[A-Z]{2}"' "$d/b" 2>/dev/null | head -n1 | grep -oiE '[A-Z]{2}$' || true)
  # launched flag is authoritative; absent is not false. A bare 320 for a
  # launched market is validation rejection (ERROR), never REGION.
  if [[ "$code" == "403" ]]; then write_res "$out" global spotify "Spotify" IP_BLOCKED "" high "$lat" "IP blocked (403)" "http=403"
  elif [[ "$code" == "429" ]]; then write_res "$out" global spotify "Spotify" CHALLENGE "" medium "$lat" "Rate limited (429)" "http=429"
  elif grep -qE '"is_country_launched" *: *true' "$d/b" 2>/dev/null && [[ -n "$cc" ]]; then
    write_res "$out" global spotify "Spotify" UNLOCKED "$cc" high "$lat" "Signup API unlocked" "launched=true; cc=${cc}"
  elif grep -qE '"is_country_launched" *: *false' "$d/b" 2>/dev/null; then
    write_res "$out" global spotify "Spotify" REGION_BLOCK "${cc:-}" high "$lat" "Country not launched" "launched=false; cc=${cc}"
  elif grep -qE '"status" *: *311' "$d/b" 2>/dev/null && [[ -n "$cc" ]]; then
    write_res "$out" global spotify "Spotify" UNLOCKED "$cc" medium "$lat" "Signup API unlocked (311)" "status=311; cc=${cc}"
  elif grep -qE '"status" *: *320' "$d/b" 2>/dev/null; then
    case "$cc" in
      AF|CN|CU|IR|KP|MM|RU|SY) write_res "$out" global spotify "Spotify" REGION_BLOCK "$cc" high "$lat" "Unsupported region (320)" "status=320; cc=${cc}" ;;
      *) write_res "$out" global spotify "Spotify" ERROR "${cc:-}" low "$lat" "Signup validation rejected probe (320)" "status=320; cc=${cc}" ;;
    esac
  else write_res "$out" global spotify "Spotify" ERROR "${cc:-}" low "$lat" "HTTP ${code}" "http=${code}"; fi
  rm -rf "$d"
}

probe_dazn() {
  local out="$1" d="$TMP_DIR/dz_$$"; mkdir -p "$d"
  local meta code lat cc
  meta=$(fetch "https://startup.core.indazn.com/misl/v5/Startup" "$d/b" "$d/h" -X POST \
    -H "Content-Type: application/json" \
    -d '{"LandingPageKey":"generic","Languages":"en-US,en","Platform":"web","PlatformAttributes":{},"Manufacturer":"","PromoCode":"","Version":"2"}')
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  cc=$(grep -oiE '"geolocatedCountry":"[A-Za-z]{2}"' "$d/b" 2>/dev/null | head -n1 | grep -oiE '[A-Za-z]{2}$' | tr '[:lower:]' '[:upper:]' || true)
  if [[ "$code" == "403" ]]; then write_res "$out" global dazn "DAZN" IP_BLOCKED "" high "$lat" "IP blocked (403)" "http=403"
  elif grep -q '"isAllowed":true' "$d/b" 2>/dev/null; then write_res "$out" global dazn "DAZN" UNLOCKED "${cc:-}" high "$lat" "Startup API unlocked" "cc=${cc}"
  elif grep -q '"isAllowed":false' "$d/b" 2>/dev/null; then write_res "$out" global dazn "DAZN" REGION_BLOCK "${cc:-}" high "$lat" "Unsupported region" "cc=${cc}"
  else write_res "$out" global dazn "DAZN" ERROR "" low "$lat" "HTTP ${code}" "http=${code}"; fi
  rm -rf "$d"
}

probe_crunchyroll() {
  local out="$1" d="$TMP_DIR/cr_$$"; mkdir -p "$d"
  local meta code lat cc
  meta=$(fetch "https://www.crunchyroll.com/auth/v1/token" "$d/b" "$d/h" -X POST \
    -H "Authorization: Basic Y3Jfd2ViOg==" -H "Content-Type: application/x-www-form-urlencoded" -d "grant_type=client_id")
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  cc=$(grep -oiE '"country":"[A-Z]{2}"' "$d/b" 2>/dev/null | head -n1 | grep -oiE '[A-Z]{2}$' || true)
  if [[ "$cc" == "US" ]]; then write_res "$out" global crunchyroll "Crunchyroll" UNLOCKED "US" high "$lat" "Auth API US unlocked" "country=US"
  elif [[ -n "$cc" ]]; then write_res "$out" global crunchyroll "Crunchyroll" PARTIAL "$cc" high "$lat" "Region: ${cc}" "country=${cc}"
  else write_res "$out" global crunchyroll "Crunchyroll" REGION_BLOCK "" medium "$lat" "Restricted" "http=${code}"; fi
  rm -rf "$d"
}

probe_apple() {
  local out="$1" d="$TMP_DIR/ap_$$"; mkdir -p "$d"
  local meta lat reg
  meta=$(fetch "https://gspe1-ssl.ls.apple.com/pep/gcc" "$d/b" "$d/h")
  lat=$(time_to_ms "${meta##*|}"); reg=$(tr -d '[:space:]' < "$d/b" 2>/dev/null | tr '[:lower:]' '[:upper:]')
  if [[ "$reg" =~ ^[A-Z]{2}$ ]]; then write_res "$out" global apple "Apple Region (pep/gcc)" UNLOCKED "$reg" high "$lat" "Region: ${reg}" "raw=${reg}"
  else write_res "$out" global apple "Apple Region (pep/gcc)" ERROR "" low "$lat" "Unparsed" ""; fi
  rm -rf "$d"
}

probe_bbc() {
  local out="$1" d="$TMP_DIR/bbc_$$"; mkdir -p "$d"
  local meta code lat
  meta=$(fetch "https://open.live.bbc.co.uk/mediaselector/6/select/version/2.0/mediaset/pc/vpid/bbc_one_london/format/json/jsfunc/JS_callbacks0" "$d/b" "$d/h")
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  if [[ "$code" == "200" ]] && ! grep -qi 'geolocation' "$d/b" 2>/dev/null; then
    write_res "$out" global bbc "BBC iPlayer" UNLOCKED "GB" high "$lat" "UK unlocked" "mediaselector=ok"
  else write_res "$out" global bbc "BBC iPlayer" REGION_BLOCK "" high "$lat" "UK only" "http=${code}"; fi
  rm -rf "$d"
}

probe_wiki() {
  local out="$1" d="$TMP_DIR/wk_$$"; mkdir -p "$d"
  local meta code lat
  meta=$(fetch "https://en.wikipedia.org/w/index.php?title=Wikipedia:Sandbox&action=edit" "$d/b" "$d/h")
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  if [[ "$code" == "429" ]] || grep -qiE 'Banned|You are blocked|currently blocked' "$d/b" 2>/dev/null; then
    write_res "$out" global wikipedia "Wikipedia Editability" IP_BLOCKED "" high "$lat" "IP range blocked" "http=${code}"
  elif [[ "$code" == "200" ]]; then
    write_res "$out" global wikipedia "Wikipedia Editability" UNLOCKED "" high "$lat" "Editable (clean IP)" "http=200"
  else write_res "$out" global wikipedia "Wikipedia Editability" ERROR "" low "$lat" "HTTP ${code}" ""; fi
  rm -rf "$d"
}

probe_abema() {
  local out="$1" d="$TMP_DIR/ab_$$"; mkdir -p "$d"
  local meta code lat iso
  meta=$(fetch "https://api.abema.io/v1/ip/check?device=android" "$d/b" "$d/h" -H "Accept: application/json" -H "Accept-Language: ja-JP,ja;q=0.9" -H "Origin: https://abema.tv" -H "Referer: https://abema.tv/")
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  iso=$(grep -oiE '"(isoCountryCode|countryCode|country|region)" *: *"[A-Z]{2}"' "$d/b" 2>/dev/null | head -n1 | grep -oiE '[A-Z]{2}$' || true)
  if [[ "$code" == "200" ]] && grep -qE '"(isAllowed|allowed)" *: *true' "$d/b" 2>/dev/null; then write_res "$out" asia abema "AbemaTV (JP)" UNLOCKED "${iso:-JP}" high "$lat" "JP unlocked" "allowed=true; iso=${iso}"
  elif grep -qE '"(isAllowed|allowed)" *: *false' "$d/b" 2>/dev/null; then write_res "$out" asia abema "AbemaTV (JP)" REGION_BLOCK "${iso:-}" high "$lat" "JP only (not allowed)" "allowed=false; iso=${iso}"
  elif [[ "$code" == "403" || "$code" == "451" ]]; then write_res "$out" asia abema "AbemaTV (JP)" IP_BLOCKED "${iso:-}" medium "$lat" "IP check blocked (${code})" "http=${code}; iso=${iso}"
  elif [[ "$code" == "429" ]]; then write_res "$out" asia abema "AbemaTV (JP)" CHALLENGE "${iso:-}" medium "$lat" "Rate limited (429)" "http=429"
  elif [[ "$code" == "200" && "$iso" == "JP" ]]; then write_res "$out" asia abema "AbemaTV (JP)" UNLOCKED "JP" high "$lat" "JP unlocked" "iso=JP"
  elif [[ "$code" == "200" && -n "$iso" ]]; then write_res "$out" asia abema "AbemaTV (JP)" REGION_BLOCK "$iso" high "$lat" "JP only (${iso})" "iso=${iso}"
  elif [[ "$code" == "200" ]]; then write_res "$out" asia abema "AbemaTV (JP)" PARTIAL "" low "$lat" "IP check OK (region unverified)" "http=200"
  else write_res "$out" asia abema "AbemaTV (JP)" ERROR "${iso:-}" low "$lat" "HTTP ${code}" "http=${code}; iso=${iso}"; fi
  rm -rf "$d"
}

probe_tver() {
  local out="$1" d="$TMP_DIR/tv_$$"; mkdir -p "$d"
  local meta code lat
  meta=$(fetch "https://playback.api.streaks.jp/v1/projects/tver-simul-ntv/medias/ref:simul-ntv" "$d/b" "$d/h" -H "x-streaks-api-key: ntv")
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  if [[ "$code" == "200" ]]; then write_res "$out" asia tver "TVer (JP)" UNLOCKED "JP" high "$lat" "Streaks API unlocked" "http=200"
  elif [[ "$code" == "403" ]]; then write_res "$out" asia tver "TVer (JP)" REGION_BLOCK "" high "$lat" "JP only (403)" "http=403"
  else write_res "$out" asia tver "TVer (JP)" ERROR "" low "$lat" "HTTP ${code}" ""; fi
  rm -rf "$d"
}

probe_dmm() {
  local out="$1" d="$TMP_DIR/dm_$$"; mkdir -p "$d"
  local meta code lat cc
  meta=$(fetch "https://api.tv.dmm.com/graphql" "$d/b" "$d/h" -X POST -H "Content-Type: application/json" -H "Accept: application/json" -H "Accept-Language: ja-JP,ja;q=0.9" -H "Origin: https://tv.dmm.com" -H "Referer: https://tv.dmm.com/" -d '{"query":"query FetchClient { client { isForeignAccess country } }"}')
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  cc=$(grep -oiE '"country" *: *"[A-Z]{2}"' "$d/b" 2>/dev/null | head -n1 | grep -oiE '[A-Z]{2}$' || true)
  if [[ "$cc" == "JP" ]] || grep -qE '"isForeignAccess" *: *false' "$d/b" 2>/dev/null; then write_res "$out" asia dmm "DMM TV (JP)" UNLOCKED "JP" high "$lat" "GraphQL JP unlocked" "foreign=false; cc=${cc}"
  elif grep -qE '"isForeignAccess" *: *true' "$d/b" 2>/dev/null || [[ -n "$cc" ]]; then write_res "$out" asia dmm "DMM TV (JP)" REGION_BLOCK "${cc:-}" high "$lat" "Foreign access blocked" "foreign=true; cc=${cc}"
  elif [[ "$code" == "403" || "$code" == "451" ]]; then write_res "$out" asia dmm "DMM TV (JP)" IP_BLOCKED "" medium "$lat" "GraphQL blocked (${code}, no verdict)" "http=${code}"
  elif [[ "$code" == "429" ]]; then write_res "$out" asia dmm "DMM TV (JP)" CHALLENGE "" medium "$lat" "Rate limited (429)" "http=429"
  else write_res "$out" asia dmm "DMM TV (JP)" ERROR "" low "$lat" "HTTP ${code} (no verdict field)" "http=${code}"; fi
  rm -rf "$d"
}

probe_bahamut() {
  local out="$1" d="$TMP_DIR/bh_$$"; mkdir -p "$d"
  local m1 dev sn2 sn3 lat
  m1=$(fetch "https://ani.gamer.com.tw/ajax/getdeviceid.php" "$d/b1" "$d/h1" -H "Accept: application/json")
  lat=$(time_to_ms "${m1##*|}")
  dev=$(grep -oE '"deviceid":"[^"]+"' "$d/b1" 2>/dev/null | head -n1 | sed -E 's/"deviceid":"([^"]+)"/\1/' || true)
  if [[ -z "$dev" ]]; then write_res "$out" asia bahamut "Bahamut Anime (TW)" REGION_BLOCK "" high "$lat" "Blocked / challenge" "no deviceid"; rm -rf "$d"; return; fi
  fetch "https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=37783&device=${dev}" "$d/b2" "$d/h2" -H "Accept: application/json" >/dev/null
  sn2=$(grep -oE '"animeSn":[0-9]+' "$d/b2" 2>/dev/null | grep -oE '[0-9]+' || echo 0)
  if [[ "${sn2:-0}" -eq 0 ]]; then write_res "$out" asia bahamut "Bahamut Anime (TW)" REGION_BLOCK "" high "$lat" "Unauthorized (non-TW)" "sn2=0"; rm -rf "$d"; return; fi
  fetch "https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=38832&device=${dev}" "$d/b3" "$d/h3" -H "Accept: application/json" >/dev/null
  sn3=$(grep -oE '"animeSn":[0-9]+' "$d/b3" 2>/dev/null | grep -oE '[0-9]+' || echo 0)
  if [[ "${sn3:-0}" -gt 0 ]]; then write_res "$out" asia bahamut "Bahamut Anime (TW)" UNLOCKED "TW" high "$lat" "TW full unlock" "sn2=${sn2}; sn3=${sn3}"
  else write_res "$out" asia bahamut "Bahamut Anime (TW)" PARTIAL "" high "$lat" "Partial (non-TW)" "sn2=${sn2}; sn3=0"; fi
  rm -rf "$d"
}

probe_generic() {
  local out="$1" grp="$2" id="$3" name="$4" url="$5" block_re="$6"
  local d="$TMP_DIR/g_${id}_$$"; mkdir -p "$d"
  local meta code lat cf
  meta=$(fetch "$url" "$d/b" "$d/h")
  code="${meta%%|*}"; lat=$(time_to_ms "${meta##*|}")
  cf=$(detect_cf "$code" "$d/h" "$d/b")
  if [[ -n "$block_re" ]] && grep -qiE "$block_re" "$d/b" 2>/dev/null; then write_res "$out" "$grp" "$id" "$name" REGION_BLOCK "" high "$lat" "Geo-restricted" "http=${code}"
  elif [[ -n "$cf" ]]; then write_res "$out" "$grp" "$id" "$name" CHALLENGE "" high "$lat" "$cf" "http=${code}"
  elif [[ "$code" == "403" || "$code" == "451" ]]; then write_res "$out" "$grp" "$id" "$name" IP_BLOCKED "" medium "$lat" "Blocked (${code})" "http=${code}"
  elif [[ "$code" == "429" ]]; then write_res "$out" "$grp" "$id" "$name" CHALLENGE "" medium "$lat" "Rate limited (429)" "http=${code}"
  elif [[ "$code" =~ ^[23] ]]; then write_res "$out" "$grp" "$id" "$name" REACHABLE "" low "$lat" "Reachable (playback unverified)" "method=homepage/cf-trace; http=${code}"
  else write_res "$out" "$grp" "$id" "$name" ERROR "" low "$lat" "HTTP ${code}" "http=${code}"; fi
  rm -rf "$d"
}

run_suite() {
  local label="$1" proxy_url="$2" res_dir="$3"
  mkdir -p "$res_dir"
  build_proxy_args "$proxy_url"
  fetch "https://www.cloudflare.com/cdn-cgi/trace" "$res_dir/cf_trace" "$res_dir/cf_hdr" >/dev/null
  local ip loc warp colo
  ip=$(awk -F= '/^ip=/{print $2; exit}' "$res_dir/cf_trace" 2>/dev/null | tr -d '\r')
  loc=$(awk -F= '/^loc=/{print $2; exit}' "$res_dir/cf_trace" 2>/dev/null | tr -d '\r')
  warp=$(awk -F= '/^warp=/{print $2; exit}' "$res_dir/cf_trace" 2>/dev/null | tr -d '\r')
  colo=$(awk -F= '/^colo=/{print $2; exit}' "$res_dir/cf_trace" 2>/dev/null | tr -d '\r')
  echo "${ip:-unknown}|${loc:-?}|${warp:-off}|${colo:-?}" > "$res_dir/_meta"

  local st="PARTIAL" msg="Direct / no WARP (Colo: ${colo:-?})"
  [[ "$warp" == "plus" || "$warp" == "on" ]] && { st="UNLOCKED"; msg="WARP=${warp} active (Colo: ${colo:-?})"; }
  [[ -z "$ip" ]] && { st="ERROR"; msg="Cloudflare unreachable"; }
  write_res "$res_dir/00_warp.res" ip cf-warp "Cloudflare WARP" "$st" "${loc:-}" high 0 "$msg" "ip=${ip}; warp=${warp}; colo=${colo}"

  local tasks=() want_ai=0 want_global=0 want_asia=0 want_quick=0 want_jp=0 want_tw=0 want_hk=0 want_kr=0
  case ",$(echo "$PRESET" | tr '[:upper:]' '[:lower:]')," in
    *,all,*) want_ai=1; want_global=1; want_asia=1 ;;
    *,ip,*) ;;
    *,quick,*) want_quick=1 ;;
    *)
      echo "$PRESET" | grep -qiE 'ai' && want_ai=1
      echo "$PRESET" | grep -qiE 'media' && { want_global=1; want_asia=1; }
      echo "$PRESET" | grep -qiE 'global|globe|0' && want_global=1
      echo "$PRESET" | grep -qiE 'asia|apac' && want_asia=1
      echo "$PRESET" | grep -qiE 'jp' && want_jp=1
      echo "$PRESET" | grep -qiE 'tw' && want_tw=1
      echo "$PRESET" | grep -qiE 'hk' && want_hk=1
      echo "$PRESET" | grep -qiE 'kr' && want_kr=1
      ;;
  esac

  if [[ "$want_quick" -eq 1 ]]; then
    tasks=(
      "fn|probe_chatgpt|01_chatgpt" "fn|probe_claude|02_claude" "fn|probe_gemini|03_gemini"
      "fn|probe_copilot|04_copilot" "fn|probe_netflix|10_netflix" "fn|probe_disney|11_disney"
      "fn|probe_youtube|12_youtube" "fn|probe_spotify|13_spotify"
    )
  else
    [[ "$want_ai" -eq 1 ]] && tasks+=(
      "fn|probe_chatgpt|01_chatgpt" "gen|ai|sora|OpenAI Sora|https://sora.chatgpt.com/|not available in your country|02_sora"
      "fn|probe_claude|03_claude" "fn|probe_gemini|04_gemini" "fn|probe_copilot|05_copilot"
      "gen|ai|grok|Grok (xAI)|https://grok.com/|not available in your region|06_grok"
      "gen|ai|perplexity|Perplexity|https://www.perplexity.ai/||07_perplexity"
      "gen|ai|mistral|Mistral AI|https://chat.mistral.ai/||08_mistral"
      "gen|ai|poe|Poe|https://poe.com/||09_poe"
      "gen|ai|aistudio|Google AI Studio|https://aistudio.google.com/|available-regions|10_aistudio"
      "gen|ai|notebooklm|Google NotebookLM|https://notebooklm.google.com/|not available in your country|11_notebooklm"
      "gen|ai|metaai|Meta AI|https://www.meta.ai/|not available in your country|12_metaai"
      "gen|ai|deepseek|DeepSeek|https://chat.deepseek.com/||13_deepseek"
      "gen|ai|kimi|Kimi (Moonshot)|https://kimi.moonshot.cn/||14_kimi"
      "gen|ai|coze|Coze|https://www.coze.com/||15_coze"
      "gen|ai|hf|HuggingFace|https://huggingface.co/||16_hf"
    )
    [[ "$want_global" -eq 1 ]] && tasks+=(
      "fn|probe_netflix|20_netflix" "fn|probe_disney|21_disney" "fn|probe_youtube|22_youtube"
      "fn|probe_spotify|23_spotify" "fn|probe_dazn|24_dazn" "fn|probe_crunchyroll|25_crunchyroll"
      "fn|probe_apple|26_apple" "fn|probe_bbc|27_bbc" "fn|probe_wiki|28_wiki"
      "gen|global|tiktok|TikTok|https://www.tiktok.com/explore|not available in your country|29_tiktok"
      "gen|global|max|Max (HBO Max)|https://www.max.com/|geo-availability|30_max"
      "gen|global|prime|Amazon Prime Video|https://www.primevideo.com/|not available in your country|31_prime"
      "gen|global|paramount|Paramount+|https://www.paramountplus.com/|not available in your|32_paramount"
      "gen|global|hulu|Hulu|https://www.hulu.com/|not available in your region|33_hulu"
      "gen|global|peacock|Peacock|https://www.peacocktv.com/|not available in your region|34_peacock"
      "gen|global|discovery|Discovery+|https://www.discoveryplus.com/|not available in your|35_discovery"
      "gen|global|starz|Starz|https://www.starz.com/|not available in your|36_starz"
      "gen|global|tubi|Tubi TV|https://tubitv.com/|unavailable in your region|37_tubi"
      "gen|global|twitch|Twitch|https://www.twitch.tv/||38_twitch"
      "gen|global|steam|Steam Store|https://store.steampowered.com/||39_steam"
      "gen|global|reddit|Reddit (IDC Risk)|https://www.reddit.com/|whoa there, pardner|40_reddit"
    )
    [[ "$want_asia" -eq 1 || "$want_jp" -eq 1 ]] && tasks+=(
      "fn|probe_abema|50_abema" "fn|probe_tver|51_tver" "fn|probe_dmm|52_dmm"
      "gen|asia|niconico|NicoNico (JP)|https://www.nicovideo.jp/watch/so40278367||53_niconico"
      "gen|asia|unext|U-NEXT (JP)|https://video.unext.jp/||54_unext"
      "gen|asia|lemino|Lemino (JP)|https://lemino.docomo.ne.jp/||55_lemino"
      "gen|asia|rakutentv|Rakuten TV (JP)|https://tv.rakuten.co.jp/||56_rakuten"
      "gen|asia|fod|FOD (JP)|https://fod.fujitv.co.jp/||57_fod"
    )
    [[ "$want_asia" -eq 1 || "$want_tw" -eq 1 ]] && tasks+=(
      "fn|probe_bahamut|60_bahamut"
      "gen|asia|kktv|KKTV (TW)|https://www.kktv.me/||61_kktv"
      "gen|asia|litv|LiTV (TW)|https://www.litv.tv/||62_litv"
      "gen|asia|friday|friDay Video (TW)|https://video.friday.tw/||63_friday"
    )
    [[ "$want_asia" -eq 1 || "$want_hk" -eq 1 ]] && tasks+=(
      "gen|asia|viu|Viu|https://www.viu.com/|no-service|70_viu"
      "gen|asia|mytvsuper|myTV SUPER (HK)|https://www.mytvsuper.com/|not available in your region|71_mytvsuper"
      "gen|asia|tvbanywhere|TVBAnywhere+|https://www.tvbanywhere.com/||72_tvb"
    )
    [[ "$want_asia" -eq 1 || "$want_kr" -eq 1 ]] && tasks+=(
      "gen|asia|coupang|Coupang Play (KR)|https://www.coupangplay.com/||80_coupang"
    )
    [[ "$want_asia" -eq 1 ]] && tasks+=(
      "gen|asia|mewatch|meWATCH (SG)|https://www.mewatch.sg/||90_mewatch"
      "gen|asia|iqiyi|iQIYI Intl|https://www.iq.com/||91_iqiyi"
    )
  fi

  local active=0
  for item in "${tasks[@]:-}"; do
    [[ -z "$item" ]] && continue
    local kind="${item%%|*}"
    if [[ "$kind" == "fn" ]]; then
      local r="${item#fn|}"
      "${r%%|*}" "$res_dir/${r##*|}.res" &
    else
      local r="${item#gen|}" grp id name url key re
      grp="${r%%|*}"; r="${r#*|}"
      id="${r%%|*}"; r="${r#*|}"
      name="${r%%|*}"; r="${r#*|}"
      url="${r%%|*}"; r="${r#*|}"
      key="${r##*|}"
      re="${r%|"${key}"}"
      probe_generic "$res_dir/${key}.res" "$grp" "$id" "$name" "$url" "$re" &
    fi
    CHILD_PIDS+=($!)
    active=$((active + 1))
    if [[ "$active" -ge "$CONCURRENCY" ]]; then
      wait -n 2>/dev/null || wait "${CHILD_PIDS[0]}" 2>/dev/null || true
      active=$((active - 1))
    fi
  done
  wait 2>/dev/null || true
  CHILD_PIDS=()
}

print_single() {
  local label="$1" res_dir="$2"
  IFS='|' read -r ip loc warp colo < "$res_dir/_meta"
  if [[ "$FORMAT" == "json" ]]; then
    echo "{"
    echo "  \"owner\": \"${OWNER}\", \"version\": \"${VERSION}\", \"label\": \"${label}\","
    echo "  \"exitIp\": \"${ip}\", \"region\": \"${loc}\", \"warp\": \"${warp}\", \"colo\": \"${colo}\","
    echo "  \"results\": ["
    local first=1
    for f in "$res_dir"/*.res; do
      [[ -f "$f" ]] || continue
      IFS='|' read -r grp id name st reg conf lat detail ev < "$f"
      [[ "$first" -eq 0 ]] && echo ","
      first=0
      printf '    {"group":"%s","id":"%s","name":"%s","status":"%s","region":"%s","confidence":"%s","latencyMs":%s,"detail":"%s"}' \
        "$grp" "$id" "$name" "$st" "$reg" "$conf" "${lat:-0}" "${detail//\"/\'}"
    done
    echo ""; echo "  ]"; echo "}"
    return
  fi
  if [[ "$FORMAT" == "md" ]]; then
    echo "## VeloxUnlock v${VERSION} (${OWNER}) — ${label}"
    echo ""; echo "- **Exit IP**: \`${ip}\` | **Region**: \`${loc}\` | **WARP**: \`${warp}\` | **Colo**: \`${colo}\`"; echo ""
    echo "| Group | Platform | Status | Region | Latency | Detail |"
    echo "| :--- | :--- | :--- | :--- | ---: | :--- |"
    for f in "$res_dir"/*.res; do
      [[ -f "$f" ]] || continue
      IFS='|' read -r grp id name st reg conf lat detail ev < "$f"
      echo "| ${grp} | ${name} | ${st} | ${reg:-'-'} | ${lat}ms | ${detail} |"
    done
    return
  fi
  echo "${C_BOLD}${C_CYAN}╔══════════════════════════════════════════════════════════════════════════╗${C_RESET}"
  printf "${C_BOLD}${C_CYAN}║  VeloxUnlock v%-6s · by %-10s │  %-33s║${C_RESET}\n" "$VERSION" "$OWNER" "$label"
  echo "${C_BOLD}${C_CYAN}╚══════════════════════════════════════════════════════════════════════════╝${C_RESET}"
  echo "  Exit IP: ${C_BOLD}${ip}${C_RESET}  │  Region: ${C_BOLD}${loc}${C_RESET}  │  WARP: ${C_BOLD}${warp}${C_RESET}  │  Colo: ${colo}"
  echo ""
  for f in "$res_dir"/*.res; do
    [[ -f "$f" ]] || continue
    IFS='|' read -r grp id name st reg conf lat detail ev < "$f"
    local badge col
    case "$st" in
      UNLOCKED)     badge="✓ UNLOCK  "; col="$C_GREEN" ;;
      PARTIAL)      badge="◐ PARTIAL "; col="$C_YELLOW" ;;
      REACHABLE)    badge="~ REACH   "; col="$C_CYAN" ;;
      CHALLENGE)    badge="◈ SHIELD  "; col="$C_MAGENTA" ;;
      REGION_BLOCK) badge="✗ REGION  "; col="$C_RED" ;;
      IP_BLOCKED)   badge="⊘ BLOCKED "; col="$C_RED" ;;
      *)            badge="? ERROR   "; col="$C_GRAY" ;;
    esac
    printf "  %-24s %s%-10s%s %-6s %s%4sms%s  %s\n" "$name" "$col" "$badge" "$C_RESET" "${reg:+[$reg]}" "$C_DIM" "${lat:-0}" "$C_RESET" "$detail"
    [[ "$VERBOSE" -eq 1 && -n "$ev" ]] && echo "     ${C_GRAY}└─ ${ev}${C_RESET}"
  done
}

# ---------------- Main ----------------

if [[ -z "$PROXY" && ( "$AUTO_WARP" -eq 1 || "$COMPARE" -eq 1 ) ]]; then
  echo "[VeloxUnlock] Auto-discovering local WARP / SOCKS5 proxy..." >&2
  PROXY="$(discover_warp)" || { echo "No reachable local WARP/SOCKS5 proxy found. Use --socks5 explicitly." >&2; exit 2; }
  echo "[VeloxUnlock] Discovered proxy: ${PROXY}" >&2
fi

if [[ "$COMPARE" -eq 1 ]]; then
  run_suite "Direct" "" "$TMP_DIR/direct"
  run_suite "Proxy/WARP" "$PROXY" "$TMP_DIR/proxy"
  {
    echo "${C_BOLD}${C_CYAN}══ VeloxUnlock v${VERSION} (${OWNER}) · Direct vs Proxy / WARP Diff ══${C_RESET}"
    IFS='|' read -r dip dloc dwarp _ < "$TMP_DIR/direct/_meta"
    IFS='|' read -r pip ploc pwarp _ < "$TMP_DIR/proxy/_meta"
    echo "  Direct: ${dip} (${dloc}, warp=${dwarp})  │  Proxy: ${pip} (${ploc}, warp=${pwarp})"
    [[ "$dip" != "unknown" && "$dip" == "$pip" ]] && echo "  ${C_YELLOW}⚠ Fake-proxy warning: proxy egress IP matches direct egress IP!${C_RESET}"
    echo ""
    printf "  %-24s %-18s %-18s\n" "Platform" "Direct" "Proxy / WARP"
    echo "  ────────────────────────────────────────────────────────────"
    for f in "$TMP_DIR/direct"/*.res; do
      [[ -f "$f" ]] || continue
      local_name="$(basename "$f")"
      IFS='|' read -r _ _ dname dst dreg _ _ _ _ < "$f"
      IFS='|' read -r _ _ _ pst preg _ _ _ _ < "$TMP_DIR/proxy/$local_name" 2>/dev/null || true
      printf "  %-24s %-18s %-18s\n" "$dname" "${dst}${dreg:+[$dreg]}" "${pst:-ERR}${preg:+[$preg]}"
    done
  } | tee ${SAVE_FILE:+"$SAVE_FILE"}
else
  LABEL="Direct"
  [[ -n "$PROXY" ]] && LABEL="Proxy (${PROXY})"
  run_suite "$LABEL" "$PROXY" "$TMP_DIR/single"
  if [[ -n "$SAVE_FILE" ]]; then print_single "$LABEL" "$TMP_DIR/single" | tee "$SAVE_FILE"
  else print_single "$LABEL" "$TMP_DIR/single"; fi
fi
exit 0
