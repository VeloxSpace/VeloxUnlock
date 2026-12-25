<div align="center">

<img src="assets/banner.jpg" alt="VeloxUnlock by VeloxSpace" width="100%" />

# VeloxUnlock

**Go-Powered AI & Streaming Unlock Auditor — Chrome uTLS, Zero Residue, Ephemeral One-Line Execution**

[![Version](https://img.shields.io/badge/version-2.0.2-22D3EE?style=flat-square)](https://github.com/VeloxSpace/VeloxUnlock/releases)
[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)
[![Schema](https://img.shields.io/badge/JSON%20schema-v1.0-34D399?style=flat-square)](#json-output--exit-codes)
[![TLS](https://img.shields.io/badge/TLS-Chrome%20131%20uTLS-818CF8?style=flat-square)](#request-headers--security)
[![License](https://img.shields.io/badge/license-AGPL--3.0-F59E0B?style=flat-square)](LICENSE)

</div>

---

**VeloxUnlock** is an original **Go** CLI auditor by **[VeloxSpace](https://github.com/VeloxSpace)** featuring **Chrome 131 uTLS fingerprinting**, native **RFC 1928/1929 `socks5h` remote-DNS** WARP testing, **Direct vs Proxy/WARP side-by-side diffs**, structured **JSON v1.0** output, and strict separation between **API-verified unlocks** and **basic reachability checks** (`REACHABLE`, excluded from unlock totals and scores).

<p align="center">
  <img src="assets/preview.svg" alt="VeloxUnlock Direct vs WARP comparison preview" width="100%" />
</p>

---

## Quick Start

### 1. Ephemeral One-Liner (Linux / macOS — Runs in `mktemp -d`, Deletes Itself on Exit)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/VeloxSpace/VeloxUnlock/main/run.sh)
```

`run.sh` downloads **both** the binary and its `.sha256` checksum and **aborts without executing** if verification fails (`sha256sum` or `shasum -a 256`). To pin a specific release instead of `latest`:

```bash
VELOXUNLOCK_VERSION=v2.0.2 bash <(curl -Ls https://raw.githubusercontent.com/VeloxSpace/VeloxUnlock/main/run.sh) --warp --compare --verbose
```

With WARP auto-discovery and Direct vs WARP diff:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/VeloxSpace/VeloxUnlock/main/run.sh) --warp --compare --verbose
```

### 2. Dual-Stack Audits (Recommended)

Run IPv4 and IPv6 separately for strict dual-stack parity. In direct `auto` mode, each probe tags the actual socket protocol family (`v4`/`v6`). In **proxy mode** (where TCP terminates at the proxy), missing `ipVersion` is backfilled from `AuditIP.exitFamily` and marked `ipVersion=<fam>(inferred)` in `evidence`:

```bash
./velox-unlock -m 4 --json --save report-v4.json
./velox-unlock -m 6 --json --save report-v6.json
```

In `--compare` mode, if Direct and Proxy resolve to different IP families (`v4` vs `v6`), VeloxUnlock emits a **family mismatch warning** (on stderr in `--json` mode, and inside `warnings[]`).

### 3. Build From Source (Go ≥ 1.24)

```bash
git clone https://github.com/VeloxSpace/VeloxUnlock.git
cd VeloxUnlock
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o velox-unlock ./cmd/velox-unlock
```

### 4. Bash + `curl` Emergency Fallback

> **Note**: `velox-unlock.sh` is an **emergency fallback only** (no Chrome uTLS, fewer API parsers, `curl`-based concurrency, manual version sync). **Go binary results are canonical.**

```bash
bash <(curl -Ls https://raw.githubusercontent.com/VeloxSpace/VeloxUnlock/main/velox-unlock.sh) -p quick
```

---


> Note: probes run unauthenticated and measure the egress IP only. Services such as Gemini and Google Play also check your Google account region, so real usability depends on both matching.

## Status Enum (7 States)

| Status | Table Tag | Counted in Unlock Totals & Scores? | Meaning |
| :--- | :--- | :---: | :--- |
| `UNLOCKED` | `✓ UNLOCK` | Yes (1.0) | Verified unlocked via API, dual-ID, or multi-channel check |
| `PARTIAL` | `◐ PARTIAL` | Yes (0.55) | Partial access (e.g. Netflix Originals only, Web-only, or API-only) |
| `REACHABLE` | `~ REACH` | **No** | Homepage / CF-trace reachable **only**; playback/geo entitlement unverified (`confidence=low`, `evidence: method=homepage/cf-trace`) |
| `CHALLENGE` | `◈ SHIELD` | Denominator (0.25) | Cloudflare Turnstile, JS challenge, Google captcha, or HTTP 429 |
| `REGION_BLOCK` | `✗ REGION` | Denominator (0) | Confirmed unsupported region / geo-restriction |
| `IP_BLOCKED` | `⊘ BLOCKED` | Denominator (0) | WAF 403, VPN/proxy flag, or datacenter IP block |
| `ERROR` | `? ERROR` | Denominator (0) | Network error, timeout, unexpected schema, or rotated/invalid public client token (never misreported as `REGION_BLOCK`) |

### Table Colors

Colors are a scanning aid only; the tag text is the verdict (`--no-color` disables ANSI colors).

| Color | Tag | Meaning |
| :--- | :--- | :--- |
| Green | `✓ UNLOCK` | Verified unlocked |
| Yellow | `◐ PARTIAL` | Partial access |
| Cyan-blue | `~ REACH` | Homepage reachable only; playback/geo entitlement unverified |
| Magenta-purple | `◈ SHIELD` | Challenge / captcha / rate limit in the way |
| Red | `✗ REGION` / `⊘ BLOCKED` | Region-blocked or IP-blocked |
| Gray | `? ERROR` | Probe could not get a verdict (network/HTTP/schema) |

### Compare Delta (`--compare`)

The `Delta` column compares the Direct verdict against the Proxy / WARP verdict for the same platform:

| Delta | Meaning |
| :--- | :--- |
| `↑ GAINED` | Proxy/WARP verdict ranks higher than Direct (routing via proxy helps) |
| `↓ LOWER` | Proxy/WARP verdict ranks lower than Direct |
| `⇄ SHIFT` | Same rank, different region |
| `=` | No change |
| `? ERROR` | Either side is `ERROR`, so the comparison is unknown — never counted as gained or degraded |

---

## Platform Matrix (Method & Confidence)

Not every check performs deep playback verification. Below is the exact method used by each probe in **Go v2.0.2** (1 egress audit + 24 API/multi-channel checks + 54 basic `REACHABLE` reachability checks):

### Egress & WARP (1)

| Platform | Method | Confidence | Notes |
| :--- | :--- | :--- | :--- |
| Cloudflare WARP | `cloudflare.com/cdn-cgi/trace` + `ipinfo.io/json` + `api4/api6.ipify.org` | `high` | Detects `warp=on\|plus\|off`, `colo`, ASN/IDC, dual-stack IPs |

### AI (21)

| Platform | Method | Confidence |
| :--- | :--- | :--- |
| ChatGPT (`chatgpt`) | Multi-channel: `cdn-cgi/trace` + Web + iOS App API + OpenAI `/v1/models` | `high` |
| Claude (`claude`) | Multi-channel: `cdn-cgi/trace` + `/login` (CF/WAF) + Anthropic `/v1/messages` | `high` |
| Google Gemini (`gemini`) | `generativelanguage.googleapis.com` API location verdict (authoritative) + web region regex | `high` / `medium` |
| Microsoft Copilot (`copilot`) | Backend API: `/c/api/user?api-version=2` (`regionCode` / `302 /` block) | `high` |
| Muse, OpenAI Sora, Grok, Perplexity, Mistral, Poe, AI Studio, NotebookLM, Meta AI, DeepSeek, Kimi, Coze, HuggingFace, GitHub Copilot, Midjourney, ElevenLabs, Suno (17) | **Basic homepage / `cdn-cgi/trace` (`method=homepage/cf-trace`)** | **`REACHABLE` (`low`, excluded from totals & scores)** |

### Global Streaming (35)

| Platform | Method | Confidence |
| :--- | :--- | :--- |
| Netflix (`netflix`) | Dual non-original IDs (`70143836` + `81280792`) vs original (`80018499`) + region | `high` / `medium` |
| Disney+ (`disneyplus`) | BAMTECH `/devices` API (`inSupportedLocation`, `countryCode`) + web fallback | `high` / `medium` |
| YouTube Premium (`youtube-premium`) | `/premium` `INNERTUBE_CONTEXT_GL` + `GL=CN` geo-shift alert | `high` / `medium` |
| YouTube CDN (`youtube-cdn`) | `redirector.googlevideo.com/report_mapping` POP node | `high` / `low` |
| Spotify (`spotify`) | Public signup API (`status=311/320`, `is_country_launched`) | `high` |
| Max (`max`) | 3-step API: `/token` → `/bootstrap` → `/users/me` (`currentLocationTerritory`) | `high` |
| DAZN (`dazn`) | `startup.core.indazn.com/misl/v5/Startup` (`isAllowed`, `geolocatedCountry`) | `high` |
| Amazon Prime Video (`primevideo`) | `currentTerritory` extraction | `high` / `low` |
| Apple Region (`apple`) | `gspe1-ssl.ls.apple.com/pep/gcc` | `high` |
| TikTok (`tiktok`) | `/explore` `"region"` JSON + unavailable markers | `high` / `low` |
| Crunchyroll (`crunchyroll`) | `/auth/v1/token` (`country`) | `high` / `medium` |
| BBC iPlayer (`bbc-iplayer`) | `open.live.bbc.co.uk/mediaselector/6/...` (`geolocation`) | `high` |
| Wikipedia Editability (`wikipedia`) | `en.wikipedia.org` sandbox edit check | `high` |
| Google Play (`google-play`) | Store region extraction (`play.google.com/store`); homepage-only falls back to egress-IP country | `medium` / `low` |
| Paramount+, Hulu, Peacock, Discovery+, Starz, Tubi TV, Twitch, Steam, Reddit, Apple TV+, ESPN+, X, Discord, Telegram, Deezer, Tidal, Epic Games, Xbox, PlayStation, Binance, Coinbase (21) | **Basic homepage / `cdn-cgi/trace` (`method=homepage/cf-trace`)** | **`REACHABLE` (`low`, excluded from totals & scores)** |

### Asia-Pacific (23)

| Platform | Method | Status When Accessible | Confidence |
| :--- | :--- | :--- | :--- |
| Bilibili (`bilibili-zone`) | Zone-aware API (`x/web-interface/zone` → region `playurl`) | `UNLOCKED` | `high` |
| Bahamut Anime (`bahamut`) | 2-step API (`getdeviceid.php` → `token.php` `animeSn`) | `UNLOCKED` / `PARTIAL` | `high` |
| AbemaTV (`abema`) | `api.abema.io/v1/ip/check?device=android` | `UNLOCKED` | `high` |
| TVer (`tver`) | `playback.api.streaks.jp/...` (`x-streaks-api-key: ntv`) | `UNLOCKED` | `high` |
| DMM TV (`dmm`) | GraphQL `api.tv.dmm.com/graphql` (`isForeignAccess`) | `UNLOCKED` | `high` |
| Hotstar (`hotstar`) | `api.hotstar.com/o/v1/page/1557` + redirect region | `UNLOCKED` | `high` |
| **NicoNico, U-NEXT, Lemino, Rakuten TV, FOD, Viu, myTV SUPER, TVBAnywhere+, KKTV, LiTV, friDay, Coupang Play, meWATCH, iQIYI Intl, WeTV, Youku, MangoTV (17)** | **Basic homepage / `cdn-cgi/trace` (`method=homepage/cf-trace`)** | **`REACHABLE` (playback unverified)** | **`low`** (excluded from totals & scores) |

---

## JSON Output & Exit Codes

In `--json` mode, **`stdout` emits pure JSON only**; all warnings, inline-credential notices, and progress logs go to **`stderr`**.

Top-level fields (`schemaVersion: "1.0"`):
- `schemaVersion`, `version`, `owner` (`"VeloxSpace"`)
- `complete` (`true` when every scheduled probe finished; `false` when truncated by `--watchdog`)
- `untestedIds` (array of probe IDs skipped/cancelled on watchdog truncation)
- `ipInfo` (includes `exitFamily`: `"v4" | "v6"`)
- `results[]` (each item includes `ipVersion`: `"v4" | "v6"`)
- `analysis` (`counts`, `scores` excluding `REACHABLE`, `regions`, `warnings`, `advice`)
- `meta` (`probeCount`, `elapsedMs`, `requests`, `peakConcurrency`, `tlsFingerprint`, `timestamp`)

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Audit completed (`complete: true`), even if all services are blocked/NO |
| `1` | Unexpected render/save error |
| `2` | Invalid arguments, proxy config error, or no reachable WARP/SOCKS5 proxy |
| `3` | Watchdog truncated — **still outputs partial JSON with `complete: false` and `untestedIds`** |
| `130` | Interrupted by `SIGINT` / `SIGTERM` — first signal cancels and outputs partial report (`complete: false`), second forces immediate exit |

---

## Request Headers & Security

- **UA / uTLS alignment**: `DefaultUA` (`Chrome/131.0.0.0`) matches `utls.HelloChrome_131` (HTTP/1.1 ALPN forced for `net/http` compatibility).
- **`Accept-Language`**: fixed `en-US,en;q=0.9` for deterministic English error-marker parsing. (Note: a handful of language-sensitive pages may alter copy based on this header.)
- **Cookie isolation**: `http.Client.Jar` is intentionally `nil` — zero cookies are shared across probes.
- **Credentials & `ps` safety**: passing inline passwords via `--socks5 user:pass@host:port` triggers a stderr warning because CLI arguments can appear in `ps`. Prefer:
  ```bash
  # Option A: Proxy file (chmod 600 proxy.conf)
  ./velox-unlock --proxy-file ./proxy.conf

  # Option B: Environment variables
  export VELOX_PROXY="socks5h://127.0.0.1:40000"
  export VELOX_PROXY_USER="alice"
  export VELOX_PROXY_PASS="secret"
  ./velox-unlock
  ```
- **Redaction**: `core.Redact` masks proxy passwords, `Bearer` tokens, API keys, and query tokens across `Proxy` display fields, `--verbose` evidence chains, and error messages.

---

## Bash Fallback vs Go Comparison

| Feature | Go Binary (`run.sh` / `./velox-unlock`) | Bash Fallback (`velox-unlock.sh`) |
| :--- | :--- | :--- |
| TLS fingerprint | Chrome 131 uTLS | System `curl` default |
| JSON schema v1 + `complete` + `untestedIds` | Yes | Basic JSON only |
| Credential redaction & `--proxy-file` | Yes | No (`curl` CLI flags) |
| Actual `v4`/`v6` per-probe tagging | Yes | No |
| Authoritative status | **Canonical** | **Emergency fallback only** |

---

## CLI Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-p, --preset <name>` | `all` | `all`, `quick`, `ai`, `media`, `global`, `asia`, `jp`, `tw`, `hk`, `kr`, `ip` (comma-separated supported) |
| `-x, --proxy, --socks5 <url>` | — | `socks5://`, `socks5h://`, `http://`, `https://` (remote DNS default) |
| `--proxy-file <path>` | — | Read proxy URL from file (avoids exposing passwords in `ps`) |
| `--warp` | `false` | Auto-probe local ports `40000`, `10808`, `10809`, `7890`, `1080`, `2080` |
| `--compare` | `false` | Side-by-side `Direct` vs `Proxy / WARP` diff with fake-proxy & IP-family mismatch alerts |
| `--probe-only` | `false` | Egress IP, WARP, ASN, and consistency audit only |
| `--socks-local-dns` | `false` | Opt out of remote DNS resolution on SOCKS5 |
| `--no-utls` | `false` | Disable Chrome uTLS and use Go stdlib TLS |
| `-m 4 \| 6 \| auto` | `auto` | Force IPv4, IPv6, or auto dual-stack |
| `-I <ip>` | — | Bind local source IP address |
| `-t, --timeout <sec>` | `7` | Per-request hard deadline (`AuditIP` uses `4s`, no retries) |
| `--watchdog <sec>` | scaled | Global watchdog scaled by selected probe count (`45s` small, `60s` medium, `90s` near-full/`all`, `120s` `--compare`; WARP discovery time excluded; outputs partial JSON & exits `3`) |
| `-c, --concurrency <n>` | `10` | **Request-level** max simultaneous HTTP requests across the whole run (`--compare` shares the cap; `1..24`) |
| `--retries <n>` | `0` | Retries on transient timeout only (`0..2`) |
| `--json` / `--md` | `table` | Pure JSON on stdout or Markdown report |
| `--save <file>` | — | Write report to file |
| `--verbose` | `false` | Show redacted evidence chain per probe |
| `--no-color` / `-q` | `false` | Disable ANSI colors / suppress stderr status messages and the `[done/total]` progress counter (progress always goes to stderr, never pollutes JSON stdout) |
| `--list` | — | List all probes and exit |

---

## Credits & Acknowledgments

- Endpoint references and community detection concepts were inspired by [lmc999/RegionRestrictionCheck](https://github.com/lmc999/RegionRestrictionCheck) (AGPL-3.0) and [HsukqiLee/MediaUnlockTest](https://github.com/HsukqiLee/MediaUnlockTest) (no license specified in repository).
- All Go source code, transport, SOCKS5h dialer, redaction layer, test suite, CLI, and renderers in **VeloxUnlock** are original implementations by **VeloxSpace**.
- Chrome TLS fingerprinting powered by [refraction-networking/utls](https://github.com/refraction-networking/utls) (BSD-3-Clause).

## License

[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) © 2026 [VeloxSpace](https://github.com/VeloxSpace)
