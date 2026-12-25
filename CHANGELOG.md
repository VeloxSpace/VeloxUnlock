# Changelog

All notable changes to VeloxUnlock are documented here.

## [2.0.8] - 2026-12-25

- Spotify backfill now only upgrades the signup-validation rejection (status=320 in evidence); network errors and other failures stay ERROR, and the original evidence is preserved instead of overwritten.

## [2.0.7] - 2026-12-25

- Spotify: signup API now returns no country (status=320, launched absent) and www redirects to open.spotify.com with no country path, so the storefront fallback could never fire. A validation-rejected probe from a launched-market egress now reports UNLOCKED with region inferred from egress IP (same basis as Google Play); unlaunched markets (AF/CN/CU/IR/KP/MM/RU/SY) are unchanged.

## [2.0.6] - 2026-12-25

- DMM TV storefront fallback no longer reports UNLOCKED from a plain 200 page (false positive on foreign exits); it reports REACHABLE unless a region notice is seen.
- Spotify storefront fallback validates ISO country codes (/en/ rejected, /uk/ maps to GB) and also reads the country from the page body.
- Group subtotals exclude REACH-only probes from the denominator; Gemini API-only verdict is PARTIAL in both web-failure shapes; Google Play IP fallback also excludes RU/IR/KP/CU/SY; saved reports are 0600; README/version synced.

## [2.0.5] - 2026-12-25

- Spotify falls back to the storefront country redirect when signup validation rejects the probe; DMM TV falls back to the storefront region notice/catalog when GraphQL returns no verdict.
- Heavier full-width subgroup dividers with a blank line so long tables stay scannable.

## [2.0.4] - 2026-12-25

- Accuracy batch: Spotify `status=320` for a launched market is now `ERROR` (validation rejected), not `REGION_BLOCK`; Max no longer treats the `hbomax.com` redirect as geo-restricted (explicit geo markers only); AbemaTV/DMM TV/myTV SUPER send browser `Origin`/`Referer`/language headers, retry once on network failure, and distinguish 403/429 blocks from region verdicts; limiter queue wait no longer consumes the per-request timeout. README documents table colors and compare Delta.

## [2.0.3] - 2026-12-25

- Add Muse probe (79 probes total).
- Google Play falls back to egress-IP country when the store region cannot be extracted.
- Finer table subgroups (AI Chat/Tools, Streaming, Music, Social, Stores/Games/Finance, Japan, Taiwan & Hong Kong, Other Asia).

## [2.0.2] - 2026-12-25

- Live progress counter on stderr (`[done/total] platform`), grouped tables (AI / Global Streaming / Asia-Pacific / IP & Network) with dividers and per-group subtotals.
- 20 new probes (78 total): Google Play region check plus Apple TV+, ESPN+, X, Discord, Telegram, GitHub Copilot, Midjourney, ElevenLabs, Suno, WeTV, Youku, MangoTV, Deezer, Tidal, Epic Games, Xbox, PlayStation, Binance, Coinbase (homepage-only ones report `REACHABLE`/low).
- Gemini verdict now follows the API location check over the web page (fixes direct false-positive and WARP false-ERROR); JP false negatives fixed for AbemaTV, DMM TV, Spotify, TikTok, YouTube Premium region extraction.
- Compare delta shows `? ERROR` when either side errors instead of counting it as gained/degraded.
- Watchdog scales by selected probe count, WARP discovery no longer eats watchdog time, egress audit runs in parallel with probes, cross-host redirect header stripping widened, Bash fallback validates presets and scales its watchdog.

## [2.0.1] - 2026-12-25

- Full runs now finish within the watchdog: retries default to 0, egress audit is capped, watchdog scales by preset, and concurrency is limited per request.
- `run.sh` verifies the downloaded binary against its SHA-256 checksum and supports pinning a version via `VELOXUNLOCK_VERSION`.
- Proxy/WARP results now carry the actual `v4`/`v6` family tag.
- Homepage-only AI and global probes report `REACHABLE` (low confidence, excluded from unlock scores), matching the Asia-Pacific probes.
- Invalid preset names fail fast with exit code 2.
- Ctrl+C emits a partial report (`complete: false`) before exiting 130.
- Fixed HTTP proxy CONNECT buffering and cross-host redirect header leakage.
- ShellCheck is clean in CI.

## [2.0.0] - 2026-12-25

- Initial release: Go AI and streaming unlock auditor with Chrome uTLS fingerprinting.
- 58 platform probes plus egress/WARP audit, native SOCKS5h remote DNS, Direct vs Proxy/WARP comparison.
- JSON output schema 1.0 with `complete` and `untestedIds`; watchdog truncation exits 3 with a partial report.
- Ephemeral one-line runner (`run.sh`) and Bash + curl emergency fallback.
- Licensed under AGPL-3.0.
