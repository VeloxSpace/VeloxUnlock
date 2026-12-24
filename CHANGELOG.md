# Changelog

All notable changes to VeloxUnlock are documented here.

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
