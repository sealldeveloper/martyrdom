# Martyrdom Desktop 1.0.2

Changes since the public [1.0.1 release](https://github.com/sealldeveloper/martyrdom/releases/tag/v1.0.1).

## Performance improvements

Three rounds of zero-regression performance work across the desktop UI, embedded coordinator, shared crates, forensic workers, and native build pipeline:

- **Desktop UI:** Cached shaped text galleys, UTF-8 content buffers, decoded artifact records, strings previews, autorun layouts, flat tree rows, and snapshot-versioned projections across memory, registry, geolocation, gallery, favicon, sessions, biography, coverage, progress, and web tree views. Virtualized Quick Search, tree/Wi-Fi documents, and OS Accounts credentials; pre-indexed HTML anchors with block-height culling; switched the MCP bridge to event-driven wake; and removed per-frame allocations across pickers, dialogs, and preview workers.
- **Backend storage, ingest and core crates:** Pooled SQLite control and TSK catalog connections with WAL-once initialization and prepared statement caching; dropped unused mixed-case DuckDB ART indexes; batched outbox receipt lookups; vectorized artifact run reconciliation and single-UPDATE promotion; added a bounded two-tier favicon cache with deletion eviction; shared image content readers and control stores; and optimized ingest batching, 64 KiB worker IPC buffering, catalog matching, streaming SHA-256/BLAKE3 hashing, AD1 decompression, strings scanning, registry LRU caching, Tantivy index writer reuse, and correlation queries.
- **Forensic techniques and recovery workers:** Optimized hot paths across more than 80 standalone techniques and recovery crates with buffered/streaming I/O, precompiled matchers, prepared SQLite statements, zero-copy parsing, and reduced allocations while keeping forensic outputs byte-identical.
- **Build, CI and dependencies:** Trimmed unused Cargo features and tuned dev/release profiles (8x smaller debug desktop binary, 18x smaller debug `libduckdb-sys`, stripped worker binaries), consolidated 29 `apps/api` integration test binaries into two suites (13.8x smaller test artifacts, 2.7x faster build and link), parallelized CI worker/vendor/packaging stages with `tsk-vendor` caching and `lld`, fixed quadratic source hashing in worker builds, and unified `rusqlite` (`0.43.0` across all 42 non-SQLCipher packages) and `chrono` (`0.4.46` across all 79 lockfiles).

## Native investigation views and firmware analysis

- Added eight native case investigation views, local bookmarks, and HTML reporting (timeline, graph, query, conversations, similarity, history, notebook, and report export).
- Added embedded firmware filesystem layer import and comparison, including Linux SquashFS snapshot extraction, firmware inventory, and OpenWrt runtime and router observations.

## 16 new techniques

The catalogue grew from 119 to **135 manifests**, including one metadata-only example. The packaged desktop includes **134 worker programs**. Availability depends on source type, platform, installed components, and optional dependencies.

| Area | Additions |
| --- | --- |
| Communication and AI agents | Classic Skype (`main.db`), Classic Teams desktop settings, Telegram Desktop main-log lifecycle markers, mIRC historic user-log sessions, Cline VS Code task-history message structure, OpenCode structured log severity (experimental, opt-in) |
| Cloud services and file transfer | Dropbox desktop sync profile, OneDrive local ODL log timestamps, Legacy Google Drive sync log timestamps, MEGAsync log structure, Syncthing folder configuration, FileZilla Client saved and recent server settings, rclone saved backend declarations (experimental, opt-in) |
| Password managers | KeePass 2 recent database references, KeePassXC recent vault state |
| Conferencing telemetry | Zoom autosaved QoS observations (experimental, opt-in) |

## Existing techniques, KAPE boundaries and privacy

- Added pinned KAPE target acquisition gates across cloud, chat, transfer, and password-store workers to enforce direct collection boundaries and prevent unintended sidecar staging.
- Hardened linked artifact labels in the desktop UI so private profile paths are hidden across KAPE-gated and sensitive artifact categories.
- Expanded Signal and Slack profile extraction and updated native worker fixtures for the current directory source API.

## Distribution

- Updated native builds for Linux, Windows, and macOS on x86-64 and ARM64, with parallelized vendor/packaging stages, stripped native worker binaries, and unified dependency caches.
- Check downloaded files against the release's `SHA256SUMS`. Windows packages are unsigned. macOS builds use ad-hoc signing, not a Developer ID signature.

[Full public source comparison](https://github.com/sealldeveloper/martyrdom/compare/v1.0.1...v1.0.2)
