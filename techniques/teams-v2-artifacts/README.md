# Microsoft Teams v2 (MSIX WebView2) Cache Technique (`org.martyrdom.chat.teams-v2`)

Standalone, opt-in Martyrdom forensic technique (`martyrdom.plugin/v1`) for offline analysis of New Microsoft Teams (MSIX / WebView2) IndexedDB LevelDB caches (`Packages/MSTeams_8wekyb3d8bbwe/LocalCache/Microsoft/MSTeams/EBWebView/Default/IndexedDB/https_teams.microsoft.com_0.indexeddb.leveldb/`).

## Capabilities

- **Bounded Pure-Rust LevelDB + Snappy Parser**:
  - Reads staged `CURRENT` and same-directory `.ldb`, `.sst`, and `.log` companions.
  - Rejects symlinks on primary, explicit companions, and sibling LevelDB members.
  - Hard-bounded to `<= 256 MiB` total input, `<= 100,000` scanned records, `<= 8 MiB` per LevelDB block/record, and `<= 64 MiB` JSONL output.
  - Pure-Rust Snappy decompression and masked CRC32C verification.
  - Forensic tombstone preservation: live records later deleted by higher-sequence LevelDB tombstones are preserved with `deleted: true`, `deletion_source: "leveldb_tombstone"`, and `tombstone_sequence`.
- **Chromium Blink V8 `SerializedScriptValue` & JSON Decoder**:
  - Decodes UTF-8 JSON records, Chromium Blink/V8 `SerializedScriptValue` objects (`0xFF <ver>` with one-byte Latin-1, UTF-8, and UTF-16LE strings, nested objects, dense/sparse arrays, maps, sets, numbers, dates, and back-references), and Snappy-wrapped IndexedDB values.
  - Falls back to bounded embedded JSON and V8 key-value recovery when unknown Blink host-object tags are present.
- **Normalized Chat Artifact Outputs** (`category: "communications"`, `sensitivity: "private"`, `app: "Microsoft Teams v2 (MSIX WebView2)"`):
  - `chat.message`: Messages from `replychain` / `messages` stores (including `messageMap`), HTML sanitized to `body_text` with bounded `body_html`, RFC 3339 UTC timestamp normalization, edit/delete markers, and `properties.emotions` reactions.
  - `chat.conversation`: Threads and conversations from `conversations` store (`threadProperties.topic`, `type`, `members`, `lastMessageTime`).
  - `chat.contact`: People and users from `people` / `users` stores (`mri`, `displayName`, `email` / `userPrincipalName`, `jobTitle`, `tenantId`).
  - `chat.call`: Call logs and `Event/Call` messages (JSON and `<partlist>` XML payloads: `callId`, `callDirection`, `callState`, `duration`, `participants`, `startTime`).
  - `chat.attachment`: File metadata from `properties.files` (`fileName`, `fileType`, validated HTTP/HTTPS `objectUrl` preserved verbatim, `itemId`, `fileSize`, `recovered: false`).

## Verification

```bash
python3 scripts/techniques.py validate teams-v2-artifacts
CARGO_TARGET_DIR=/home/n/src/m/target/techniques RUSTFLAGS="-D warnings" \
  cargo check --manifest-path techniques/teams-v2-artifacts/Cargo.toml --offline --all-targets
CARGO_TARGET_DIR=/home/n/src/m/target/techniques \
  cargo test --manifest-path techniques/teams-v2-artifacts/Cargo.toml --offline --all-targets
```
