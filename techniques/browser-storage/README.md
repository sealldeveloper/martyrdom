# Browser Web Storage technique

Yandex Browser is automatically selected under documented Windows `AppData/Local/Yandex/YandexBrowser/User Data/`, macOS `Library/Application Support/Yandex/YandexBrowser/`, and Linux `.cache/yandex-browser/` roots, with an immediate `Default` or numeric `Profile N` child. Auto-selectors cover only legacy Chromium SQLite/`.localstorage` files; modern LevelDB and Yandex-specific storage require explicit staging and compatible format evidence.

`martyrdom-browser-storage` is a standalone, read-only `martyrdom.plugin/v1` worker for browser Local Storage and Session Storage. It emits normalized `web.storage` artifacts and does not modify evidence, use the network, decrypt protected data, or emit opaque blob bodies.

## Supported inputs

### SQLite Web Storage

- Firefox legacy `webappsstore.sqlite` / `webappsstore2` (`scope`, key, value, secure and owner metadata).
- Firefox modern origin-local `storage/.../ls/data.sqlite` (`database` + `data`). The parser accepts this only when the evidence path contains both `/storage/` and `/ls/`, or explicit `browser_family=firefox` metadata is supplied.
- Chromium/WebKit/Safari `.localstorage`, `localstorage.sqlite3`, or equivalent explicitly staged SQLite databases containing a recognized `ItemTable`, `Records`, or `items` key/value schema.
- SQLite databases are opened with read-only, no-mutex, query-only and untrusted-schema settings. Normal adjacent WAL/SHM companions remain visible when the coordinator stages them with their original names.

### Chromium LevelDB Web Storage

- Chromium-family Local Storage LevelDB log records and legacy/uncompressed or Snappy-compressed `.ldb`/`.sst` tables.
- Chromium-family Session Storage `namespace-*` and `map-*` records.
- Explicitly staged Chromium `Local Extension Settings/<32-character a-p extension ID>/` LevelDB directories or `.log`/`.ldb`/`.sst` members: `chrome.storage.local` UTF-8 property keys and JSON value type/byte length, with extension ID and profile provenance. Extension values are **always redacted**, including nested JSON, since benign-looking property names can conceal credentials. Deleted keys are retained as tombstone metadata. This uses a distinct key decoder; it does not interpret extension records as origin-prefixed web local storage.
- LevelDB log fragmentation, WriteBatch sequence numbers, deletions, CRC32C checks, table block handles, restart arrays and raw Snappy blocks are decoded with hard bounds.
- When a complete staged LevelDB directory or complete member set is supplied, records are reconciled by user key and highest sequence number. Current tombstones are retained as `deleted=true` artifacts.

The manifest deliberately does **not** globally select `CURRENT`, `.log`, `.ldb`, or `.sst`: those names are common outside browser storage, and scheduling one member at a time cannot reliably reconcile the complete database. Until the coordinator can stage a path-constrained LevelDB directory as one input, invoke this worker with an explicitly staged directory/member set whose source path is under a known `Local Storage`, `Session Storage`, or canonical `Local Extension Settings/<extension ID>` root. `companions` may carry additional staged LevelDB members. A manually staged individual member is supported, but obsolete values in other unstaged members cannot be reconciled. **Extension storage is not automatically discovered or scheduled by the current manifest/coordinator.** A complete manually staged directory/member set is required for a defensible current-state interpretation; this parser does not reconstruct LevelDB MANIFEST version sets.

The manifest selectors that are enabled are path-constrained to Firefox profile roots or browser-specific Local Storage roots. Modern Firefox `data.sqlite` remains supported by the worker but is not auto-selected, both because the basename is generic and because the bundled Firefox technique already emits the same records.

## Output and sensitivity

Every artifact includes:

- browser family/name, profile name/path and original source path where available;
- `storage_type` (`local_storage` or `session_storage`), origin/host, key, record state and storage engine;
- bounded textual value metadata (`value_bytes`, encoding, character count and truncation state);
- SQLite table/row/schema provenance, or LevelDB member, byte offset, entry index, sequence and exact key hex provenance;
- sensitivity `sensitive`.

Values are capped (`maxValueBytes`, default 8 KiB; hard maximum 64 KiB). Keys that look like credentials, passwords, bearer/JWT/session tokens, API/private keys, or card data are emitted with length/presence metadata and `value_redacted=true`, never the value. Non-text blobs are marked opaque and are never base64/hex dumped. Compressed Firefox values that this worker does not understand are marked compressed/opaque rather than guessed or decompressed.

## Bounds and cancellation

Defaults are 250,000 artifacts, 2 GiB per file, 4 GiB across a staged LevelDB set, 128 MiB of collected LevelDB state, 16 MiB per LevelDB logical record/block, 4,096 LevelDB members, and 256 MiB protocol output. Configuration values can only reduce or increase these within compiled hard maxima. The stdin reader observes `cancel` concurrently; parsing checks cancellation between SQLite rows, log records, table blocks and emitted artifacts. Malformed checksums, fragments, blocks, schemas and unsupported compression produce bounded warning frames.

## Deliberate exclusions

- IndexedDB object stores, V8/structured-clone deserialization, IndexedDB blob files and origin-private file systems.
- LevelDB deleted-record carving beyond live table/log entries, MANIFEST version-set reconstruction, repair, compaction or lock acquisition.
- Chromium `Sync Extension Settings`, `Extension State`, extension IndexedDB, Firefox extension-origin stores, service-worker caches, Cache Storage bodies and browser HTTP cache bodies. Their different key/value formats are not inferred from `chrome.storage.local` records.
- Decryption, credential recovery, token validation, arbitrary blob export and unallocated-space carving.

## Overlap and integration

The bundled Firefox browser technique (currently v0.2) already parses `webappsstore.sqlite` and modern origin-local `data.sqlite` into `web.storage`. If this standalone package is added to the application catalog, it should initially be disabled by default or scheduled only for inputs not handled by the Firefox worker. Exact source/member, table/key, row/sequence and parser provenance is retained so coordinator-side deduplication can be added without discarding evidential context.

## Development

```bash
cargo test --all-targets
cargo check --all-targets
```

Synthetic fixtures cover Chromium Local Storage and Session Storage logs, extension-owned `chrome.storage.local` LevelDB records (including nested-secret redaction, tombstones and strict path guards), LevelDB tables, Firefox legacy/modern SQLite, Safari/WebKit SQLite, sensitive-value redaction, truncation, cancellation, selector safety and JSONL protocol behavior.
