# Browser HTTP cache metadata

Yandex Browser paths under its documented Windows `AppData/Local/Yandex/YandexBrowser/User Data/`, macOS `Library/Application Support/Yandex/YandexBrowser/`, and Linux `.cache/yandex-browser/` roots are attributed only with an immediate `Default` or numeric `Profile N` directory. The selector covers only legacy Chromium `Cache/data_0`–`data_3`; modern simple/LevelDB caches and Yandex-specific layouts remain unsupported. technique

`org.martyrdom.browser.cache` is a standalone, read-only `martyrdom.plugin/v1` JSONL worker for bounded browser HTTP-cache metadata. It emits `web.cache` artifacts and never emits response bodies, request bodies, cookies, authorization headers, encrypted cache blocks, or arbitrary serialized payloads.

## Supported evidence

| Browser/cache format | Current manifest discovery | Parsed metadata |
|---|---|---|
| Chromium Simple Cache | Explicitly staged `*_0` input only; dynamic hashed filenames are not auto-selected by the current manifest | validated file header/footer, full URL derived from the key, SHA-256 of the exact key, format/key hashes, stream-0 metadata size, stream-1 response-body size, HTTP status and an allowlist of safe response headers |
| Chromium legacy blockfile | Exact narrow markers `data_0` … `data_3` under recognized Chromium-family cache paths, or directly inside a deliberately selected cache root; the parser additionally validates the Chromium blockfile magic/version before emitting anything | validated 8 KiB block header; conservative live 256-byte `EntryStore` records with inline keys, creation time, reuse/refetch counters, flags, four stream sizes and addresses |
| Firefox cache2 | Preferred: one explicitly grouped `cache2/index` primary plus allocated regular 40-hex `cache2/entries` companions from the same profile. A deliberately staged individual 40-hex entry remains supported for diagnostics. | current v13 index header/records plus plaintext v1-v4 entry metadata: full URL, SHA-256 key identifier, filename SHA-1 check, index/entry fetch counters and frecency, fetch/modify/expiration times, state flags, body presence/size, request method and allowlisted response metadata |
| Firefox legacy cache v1 | One explicitly grouped `Cache/_CACHE_MAP_` primary, all three allocated block files, and regular allocated nested `<5hex>[dm]<2hex>` companions from the same profile; slack/deleted/trash are excluded. | validated map header/records and allocation bitmaps; conservative `nsDiskCacheEntry` headers/keys/flattened metadata, fetch count, fetch/modify/expiration times, data size/location/presence, request method and allowlisted response metadata |
| Safari / MobileSafari CFURL cache | Exact, ASCII-case-insensitive `Cache.db` under recognized Safari cache paths, or directly inside a deliberately selected cache root; the parser requires the CFURL cache response schema before emitting records | `cfurl_cache_response` rows plus `isDataOnFS` and `length(...)` metadata from receiver/blob tables; request key, timestamp, partition, storage policy and payload/serialized-object lengths |

All records include `browser_family`, `browser`, `profile`, `profile_name`, `profile_path`, source context, parser identity, exact source row or byte-offset provenance, and sensitivity `private`. Metadata supplied by the coordinator takes precedence, preserving the original profile name across Firefox Local/Roaming split roots.

Every source timestamp follows `docs/BROWSER_ARTIFACT_TIMESTAMP_CONTRACT.md`: `attributes.timestamps.<semantic>.raw` is an exact JSON string accompanied by `sourceField`, `epoch`, `unit`, `precision`, and `timezone`; `normalizedUtc` is present only when conversion is defensible. Top-level `timestamp` is only a normalized convenience projection. Numeric Safari `time_stamp` encodings are retained as raw values with unknown semantics instead of being guessed.

## Manifest discovery boundary

The selector contract combines exact basenames, ASCII-case policy, byte ceilings, path qualifiers, and source-root scope. `Cache.db` is scheduled only under recognized Safari/MobileSafari cache locations or when it is a direct child of a deliberately selected cache directory. Chromium blockfile markers `data_0` … `data_3` require both a recognized Chromium-family profile location and a `Cache` path, unless the cache directory itself is the selected source root. Separator normalization covers Windows and POSIX source paths. This prevents unrelated same-name files elsewhere in a disk image from consuming the bounded technique-input quota.

The manifest cannot honestly select Chromium Simple Cache or every Firefox cache2 entry using only broad extension/MIME selectors: both use dynamic hash-derived basenames, have no distinctive extension, and are commonly reported as generic binary data. It therefore does **not** schedule the parser against every evidence file. The coordinator must use its reviewed cache-root grouping capability for Firefox cache2, described below; individual dynamic entries and Chromium Simple Cache remain available through deliberate protocol staging. Content/schema validation remains a second fail-closed layer for every selected input. Because `Cache.db` is also used by other Apple CFURL clients, callers must preserve the original source path and browser-profile context rather than relying on the basename alone for attribution.

## Firefox cache2 grouped staging contract

The preferred Firefox invocation is a single file-mode input whose primary `staged_path` is a controlled copy of `cache2/index`. `companions` contains only regular, allocated 40-hex files from that exact profile's `cache2/entries/` directory. Slack, deleted rows, `doomed/`, `trash/`, arbitrary siblings, legacy `Cache/`, and recursively discovered content are excluded.

The controlled staged layout and metadata are exact:

```json
{
  "staged_path": "/controlled/group/cache2/index",
  "companions": ["/controlled/group/cache2/entries/0123456789ABCDEF0123456789ABCDEF01234567"],
  "metadata": {
    "basename": "index",
    "source_path": "/original/profile/cache2/index",
    "browser": "Mozilla Firefox",
    "profile": "abc.default-release",
    "profile_path": "/original/profile",
    "cacheGroup": {
      "kind": "firefox-cache2",
      "sourceRoot": "/original/profile/cache2",
      "members": [
        {"role":"index","stagedPath":"/controlled/group/cache2/index","sourcePath":"/original/profile/cache2/index","size":69},
        {"role":"entry","stagedPath":"/controlled/group/cache2/entries/0123456789ABCDEF0123456789ABCDEF01234567","sourcePath":"/original/profile/cache2/entries/0123456789ABCDEF0123456789ABCDEF01234567","size":1234}
      ]
    }
  }
}
```

The parser fails closed unless declared members match `staged_path + companions` one-for-one, exactly one `index` exists, every entry is a 40-hex regular file under the controlled `entries/` directory, original paths match `sourceRoot`, and actual sizes match declared sizes. Duplicate, undeclared, traversal-bearing, cross-profile, or non-regular members are rejected. Member count is bounded by `maxArtifacts + 1` (hard maximum 1,000,001), aggregate staged bytes by `maxInputBytes` (hard 4 GiB), and each plaintext entry metadata block by `maxMetadataBytes` (hard 8 MiB).

Only initialized current-v13 index records matched to a declared entry are emitted. Dirty/encrypted index flags are warned and retained. Unsupported index versions fail rather than guessing record widths. Exact entry metadata offsets and related index-header/index-record offsets are present in provenance. The index trailing checksum is retained in evidence but not independently verified in this release.

## Firefox legacy v1 grouped staging contract

Older profiles use `Cache/`, not `cache2/`. The coordinator stages one primary `_CACHE_MAP_`, exactly `_CACHE_001_`, `_CACHE_002_`, and `_CACHE_003_`, and any regular allocated nested separate files. The exact group schema is `cacheGroup.kind = "firefox-cache-v1"`; each member contains `role`, `stagedPath`, `sourcePath`, `relativePath`, and `size`. Roles and relative paths are restricted to:

- `map`: `_CACHE_MAP_` (exactly one and the primary input);
- `block`: `_CACHE_001_`, `_CACHE_002_`, `_CACHE_003_` (exactly all three);
- `data`: `<hex>/<2hex>/<5hex>d<2hex>`;
- `metadata`: `<hex>/<2hex>/<5hex>m<2hex>`.

The controlled staged root preserves those relative paths. Every declared member must match `staged_path + companions` and `sourceRoot/relativePath` exactly, be a regular file of its declared size, and contain no traversal. `-slack`, deleted files, trash, unknown siblings, and cross-profile files are rejected or excluded before invocation.

The parser validates map version 1.5 through 1.19, the 276-byte header, 512–8192 record count, exact map length, 32-bucket usage, location reserved bits, all block allocation bits and bounds, 1–4 contiguous-block constraints, `nsDiskCacheEntry` version, variable key/metadata lengths, and NUL terminators. It emits only conservative live entries. Cached payload bytes are never read or emitted. Separate/block body locations are checked only for presence and bounded allocation metadata. Exact map-record and metadata-block/file offsets are recorded in provenance.

## Deliberate secret and payload boundary

The worker does **not** copy raw cache keys into output. It emits:

- a SHA-256 identifier of the exact key;
- the full URL derived from the key (including userinfo, query parameters, and fragments) when a valid HTTP/HTTPS URL is recognizable.

Only these HTTP response fields are allowlisted: status/version, `Content-Type`, numeric `Content-Length`, `Content-Encoding`, `Cache-Control`, `Date`, `Last-Modified`, `Expires`, and `Vary`. `Set-Cookie`, `Authorization`, `Location`, arbitrary headers, body bytes, and serialized request/response objects are never emitted. Safari SQLite BLOBs are queried only through `length(...)`.

Synthetic fixtures contain body and cookie-header canaries (asserted never to reach artifact or protocol output) alongside query-parameter URLs (asserted to be preserved verbatim).

## Format boundaries and unsupported variants

### Chromium Simple Cache

The parser handles the normal `_0` file layout:

`SimpleFileHeader + key + stream 1 + EOF1 + stream 0 + optional key SHA-256 + EOF0`.

It validates both magic values and all calculated offsets before reading the bounded stream-0 metadata. It does not read `_1` stream-2 files, sparse `_s` files, or response body bytes. CRC/key-hash presence is reported, but Chromium's CRC/key-hash algorithms are not reimplemented in this release.

### Chromium blockfile

Only block files whose validated header declares 256-byte blocks are candidates for `EntryStore` parsing. A record is emitted only when the allocation bitmap, normal state, bounded key length, contiguous allocation, NUL terminator, and recognizable HTTP(S) URL all agree. Other block sizes produce `BLOCKFILE_METADATA_ONLY`.

Long keys stored through `CacheAddr`, stream payload dereferencing, external `f_xxx` files, rankings-node `last_used`, sparse children, evicted/doomed entries, index recovery, and deleted/free block carving remain evidence-only. This avoids guessing across independent cache files without a complete companion set.

### Firefox

Plaintext cache2 entry metadata versions 1-4 are supported. Current v4 encrypted entry metadata produces `ENCRYPTED_CACHE2_METADATA` and no guessed artifact; no key recovery or decryption is attempted. Grouped index parsing supports the current network-endian v13 `CacheIndexHeader` and 45-byte `CacheIndexRecord` layout. The entry metadata hash and index trailing checksum are retained in evidence but are not independently verified in this release.

Legacy Firefox cache layouts using `Cache/_CACHE_MAP_`, `_CACHE_001_` … `_CACHE_003_`, and `d01`-style hashed data files are **not cache2**. They are parsed only through the explicit grouped v1 contract above. Supplying one legacy member without its complete group still produces `LEGACY_FIREFOX_CACHE_UNSUPPORTED`; the parser never treats it as cache2 or guesses across independent files.

### Safari

`Cache.db` is opened read-only with `query_only` and `trusted_schema=OFF`. The parser adapts to missing receiver/blob tables. It intentionally does not deserialize `response_object`, `request_object`, `proto_props`, or `user_info`, so status/MIME may be unavailable for Safari entries even though serialized metadata remains in evidence. External `fsCacheData` body resolution and deleted SQLite/WAL row carving are not implemented.

## Resource and cancellation behavior

Inputs are hostile and are never read wholesale unless the format's bounded metadata block requires it.

- hard input ceiling: 4 GiB;
- default artifact ceiling: 250,000; hard ceiling: 1,000,000;
- default/hard per-entry metadata ceiling: 8 MiB;
- key ceiling: 16 KiB;
- grouped Firefox members: `maxArtifacts + 1`, hard maximum 1,000,001;
- grouped Firefox aggregate staged bytes: `maxInputBytes`, hard 4 GiB;
- HTTP metadata inspection ceiling: 512 KiB;
- Firefox metadata element ceiling: 64 KiB / 2,048 pairs;
- Safari row scan ceiling: `maxArtifacts × 10`, clamped to 10,000–10,000,000;
- SQLite rows are streamed; cache bodies and SQLite BLOB values are not materialized;
- no directory, archive, object-graph, or recursive container traversal is performed, so parser depth is fixed;
- a stdin reader thread raises an atomic cancellation flag while parsing;
- protocol output is capped at 256 MiB in addition to manifest sandbox limits.

Supported start configuration fields are `maxArtifacts`, `maxInputBytes`, `maxMetadataBytes`, and `progressInterval`; all are clamped to hard bounds.

## Live legacy-cache validation

The grouped v1 parser was validated read-only against `/home/n/Downloads/2020JimmyWilson.E01`, profile `8pp14cbi.default`. The controlled group contained the allocated map, all three block files, and 55 regular hashed data files; slack was excluded. From 704 non-empty map records it emitted 250 conservative `web.cache` artifacts and skipped 454 ambiguous, stale, unallocated, truncated, version-mismatched, or bounds-invalid records. It reported 14 advisory metadata-location-copy mismatches retained after independent map/allocation/bounds validation and 88 absent or invalid payload relationships with `response_body_present=false`. All raw timestamp values were JSON strings, 161 block payload relationships validated, no body bytes were emitted, and no cookie/authorization output keys were present. The machine-readable summary is `expected/e01-legacy-validation.json`.

## Build, test, and run

```bash
cd techniques/browser-cache
cargo build --release
cargo test --all-targets
./target/release/martyrdom-browser-cache
```

Example exchange:

```jsonl
{"type":"start","protocol":"martyrdom.plugin/v1","run_id":"cache-1","config":{"maxArtifacts":250000}}
{"type":"input","input_id":"entry-1","staged_path":"/case/staging/0123456789abcdef_0","companions":[],"metadata":{"basename":"0123456789abcdef_0","source_path":"/Users/alice/AppData/Local/Google/Chrome/User Data/Default/Cache/Cache_Data/0123456789abcdef_0"}}
{"type":"finish"}
```

Stdout is reserved for `ready`, `progress`, `artifact`, `warning`, `error`, and `complete` JSONL frames. Diagnostics go to stderr.

## Fixtures

`fixtures/` contains redistributable synthetic evidence only:

- a valid and a truncated Chromium Simple Cache `_0` file;
- a valid 256-byte Chromium blockfile entry and a non-entry rankings blockfile;
- a plaintext Firefox cache2 v4 entry, a current-v13 grouped `index + entries/` fixture, an encrypted-metadata warning fixture, and a grouped legacy v1 map/block/data fixture;
- complete and partial Safari `Cache.db` schemas;
- canary body and cookie-header strings used to prove payload and sensitive-header exclusion, plus full query-parameter URLs.

`tests/parser.rs` covers all supported formats, timestamps/context/provenance, partial schemas, grouped legacy/cache2 staging, dirty maps, location-copy mismatches, allocation and reserved-bit failures, key/metadata bounds, invalid payload relationships, cancellation, and byte limits. `tests/protocol.rs` covers the executable JSONL exchange, cancellation frames, manifest declarations, and secret-canary exclusion.
