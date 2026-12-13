# Windows Thumbnail Cache technique

`org.postmortem.windows.thumbcache` is a read-only `postmortem.plugin/v1`
file technique for Windows Explorer `thumbcache_*.db` databases. It emits one
`media.thumbnail_cache_entry` artifact per allocated cache entry and marks the
row with `semantic_type: os.thumbnail_cache` and
`evidence_kind: windows_thumbcache`. It does not emit a duplicate semantic row.

## Coverage

- Cache database versions **20, 21, 26, 28, 30, 31, and 32** (Windows Vista
  through Windows 10/11 layouts).
- Database version, cache-type index/name, header size, first-entry offset,
  first-available-entry offset, and the stored entry count when that format has
  one.
- Entry index, 64-bit entry hash/ID, UTF-16LE identifier, entry/padding/data
  sizes, stored CRC-64 values, Vista extension, and modern stored width/height
  fields.
- SHA-256 over every non-empty cached payload without copying payload bytes to
  JSON.
- Bounded structural validation of BMP, PNG, and JPEG containers. Valid rows
  include detected MIME type and dimensions. PNG chunk CRCs are checked; BMP
  file/DIB/pixel bounds are checked; JPEG marker/segment/frame bounds and the
  SOI/EOI envelope are checked. Unrecognized or malformed payloads remain
  metadata rows and are never promoted as valid raster content.
- Exact entry, identifier, and data byte offsets and lengths in provenance.
- Windows profile name/path when the evidence path contains `/Users/<name>/` or
  `/Documents and Settings/<name>/`.

The format stores no canonical per-entry timestamp. Artifacts therefore omit
`timestamp` and state `timestamp_basis: thumbnail cache entries do not store a
canonical timestamp`. The technique does not invent a time from filesystem
metadata or cache ordering. `thumbcache_idx.db` is explicitly skipped with a
warning because it contains index records rather than cached raster payloads.

The parser follows the public libyal format specification and the additional
Windows 8 layout/version observations in Thumbcache Viewer:

- <https://github.com/libyal/libwtcdb/blob/main/documentation/Windows%20Explorer%20Thumbnail%20Cache%20database%20format.asciidoc>
- <https://github.com/thumbcacheviewer/thumbcacheviewer/blob/master/thumbcache_viewer_cmd/thumbcache_viewer_cmd.cpp>

## Selection

The manifest uses a case-insensitive `thumbcache_` basename prefix plus `.db`
extension and scopes normal discovery to
`/AppData/Local/Microsoft/Windows/Explorer/`. A bounded source-root selector
supports deliberate imports of an Explorer cache directory. The signature is
still checked before parsing; names alone are never trusted.

## Bounds and cancellation

| Configuration | Default | Hard maximum |
| --- | ---: | ---: |
| `maxInputBytes` | 1 GiB | 4 GiB |
| `maxEntries` | 1,000,000 | 4,000,000 |
| `maxIdentifierBytes` | 64 KiB | 1 MiB |
| `maxThumbnailBytes` | 64 MiB | 256 MiB |
| `maxDimension` | 65,535 px | 1,000,000 px |
| `progressInterval` | 1,000 entries | 100,000 entries |

The database is streamed with checked seeks rather than loaded as one buffer.
Each entry must fit the allocated cache range exactly; header, identifier,
padding, and data sizes must sum to the declared entry size. Large payloads
above `maxThumbnailBytes` are streamed through SHA-256 without allocation or
raster validation. Cancellation is checked before I/O, between entries, and in
64 KiB payload chunks. Output rows contain no cached image bytes, arbitrary
binary blobs, original image paths, or host staging paths.

## Derived-file boundary

This implementation is intentionally **metadata-only**. The current API
coordinator's derived-file allowlist contains only Embedded Extraction and
PhotoRec, and its accepted relationships are limited to `archive_member` and
`carved_from_unallocated`. It does not provide this technique a controlled
`outputDirectory`; a `derived_file` frame from this worker would be rejected.
The worker therefore advertises `derived_file: false`, never writes thumbnail
bytes, and sets `materialization: metadata_only` and
`derived_file_emitted: false` on artifacts.

A future coordinator change must explicitly:

1. allow `org.postmortem.windows.thumbcache` to receive a fresh private output
   root;
2. accept a dedicated relationship such as `thumbnail_cache_preview`;
3. containment-, symlink-, size-, count-, SHA-256-, and source-byte-range-
   validate every claim;
4. use coordinator-generated names rather than identifiers or original paths;
5. preserve the parent database and exact entry data offset/length; and
6. remove unclaimed/partial output before scheduling safe derived images for
   downstream processing.

Until all of that exists, the cached raster is described and hashed but is not
materialized.

## Protocol

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}
{"type":"input","input_id":"cache-1","staged_path":"/staging/thumbcache_256.db","metadata":{"source_path":"/Users/Alex/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db"}}
{"type":"finish"}
```

The worker emits `ready`, `progress`, `artifact`, optional `warning`/`error`,
and `complete` JSONL frames. It never emits `derived_file` with the current
coordinator contract.

## Tests and validation

```sh
python3 ../../scripts/techniques.py validate org.postmortem.windows.thumbcache
cargo fmt --check
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo build --release --all-targets
```

Synthetic fixtures cover every supported database header layout, Windows 7 and
modern entries, BMP/PNG/JPEG validation, an opaque payload, empty entries,
exact offsets, truncation at every byte, cancellation, limits, index skipping,
protocol errors, taxonomy, and the absence of derived-file frames. The optional
read-only live-corpus test validates the prepared E01 cache set at
`/tmp/postmortem-windows-corpus` (or `POSTMORTEM_WINDOWS_CORPUS`). The known
corpus contains 201 allocated entries: 139 empty, 42 BMP, 10 PNG, and 10 JPEG;
all 62 raster payloads pass bounded structural validation.
