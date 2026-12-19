# macOS Spotlight (`store.db` / `.store.db`) Technique

Offline, opt-in Martyrdom forensic technique (`org.martyrdom.macos.spotlight`) for parsing macOS Spotlight Store-V2 index databases (`store.db` and `.store.db`).

## Evidence Sources

- `**/.Spotlight-V100/**/store.db`
- `**/.Spotlight-V100/**/.store.db`
- Standalone staged `store.db` / `.store.db` files up to depth 4 under a source root

## Supported Format Features

- 4096-byte Spotlight Store-V2 (`8tsd`) header validation, block0 handling, and offset bounds checks
- Property table blocks (`0x00000011`) mapping property IDs to types, multivalue flags, and Spotlight attribute names
- Category, localized string, and index table blocks (`0x00000021`, `0x00000041`, `0x00000081`)
- Metadata record blocks (`0x00000009`):
  - Uncompressed records
  - Zlib-compressed blocks (bounded decompression via `flate2`)
  - LZ4-compressed blocks (pure-Rust bounded decoder supporting Apple `bv41` framed chunks and raw LZ4 blocks)
  - Graceful `UNSUPPORTED_COMPRESSION` warnings for LZFSE/LZVN (`bvx2`, `bvxn`, `bvx1`, `bvx-`) blocks without aborting the database
- Apple Spotlight prefix-coded variable-length integer (varint) records, delta-encoded property IDs, Mac Absolute Time (`2001-01-01T00:00:00Z`) to RFC 3339 UTC conversion, and cycle-safe / depth-capped (`<= 128`) full path reconstruction

## Outputs

Emits `macos.spotlight_entry` artifacts (`category: "filesystem"`, `sensitivity: "private"`) with file metadata, timestamps, origin URLs (`kMDItemWhereFroms`), authors, email addresses, bounded extra properties, orphan/deletion status, and per-block SHA-256 provenance.

## Limitations

- LZFSE (`bvx2`) and LZVN (`bvxn`) compressed metadata blocks are not decompressed; a warning is emitted per skipped block while remaining blocks continue to parse.
- Strictly bounded to protect against decompression bombs, cyclic inode chains, and oversized inputs (defaults: 256 MiB input, 16 MiB decompressed block, 100,000 records, 64 MiB protocol output).
