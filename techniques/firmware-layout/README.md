# Firmware layout characterization

`org.postmortem.firmware.layout` is a bounded, file-mode Postmortem worker that characterizes firmware images and embedded storage signatures without extracting or executing content.

## Evidence emitted

The worker emits only metadata and exact byte ranges:

- `firmware.image`
  - validated ESP-IDF partition tables;
  - ESP application image headers at byte zero or at a validated ESP application partition offset;
  - U-Boot legacy `uImage` headers with a valid header CRC and bounded payload.
- `firmware.partition`
  - validated ESP-IDF partition entries, including type, subtype, label, image offset, size, flags, and encryption flag.
- `storage.filesystem_signature`
  - SquashFS v4 superblocks with internally consistent version, block size, and declared bounds;
  - UBI erase-counter headers with valid version and aligned VID/data offsets;
  - JFFS2 node headers with valid length and header CRC;
  - CPIO `newc`/`crc` headers with a bounded, NUL-terminated first entry.

A magic value by itself is not enough. Each detector applies format-specific structural and image-bound checks before emitting an artifact. This intentionally trades some damaged-image recall for lower false-positive rates.

## Trust and safety properties

- Inputs must be coordinator-staged regular files.
- No network access, subprocesses, extraction, decompression, mounting, or execution occurs.
- The staged file size, scanned byte window, read chunk, candidate matches per format, emitted artifacts, JSONL output, and runtime are all bounded.
- Signature scanning is streaming and keeps only a 128-byte overlap plus bounded candidate offsets in memory.
- Every artifact records the logical evidence source, parser/version, detection method, total bytes examined, and exact header/table byte range.
- Cancellation is cooperative during scanning and candidate validation.
- If `maxScanBytes` is smaller than the staged file, the worker emits `SCAN_TRUNCATED`, marks `scan_complete: false`, and does not validate headers outside the scanned window.
- Candidate and artifact truncation are disclosed through `MATCH_LIMIT` and `ARTIFACT_LIMIT` warnings.
- The worker does not claim that a signature is mounted, recoverable, bootable, or free from corruption.

## Configuration

The `start.config` object accepts:

| Key | Default | Hard maximum | Meaning |
|---|---:|---:|---|
| `maxInputBytes` | 512 MiB | 2 GiB | Reject larger staged files before scanning. |
| `maxScanBytes` | 128 MiB | 512 MiB | Maximum prefix examined for signatures. |
| `scanChunkBytes` | 1 MiB | 4 MiB | Streaming read buffer. |
| `maxArtifacts` | 1,024 | 4,096 | Maximum artifacts per input. |
| `maxMatchesPerFormat` | 128 | 1,024 | Maximum candidate offsets retained for each signature family. |
| `progressIntervalBytes` | 16 MiB | 512 MiB | Progress-frame interval. |

Invalid or out-of-range values fail before the worker emits `ready`.

## Coverage limitations

- This is a characterization technique, not a source adapter or firmware extractor.
- ESP partition parsing currently covers standard 32-byte ESP-IDF entries and the normal terminator/MD5-entry boundary. It does not verify a partition-table MD5 record.
- ESP application characterization reads only the fixed image header; it does not walk segment bodies or verify the application checksum/hash.
- UBI findings identify valid erase-counter headers. They do not reconstruct volumes or infer erase-block size.
- JFFS2 reporting is node-based and capped; it does not reconstruct a filesystem.
- CPIO reporting validates the first entry at each detected archive start; it does not enumerate members.
- Signatures beyond `maxScanBytes` are deliberately not reported.

## Development and verification

```bash
cargo test --all-targets
```

The committed synthetic fixture contains an ESP partition table/application header and validated SquashFS, CPIO, UBI, JFFS2, and U-Boot header structures. `expected/synthetic-firmware.json` records the expected offsets and counts.

A read-only local validation against a 4 MiB ESP32 flash sample detected one partition table, three bounded partitions (`nvs`, `phy_init`, and `factory`), and the application image header at the validated factory offset. The sample itself and its bytes are not included in this package.

The schemas in `schemas/` document version 1 of all three artifact types.
