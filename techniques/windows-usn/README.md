# Windows NTFS USN Journal technique

`org.postmortem.windows.usn` is a read-only `postmortem.plugin/v1` file
technique for the NTFS Update Sequence Number journal data stream
`$Extend/$UsnJrnl:$J`. Its executable is `postmortem-windows-usn`; its sole
output type is `fs.usn_record`.

## Coverage

- Validates and parses `USN_RECORD_V2` and `USN_RECORD_V3` envelopes.
- Streams the journal instead of loading it into memory, including bounded
  scanning across sparse zero ranges.
- Preserves the USN, FILETIME, 64-bit V2 file references, V3 128-bit file IDs,
  parent references, security ID, reason/source masks, file attributes, and
  record/field byte locations.
- Preserves every raw 64-bit numeric field as a decimal string. V3 128-bit IDs
  retain the exact on-disk byte order as hex plus decimal low/high 64-bit words.
- Emits canonical `attributes.timestamps.journal_recorded` metadata with the
  exact decimal FILETIME, source field, epoch, unit, precision, timezone, and
  normalized UTC only when conversion is valid. The top-level timestamp is
  only the valid normalized projection.
- Decodes reason, source, and file-attribute flags while retaining raw and
  unknown masks.
- Exposes conservative lifecycle fields named `*ReasonPresent`. In particular,
  `fileDeleteReasonPresent` reports only that `USN_REASON_FILE_DELETE` was set;
  it is **not** a claim that the file is currently deleted.
- Reports old/new rename-name roles without pairing records or inventing a full
  path.

A USN record contains a filename and parent file reference, not a trustworthy
standalone full path. Every artifact therefore has `filenameScope:
"basename-only"` and `pathResolved: false`. Path reconstruction requires a
separately acquired and correlated NTFS `$MFT` snapshot and is deliberately
outside this technique.

## Selection and the ADS coordinator seam

The manifest is intentionally fail-closed. It matches only these
case-insensitive logical representations of the `$J` data stream:

1. path suffix `/$Extend/$UsnJrnl:$J`;
2. basename `$UsnJrnl:$J` under `/$Extend/`; or
3. basename `$J` under a materialized `/$Extend/$UsnJrnl/` stream directory.

It does **not** select `$Max`, the unnamed `$UsnJrnl` data attribute, generic
files named `$J`, source-root files, or `*-slack`. If the acquisition/catalog
layer does not enumerate NTFS alternate/system data streams, this technique
must receive zero matches. The coordinator must first expose and stage the
actual `$J` stream with one of the logical paths above; the parser never opens
a volume, mutates evidence, guesses an ADS, or substitutes `$Max`.

The coordinated live E01 catalog contains `$Extend`, but exposes no
`$UsnJrnl`, `$J`, or stream row. This is an explicit coordinator/TSK catalog
stream-enumeration gap, not evidence that the journal is absent from the source.
Release validation therefore records an honest zero-match result rather than
substituting another NTFS log or claiming live parsing coverage. Synthetic V2/V3
fixture validation remains primary until the catalog can enumerate and stage the
actual `$J` data stream.

## Conservative validation

Each record must have:

- an 8-byte-aligned, bounded record length;
- a supported V2/V3 version (V4 envelopes are safely skipped with a warning);
- version-correct fixed-field ranges;
- an even, bounded filename length and in-record filename offset; and
- strictly valid UTF-16LE filename data.

Zero-filled sparse ranges are skipped only on 8-byte boundaries. At the first
malformed non-zero candidate, parsing stops. A validated prefix may be emitted
as partial output, but the parser does not scan forward through corrupt bytes
or possible slack looking for record-like data. If the first candidate is
malformed, the input fails with no artifacts.

## Bounds and cancellation

Start-message configuration may lower these limits:

| Configuration | Default | Hard maximum |
| --- | ---: | ---: |
| `maxInputBytes` | 64 GiB | 256 GiB |
| `maxRecords` | 250,000 | 5,000,000 |
| `maxRecordBytes` | 64 KiB | 1 MiB |
| `maxFilenameBytes` | 4 KiB | 64 KiB |
| `maxOutputBytes` | 120 MiB | 127 MiB |

The manifest additionally caps selected input streams at 64 GiB. Record and
filename allocations are bounded before allocation. Arithmetic is checked.
Cancellation is checked before I/O, on every record, and during sparse-range
scanning. Output uses a per-input budget with reserved space for terminal
protocol frames.

## Protocol

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}
{"type":"input","input_id":"usn-1","staged_path":"/staging/usn-journal-j","metadata":{"source_path":"/$Extend/$UsnJrnl:$J"}}
{"type":"finish"}
```

The plugin emits newline-delimited `ready`, `progress`, `artifact`, optional
`warning`/`error`, and `complete` frames.

## Build and validate

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
./scripts/validate.sh
```

The suite covers V2 and V3 records, sparse padding, exact 64/128-bit values,
canonical FILETIME metadata, lifecycle wording, protocol behavior,
cancellation, configuration bounds, and fail-closed handling that refuses to
resynchronize into synthetic slack. The validation script checks both the
repository manifest schema and the emitted artifact schema.
