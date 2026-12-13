# Windows Prefetch technique

`org.postmortem.windows.prefetch` is a read-only
`postmortem.plugin/v1` file technique for Windows Prefetch execution evidence.
It emits one `os.prefetch_execution` artifact per valid `.pf` input and marks
that artifact with `semantic_type: os.program_execution` and
`evidence_kind: prefetch`, plus common `program`, `platform`, and `run_count`
attributes. This supplies the coordinated execution semantic without emitting a
second duplicate UI row.

## Coverage

- SCCA Prefetch format versions **17, 23, 26, 30, and 31**.
- Header executable name, Prefetch hash, declared size, format version, and run
  count.
- Every stored last-run FILETIME slot (one slot on v17/v23, eight slots on
  v26/v30/v31), preserving decimal and hexadecimal raw values plus normalized
  UTC.
- Best-effort executable path recovery only when a filename string's basename
  exactly matches the header executable name (ASCII case-insensitive).
- Filename/dependency strings, per-volume device path, volume creation FILETIME,
  serial number, and directory strings.
- Windows 8.1+ `MAM` containers using pure-Rust Xpress-Huffman decompression via
  `xpress-huffman`. Optional MAM CRC-32 is checked before decompression.
- Exact field and string byte locations. For compressed inputs, field locations
  explicitly use the `decompressedPrefetch` coordinate space and also identify
  the physical compressed payload range; they do not claim a false one-to-one
  compressed-byte mapping.

Prefetch is evidence that Windows maintained execution-related cache state. The
artifact reports the stored run count and run timestamps; it does not infer a
user, command line, process lifetime, or causal relationship to referenced
DLLs/files.

## Selection

The primary selector is a case-insensitive `.pf` extension under
`/Windows/Prefetch/`. A bounded source-root selector supports a coordinator that
stages an explicitly selected Prefetch directory as the source root. Files such
as `*.pf-slack` do not match the `.pf` extension selector.

## Bounds and fail-closed behavior

Defaults can be lowered with start-message configuration:

| Configuration | Default | Hard maximum |
| --- | ---: | ---: |
| `maxInputBytes` | 16 MiB | 64 MiB |
| `maxDecompressedBytes` | 64 MiB | 128 MiB |
| `maxReferencedPaths` | 50,000 | 250,000 |
| `maxVolumes` | 128 | 1,024 |
| `maxDirectoryStrings` | 50,000 | 250,000 |
| `maxStringBytes` | 64 KiB | 1 MiB |

All arithmetic and byte ranges are checked. Counts are bounded before
allocation. Cancellation is checked before I/O, before and after decompression,
and throughout string/volume loops. Unsupported MAM algorithms, CRC failures,
truncated output, unsupported versions, and malformed ranges produce explicit
warnings/errors and no partial artifact.

The Xpress-Huffman dependency is cross-platform, forbids unsafe code, documents
bounds-checked decoding, and returns structured errors for corrupt streams.
Decompressed output size is taken from the MAM header, capped before allocation,
and required to match exactly.

## Protocol

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}
{"type":"input","input_id":"pf-1","staged_path":"/staging/APP.EXE-12345678.pf","metadata":{"source_path":"/Windows/Prefetch/APP.EXE-12345678.pf"}}
{"type":"finish"}
```

The plugin emits `ready`, `progress`, `artifact`, optional `warning`/`error`, and
`complete` frames as newline-delimited JSON.

## Build and validate

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
./scripts/validate.sh
```

The test suite includes synthetic fixtures for every supported format, a real
MAM/Xpress-Huffman test vector, truncation coverage, cancellation, unsupported
compression, manifest checks, and an end-to-end protocol test.

`expected/e01-release-validation.json` records a read-only release-binary run
against five allocated Prefetch files from the coordinated E01 validation
corpus. All five parsed with zero warnings. Raw E01-derived files are not
committed.

## Known boundaries

- The Prefetch path hash is reported, not reverse-calculated or used to invent a
  command line.
- MFT file-reference arrays are range-validated and described by offset/length,
  but are not promoted to paths because that requires the corresponding NTFS
  metadata.
- Referenced filename strings are preserved as stored. Device paths are not
  resolved, mounted, contacted, or rewritten to drive letters.
- Companions are not needed for this file format and are ignored.
