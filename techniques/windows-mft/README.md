# Windows NTFS Master File Table

`org.postmortem.windows.mft` is an offline `postmortem.plugin/v1` file worker. `technique.json` selects `$MFT` by basename and `.mft` by suffix, case-insensitively. Stage a raw table, not a disk image. No network, companions, filesystem traversal, data extraction, secret or credential parsing. The reader buffers one FILE slot at a time; it skips `$DATA` and other unrelated attribute values, including resident payloads. Names and source paths are evidence and may themselves be sensitive.

```sh
cargo build --release --locked --offline -j1
cargo test --release --locked --offline -j1
```

Run `target/release/postmortem-windows-mft` with newline-delimited JSON on stdin, for example:

```jsonl
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"demo","config":{"maxRecords":100}}
{"type":"input","input_id":"1","staged_path":"/staged/example.mft","metadata":{"sourcePath":"/$MFT"}}
{"type":"finish"}
```

## Output

One `fs.mft_record` per accepted slot, including unallocated and extension records. See `schemas/fs.mft_record.v1.json` for the artifact inside the protocol frame. No cross-record joins, path reconstruction, carving, or inference of deletion time.

- Index, absolute record offset, allocated and used lengths, link count, flags, in-use and directory bits, first attribute and USA offsets (record-relative), USA count, verified status and inferred sector size.
- File, base and parent references: decimal raw value, record number and sequence. Older headers without a record number use the slot index.
- Resident `standardInformation` (nullable) and all local `fileNames`: absolute attribute offsets, flags and independent created, modified, MFT changed and accessed timestamps. Each time retains decimal FILETIME plus UTC (null for zero or outside four-digit years). Top-level timestamp uses SI modification time when available. Names include namespace number and parent reference; malformed UTF-16 uses replacement characters.
- Provenance includes source path, optional object ID, parser and schema versions, format, locator and byte range.

## Limits and recovery

| Start config | Default | Maximum |
| --- | ---: | ---: |
| maxInputBytes | 64 GiB | 256 GiB (manifest selects through 64 GiB) |
| maxRecords | 250,000 slots | 5,000,000 |
| maxRecordBytes | 64 KiB | 64 KiB |
| maxFilenameBytes | 510 | 510 |
| maxOutputBytes | 120 MiB/input | 127 MiB/input |

Supply integers in bytes or slots. Manifest limits: 128 MB memory, 1800 seconds, 128 MB output. Worker reserves 64 KiB of the 128 MiB process output budget for control frames. Oversize inputs are rejected. Check `complete.stats.partial` and warnings: slot or output caps stop the stream early, often before a large table is exhausted.

The first FILE header must establish a power-of-two stride of at least 512 bytes. USA trailers must match before in-memory restoration (512, 1024, 2048 or 4096 byte sectors). Zero slots count toward the slot cap. Bad slots are skipped at fixed alignment, with up to 32 detailed warnings; incomplete tails are reported. Synthetic protocol tests exercise USA restoration, multiple names, payload exclusion, corruption, truncation and limits.
