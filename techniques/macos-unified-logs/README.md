# macOS Unified Logs (`org.martyrdom.macos.unified-logs`)

Standalone, offline, opt-in Martyrdom forensic technique package for parsing Apple macOS Unified Logging `.tracev3` binary log streams with optional `timesync` and `uuidtext` companion resolution.

## Forensic Scope

Parses `.tracev3` chunk streams commonly located under `/private/var/db/diagnostics/{Persist,Special,Signpost,HighVolume}/*.tracev3` or exported `.logarchive` directories:

- `0x00001000` (`HeaderChunk`): Mach timebase numerator/denominator, reference continuous time, wall-clock timestamp, timezone offset, boot UUID, OS build, and hardware model.
- `0x00006001` (`CatalogChunk`): UUID table, subsystem/category string table, and process info entries (unique PID, PID, EUID, main/DSC/extra UUIDs, subsystem mappings).
- `0x00006003` (`SimpleDump`): standalone log records with inline subsystem and message payloads.
- `0x00006004` (`FirehoseChunk`): firehose tracepoints (log, activity, signpost, trace, loss), continuous time delta, thread ID, format string offset, log level, inline public/private data items, and message formatting.
- `0x0000600b` (`OversizeChunk`): oversized log payloads correlated by data reference.
- `0x0000600d` (`ChunkSet`): Apple LZ4 (`bv41` / `bv4-` / `bv4$`) compressed sub-chunk containers decompressed with a bounded pure-Rust LZ4 block decoder.

## Optional Companion Resolution

When present as explicit companions or under sibling `timesync` / `uuidtext` directories (subject to strict non-symlink, regular-file, and size bounds):

- `timesync` (`0xbbb0` boot records and `0x20bb` sync records) refines Mach continuous time to RFC 3339 UTC timestamp conversion for matching boot UUIDs.
- `uuidtext` (`0x66778899`) resolves format strings by UUID and offset and extracts process executable paths.

When companions are absent, the parser degrades gracefully using `HeaderChunk` timestamps and inline tracepoint item summaries.

## Outputs and Protocol

Speaks `martyrdom.plugin/v1` JSONL over stdin/stdout and emits `macos.unified_log` artifacts (`category: "system"`, `sensitivity: "private"`) with full provenance (`source`, `input_id`, `operation`, `parser`, `parser_version`, `sha256`, `offset`).

### `start.config` Options

- `maxInputBytes`: maximum `.tracev3` file size in bytes (default and hard cap: `134217728` / 128 MiB).
- `maxDecompressedChunkBytes`: maximum decompressed byte size per `0x600d` ChunkSet (default: `16777216` / 16 MiB, hard cap: `67108864` / 64 MiB).
- `maxEvents`: maximum `macos.unified_log` events emitted per input (default: `100000`, hard cap: `250000`).
- `maxMessageBytes`: maximum UTF-8 byte length per formatted message (default and hard cap: `16384` / 16 KiB).

## Security Boundaries

- Offline only (`network: false`), no external subprocesses, `#![forbid(unsafe_code)]`.
- Rejects symlinks and non-regular files on both primary `.tracev3` inputs and any `timesync`/`uuidtext` companions.
- Bounds input size, decompressed chunk size, event count, message size, inbound frames, and protocol stdout (64 MiB).
