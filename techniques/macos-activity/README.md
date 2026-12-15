# macOS Activity and Privacy

`org.martyrdom.macos.activity` is a bounded, cancellable, network-disabled file-mode technique for activity evidence not owned by `macos-system`.

## Evidence

| Input | Artifact | Interpretation |
|---|---|---|
| `._*` | `os.appledouble`, `os.extended_attribute` | AppleDouble sidecar summary and embedded ATTR records. The inferred target name is not evidence of existence or execution. |
| `.DS_Store` | `os.ds_store_entry` | Finder metadata references, not evidence of deletion or current existence. |
| `com.apple.LaunchServices.QuarantineEventsV2` | `os.quarantine_event` | LaunchServices download/quarantine record, including agent and recorded URLs. It is not proof the file executed. |
| user or system `TCC.db` | `os.privacy_consent` | TCC policy state for a client/service. It is not proof that the protected resource was accessed. |
| `knowledgeC.db` | `os.timeline_activity` | Recognized CoreDuet `ZOBJECT` fields and time roles. Streams vary by OS release; the parser does not infer user intent. |
| `.fseventsd/<16-hex-digit log>` | `os.fsevent` | Per-volume archival file-system notification records with raw on-disk flags, event ID and path, not per-event timestamps or proof of file existence. |
| `*.savedState/windows.plist` | `os.application_state` | Persisted Cocoa window titles, frames, application identity/version, and bounded UI state. No precise execution timestamp is claimed. |

The technique deliberately does not duplicate accounts, applications, launch items, shell history, mounts, or recent-item evidence already handled by `macos-system`. It also does not guess at `data.data` or `window_*.data` NSKeyedArchiver payloads.

## FSEvents disk logs

The existing FSEvents reader handles raw and concatenated gzip-member disk-log pages (`1SLD`, `2SLD`, `3SLD`), with a 64 MiB compressed **and** decompressed ceiling, record/text/artifact limits, and gzip CRC validation before emitting records. It now rejects marker files and unrelated nested paths even if selected by the broader `.fseventsd/` manifest selector. Every record retains the original event ID, 32-bit flag mask, file/node ID for DLS2/3, and the DLS3 extra field as `dls3_extra_raw` (its meaning is unconfirmed). Page-header unknown data remains `page_header_unknown_raw`. The bounded `disk_flag_names` list interprets only documented **on-disk** bits; `unknown_flags_raw` retains all remaining bits, and neither flag naming nor a delete/rename notification establishes a completed deletion, move, present-day file state, or process responsible. Recorded paths are evidence only: never resolved. Raw files have byte-offset provenance; gzip sources use uncompressed offsets because the record's compressed byte offset cannot be established without a member index. No event time exists in these records; the artifact timestamp stays absent and a log-file modification time must not be promoted to the event time. Multi-byte paths not valid UTF-8 are rejected, not lossy-decoded; unsupported signatures and damaged pages fail closed.

Format reference: [libyal's on-disk FSEvents disk-log specification](https://github.com/libyal/dtformats/blob/main/documentation/MacOS%20File%20System%20Events%20Disk%20Log%20Stream%20format.asciidoc) (working reverse-engineered document, not an Apple guarantee); DLS3 extra-field semantics are deliberately not inferred.

## Finder metadata

AppleDouble v1/v2 parsing reads only the staged sidecar (64 MiB maximum, 4,096 descriptors and 4,096 attributes). It reports Finder flags, printable type/creator codes, resource fork ranges and valid header geometry, and absolute xattr value ranges. Only flat Finder tag arrays (up to 256 strings) and structured quarantine fields are decoded from ATTR values. Other values, including provenance blobs and URLs, remain opaque. No native attributes or adjacent files are consulted.

Only the staged `.DS_Store` is read (64 MiB maximum). The parser follows the Bud1 allocator's DSDB tree, including internal records, without scanning slack or following filenames. It limits traversal to 65,536 block slots and 32 child levels, rejects overlapping blocks, and records absolute byte offsets and lengths. `display_value` shows scalar values as text, `dutc` as a raw integer (no event timestamp), and opaque blobs by length only.

## SQLite safety

SQLite evidence is header-checked and copied into a private temporary directory with recognized `-wal` and `-shm` companions. Symlinks and non-regular components are rejected. The copy is bounded and cancellation-aware. SQLite opens the copy with `READ_ONLY`, `NO_MUTEX`, `query_only=ON`, and `trusted_schema=OFF`. Only explicitly recognized tables and columns are selected, identifiers are quoted, rows/artifacts/text are bounded, and binary columns are represented only by byte length.

## Time semantics

LaunchServices and KnowledgeC floating-point dates are retained raw and normalized as Apple CF Absolute Time (seconds since `2001-01-01T00:00:00Z`). TCC `last_modified` is retained raw and normalized as Unix seconds. Each normalized value records source field, epoch, unit, and UTC basis. Saved-state plist records have no top-level timestamp because the file contains no defensible per-window event time.

## Privacy and limitations

Quarantine URLs, TCC clients/services, window titles, and KnowledgeC strings may be sensitive. They are emitted as evidence rather than silently redacted. TCC schema meanings and KnowledgeC streams vary by macOS release; unknown fields are not guessed. `auth_value` receives only the documented broad mapping (`0` denied, `2` allowed, `3` limited; `1` remains unknown-or-prompt). No unified-log message reconstruction, Spotlight index parsing, deleted-row recovery, encrypted database recovery, or arbitrary keyed-archive deserialization is performed.

## Configuration

`maxInputBytes`, `maxArtifacts`, `maxRecords`, `maxTextBytes`, `maxPlistDepth`, and `progressInterval` are configurable below hard ceilings. Exceeding a bound fails closed.

## Validation

```bash
./release-validate.sh
MARTYRDOM_MACOS_ACTIVITY_CORPUS="$HOME/Documents/CTFs/26-icc/an-apple-adventure" cargo test --test live_corpus -- --nocapture
```

The referenced CTF corpus contains real binary `windows.plist` files under `Library/Saved Application State`. Set `MARTYRDOM_MACOS_ACTIVITY_ALLOW_ZERO=1` only when intentionally testing a corpus with no supported files.
