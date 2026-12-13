# macOS Activity and Privacy

`org.postmortem.macos.activity` is a bounded, cancellable, network-disabled file-mode technique for activity evidence not owned by `macos-system`.

## Evidence

| Input | Artifact | Interpretation |
|---|---|---|
| `._*` | `os.appledouble`, `os.extended_attribute` | AppleDouble sidecar summary and embedded ATTR records. The inferred target name is not evidence of existence or execution. |
| `.DS_Store` | `os.ds_store_entry` | Finder metadata references, not evidence of deletion or current existence. |
| `com.apple.LaunchServices.QuarantineEventsV2` | `os.quarantine_event` | LaunchServices download/quarantine record, including agent and recorded URLs. It is not proof the file executed. |
| user or system `TCC.db` | `os.privacy_consent` | TCC policy state for a client/service. It is not proof that the protected resource was accessed. |
| `knowledgeC.db` | `os.timeline_activity` | Recognized CoreDuet `ZOBJECT` fields and time roles. Streams vary by OS release; the parser does not infer user intent. |
| `*.savedState/windows.plist` | `os.application_state` | Persisted Cocoa window titles, frames, application identity/version, and bounded UI state. No precise execution timestamp is claimed. |

The technique deliberately does not duplicate accounts, applications, launch items, shell history, mounts, or recent-item evidence already handled by `macos-system`. It also does not guess at `data.data` or `window_*.data` NSKeyedArchiver payloads.

## Finder metadata

AppleDouble v1/v2 parsing reads only the staged sidecar (64 MiB maximum, 4,096 descriptors and 4,096 attributes). It reports Finder flags, printable type/creator codes, resource fork ranges and valid header geometry, and absolute xattr value ranges. Only flat Finder tag arrays (up to 256 strings) and structured quarantine fields are decoded from ATTR values. Other values, including provenance blobs and URLs, remain opaque. No native attributes or adjacent files are consulted.

Only the staged `.DS_Store` is read (64 MiB maximum). The parser follows the Bud1 allocator's DSDB tree, including internal records, without scanning slack or following filenames. It limits traversal to 65,536 block slots and 32 child levels, rejects overlapping blocks, and records absolute byte offsets and lengths. `display_value` shows scalar values as text, `dutc` as a raw integer (no event timestamp), and opaque blobs by length only.

## SQLite safety

SQLite evidence is header-checked and copied into a private temporary directory with recognized `-wal` and `-shm` companions. Symlinks and non-regular components are rejected. The copy is bounded and cancellation-aware. SQLite opens the copy with `READ_ONLY`, `NO_MUTEX`, `query_only=ON`, and `trusted_schema=OFF`. Only explicitly recognized tables and columns are selected, identifiers are quoted, rows/artifacts/text are bounded, and binary columns are represented only by byte length.

## Time semantics

LaunchServices and KnowledgeC floating-point dates are retained raw and normalized as Apple CF Absolute Time (seconds since `2001-01-01T00:00:00Z`). TCC `last_modified` is retained raw and normalized as Unix seconds. Each normalized value records source field, epoch, unit, and UTC basis. Saved-state plist records have no top-level timestamp because the file contains no defensible per-window event time.

## Privacy and limitations

Quarantine URLs, TCC clients/services, window titles, and KnowledgeC strings may be sensitive. They are emitted as evidence rather than silently redacted. TCC schema meanings and KnowledgeC streams vary by macOS release; unknown fields are not guessed. `auth_value` receives only the documented broad mapping (`0` denied, `2` allowed, `3` limited; `1` remains unknown-or-prompt). No unified logs, FSEvents, Spotlight, deleted-row recovery, encrypted database recovery, or arbitrary keyed-archive deserialization is performed.

## Configuration

`maxInputBytes`, `maxArtifacts`, `maxRecords`, `maxTextBytes`, `maxPlistDepth`, and `progressInterval` are configurable below hard ceilings. Exceeding a bound fails closed.

## Validation

```bash
./release-validate.sh
POSTMORTEM_MACOS_ACTIVITY_CORPUS="$HOME/Documents/CTFs/26-icc/an-apple-adventure" cargo test --test live_corpus -- --nocapture
```

The referenced CTF corpus contains real binary `windows.plist` files under `Library/Saved Application State`. Set `POSTMORTEM_MACOS_ACTIVITY_ALLOW_ZERO=1` only when intentionally testing a corpus with no supported files.
