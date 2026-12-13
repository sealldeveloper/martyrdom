# Android system activity

`org.postmortem.android.activity` is an opt-in, file-mode Postmortem technique for high-value Android activity that is not emitted by the core Android account, communications, package-install, Wi-Fi, browser, or location parser.

## Inputs and outputs

| Input | Output | Boundary |
|---|---|---|
| `calendar.db` under an Android Calendar Provider path | `mobile.calendar_event` | Emits event, calendar, and reminder records. Epoch values are normalized as UTC instants while the stored event timezone and all-day flag remain explicit. Recurrence strings are retained, not expanded. |
| `/data/system/package-usage.list` version 1 | `mobile.application_usage` | Emits packages with at least one non-zero usage timestamp. Slots and their ordering are preserved, but release-dependent slot meanings are deliberately not guessed. |
| Media Provider `internal.db` / `external.db` | `media.file_record` | Emits `files` index metadata: paths, names, MIME, size, owner package, volume, bucket, timestamps, dimensions, location, and state flags when present. Media bytes and SQLite BLOBs are never emitted. |
| `healthconnect.db` | `mobile.health_record` | Discovers tables ending `_record_table` with a row ID and point/interval time. Common provenance columns are normalized; remaining non-BLOB scalar columns are retained under `measurements` using their exact database names. Units and integer enumeration labels are not guessed. |

Health records are marked `restricted`; calendars are `sensitive`. The technique does not parse credentials, application-private payload databases, media contents, Health Connect UUID/dedupe BLOBs, exercise-route child tables, or arbitrary SQLite databases named `internal.db` or `external.db` outside a Media Provider path.

## SQLite safety

The staged database and recognized `-wal` / `-shm` companions are copied to a fresh private temporary directory. The copied main database is made read-only and opened with SQLite `mode=ro`, `query_only=ON`, `trusted_schema=OFF`, and a bounded busy timeout. Original evidence is never opened by SQLite and is never modified. The parser discovers tables and columns before building quoted queries, so absent version-specific columns become omitted attributes rather than guessed values.

Inputs, directory fan-out, artifact count, output bytes, text size, and protocol progress are bounded. Cancellation is checked between files, tables, and rows. Symlinks are not followed.

## Protocol example

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"example","config":{"maxArtifacts":10000}}
{"type":"input","input_id":"usage","staged_path":"/staging/package-usage.list","metadata":{"source_path":"data/system/package-usage.list"}}
{"type":"finish"}
```

## Development

```bash
cargo test --all-targets --locked
cargo build --release --locked
```

## Read-only real-sample validation

Validated against `~/Documents/CTFs/25-Kashi/donotredeem` through the release JSONL binary on 2026-12-11. The source files were passed only as staged inputs; SQLite parsing occurred from temporary copies.

| Sample | Result |
|---|---:|
| `data/data/com.android.providers.calendar/databases/calendar.db` | valid supported schema; 0 current rows |
| `data/system/package-usage.list` | 77 `mobile.application_usage` records |
| `data/data/com.google.android.providers.media.module/databases/internal.db` | 221 `media.file_record` records |
| `data/data/com.google.android.providers.media.module/databases/external.db` | 32 `media.file_record` records |
| `data/system_ce/0/healthconnect/healthconnect.db` | 40 recognized `_record_table` schemas; 0 current record rows |

All five invocations exited successfully with no parser error frames or warnings. Counts describe these samples only and are not completeness claims for other Android releases.
