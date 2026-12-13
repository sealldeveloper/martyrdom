# Windows Resource Usage and Timeline

`org.postmortem.windows.usage` is a bounded, cancellable, file-mode Postmortem technique. The executable is `postmortem-windows-usage`. It covers the underlying Windows Server User Access Logging (SUM), SRUM and Windows Timeline evidence classes exposed by Autopsy 4.23, without claiming parity with every Autopsy-derived inference or black-box module field.

## Evidence covered

- `ActivitiesCache.db` is parsed directly with SQLite opened read-only and `query_only=ON`. The database and recognized `-wal`/`-shm` companions are first copied with cancellation and byte bounds into a private temporary directory, so SQLite never writes beside staged evidence. Recognized `Activity` and `ActivityOperation` rows produce `os.timeline_activity`.
- `SRUDB.dat` is an ESE database. The Rust process deliberately does **not** guess at ESE pages. It uses a separately installed, capability-probed `postmortem-libesedb-adapter` and accepts only its bounded JSONL export. Supported SRUM rows produce `os.application_usage`, `os.resource_usage`, and `os.network_usage`.

- `Windows/System32/LogFiles/SUM/*.mdb` (including Current and archived databases) uses the same offline ESE adapter and `srumAdapterPath` configuration, byte/row/artifact limits, timeout and cancellation. Preserve the original directory in `source_path` or `sourcePath` when staging. Arbitrary standalone MDBs are not selected.

SUM emits one private `os.user_access_logging` per `CLIENTS` row with a valid unsigned `TotalAccesses` (`total_accesses`, decimal string) or a usable timestamp. UTC priority: `LastAccess` → `FirstAccess` → `InsertDate` (`lastAccess`, `firstAccess`, `inserted`); insertion is not proof of first use. Zero times and unparseable values are omitted. Supply integer FILETIME, modern Unix timestamps or ISO text, not opaque binary dates. No per-day reconstruction, identity resolution, client address, role, credential or free-text columns are emitted. The trusted adapter may write other columns to the private temporary export; protect temporary storage. Export size is checked after adapter completion, not a disk quota. Unsupported tables are ignored; empty results produce `SUM_NO_SUPPORTED_USAGE_ROWS`.

All types include `timestamps` (possibly empty) and `execution_inference: false`. Usage accounting is not proof that an application executed at a particular instant. SRUM artifacts include `execution_inference: false` and `evidence_scope: usage-accounting`.

## Honest ESE boundary

No ESE backend is bundled. If the adapter is absent, cannot attest libesedb read-only operation, times out, fails, writes a symlink, exceeds a configured limit, or emits malformed JSONL, the SRUM or SUM input fails closed with `ESE_BACKEND_UNAVAILABLE`, `ESE_ADAPTER_ERROR`, or `ADAPTER_TIMEOUT`. `ActivitiesCache.db` parsing remains fully available and does not invoke an adapter.

The adapter path is selected, in order, from:

1. start configuration `srumAdapterPath`;
2. `POSTMORTEM_LIBESEDB_ADAPTER`;
3. `postmortem-libesedb-adapter` on `PATH`.

The process is launched directly (never through a shell), receives fixed arguments, has proxy environment variables removed, and is killed on cancellation or timeout. It must be a trusted local adapter. The technique cannot independently prove OS-level network isolation of a child process, so orchestration must retain the manifest's `network: false` sandbox.

### Adapter protocol

Capability probe:

```text
postmortem-libesedb-adapter probe --protocol postmortem.libesedb-adapter/v1
```

The sole stdout JSON value must contain:

```json
{
  "protocol": "postmortem.libesedb-adapter/v1",
  "backend": "libesedb",
  "backendVersion": "20240420",
  "capabilities": ["export-jsonl-v1"],
  "safeReadOnly": true
}
```

Export:

```text
postmortem-libesedb-adapter export \
  --protocol postmortem.libesedb-adapter/v1 \
  --input /staged/SRUDB.dat \
  --output /private-temp/srum.jsonl \
  --max-records 1000000
```

Each output line is one table row:

```json
{"table":"SruDbIdMapTable","row":1,"columns":{"IdIndex":10,"IdBlob":"C:\\Windows\\app.exe"}}
```

`columns` may also be named `values`. Scalars remain JSON scalars. Binary values use `{"encoding":"hex|base64","data":"..."}`. A typed adapter value may use `{"value":...,"type":"..."}`. The adapter must preserve table names, row numbers, 64-bit integers, and raw timestamp values exactly. The parser resolves SRUM application and user indexes through `SruDbIdMapTable`, including binary Windows SIDs and UTF-16 application identifiers.

## Artifact contract

All artifact categories are neutral `data`. Every 64-bit row identifier and counter is emitted as a decimal string. A top-level `timestamp` is present only when a source value was normalized to UTC.

Raw and interpreted time evidence is under canonical semantic roles:

```json
"timestamps": {
  "recorded": {
    "raw": "133444736001234567",
    "sourceField": "TimeStamp",
    "epoch": "windows_filetime",
    "unit": "100ns",
    "precision": "100ns",
    "timezone": "UTC",
    "normalizedUtc": "2023-11-14T22:13:20.123456700Z"
  }
}
```

Each artifact carries `source_table`, string `source_row_id`, and a provenance locator such as `sqlite:table=Activity;rowid=1` or `ese:table={GUID};row=44`. Payload and clipboard contents from ActivitiesCache are not emitted; only their byte lengths are recorded. Adapter stderr is never copied into protocol error text. These boundaries avoid copying high-risk content while preserving useful structural evidence.

## Selectors

The manifest uses case-insensitive, path-aware selectors for:

- `Windows/System32/sru/SRUDB.dat`
- `Windows/System32/LogFiles/SUM/*.mdb`
- per-user `AppData/Local/ConnectedDevicesPlatform/**/ActivitiesCache.db`

Tightly depth-bounded source-root selectors support explicit standalone evidence files without turning the technique into a basename-only whole-image scan.

## Bounds and cancellation

Configuration keys are `maxInputBytes`, `maxAdapterOutputBytes`, `maxArtifacts`, `maxRecords`, `maxTextBytes`, `maxRecordBytes`, `maxIdMapEntries`, `progressInterval`, `adapterTimeoutSeconds`, and `srumAdapterPath`. All numeric values have hard ceilings. SQLite selects only recognized columns and payload lengths. Adapter stdout/stderr are drained but retained only to 64 KiB each; JSONL records, output size, row count, ID-map entries, artifacts, and text are bounded. Cancellation is checked between rows and while the external process runs.

## Validation

```bash
./release-validate.sh
```

Set `POSTMORTEM_WINDOWS_USAGE_CORPUS` to a directory containing extracted `SRUDB.dat`, `Windows/System32/LogFiles/SUM/*.mdb` and/or `ActivitiesCache.db` files for optional live-corpus parsing. The test reports zero matches honestly and skips when no corpus is configured. E01 mounting/extraction is outside this file-mode technique.
