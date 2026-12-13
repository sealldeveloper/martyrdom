# Windows Event Logs technique

`org.postmortem.windows.event-logs` is a read-only, bounded EVTX parser for the `postmortem.plugin/v1` worker protocol. It uses the maintained safe Rust [`evtx`](https://crates.io/crates/evtx) parser (MIT OR Apache-2.0) and does not load provider message DLLs, execute evidence, contact the network, or write to the case database.

## Selection and staging

The manifest selects case-insensitive `.evtx` files in `/Windows/System32/winevt/Logs/`. A source-root selector also supports an examiner selecting a saved `.evtx` file or a `Logs` directory directly (maximum depth two). The coordinator must stage only allocated regular files. The worker confirms regular-file status, honors explicit allocation/file-type metadata, skips zero-byte duplicates with `EMPTY_EVTX`, and caps each file at 4 GiB (2 GiB by default).

No companion files are required. EVTX logs are opened read-only through the crate's path parser.

## Outputs

Every successfully rendered record produces exactly one artifact by default:

| Artifact | Exact classification boundary |
| --- | --- |
| `os.event_log_record` | Any record not matching a specialized exact provider/Event ID pair |
| `os.logon_event` | `Microsoft-Windows-Security-Auditing` 4624, 4634, or 4647; `action` distinguishes logon/logoff |
| `os.account` | Security Auditing 4720, with `action=created` |
| `os.service` | Security Auditing 4697 or Service Control Manager 7045, with `action=installed` |
| `os.program_execution` | Security Auditing 4688 or Microsoft-Windows-Sysmon 1 |
| `os.rdp_session` | TerminalServices LocalSessionManager 21-25 or RemoteConnectionManager 1149 |
| `os.device_connection` | A small known PnP/DriverFrameworks/Partition event-ID set **and** an explicit USB/USBSTOR/WPDBUSENUM or VID/PID identifier in record data |
| `os.system_time_change` | Security Auditing 4616 or Microsoft-Windows-Kernel-General 1 |

Specialization is conservative: channel names, filenames, free text, or a current machine hostname never substitute for the exact historical provider and Event ID in the record. The original `computer`, channel, provider, event ID, event record ID, and event data remain attached to the specialized artifact.

`includeBaseEventForSpecialized=true` may be used for compatibility exports, but defaults to `false` to avoid duplicate raw-plus-semantic artifacts.

## Preserved fields and provenance

The parser preserves, when present:

- EVTX header `EventRecordID` as a JSON **string**;
- XML `EventRecordID`, provider name/GUID, channel, computer, event ID/qualifiers, level, version, task, opcode, keywords, correlation IDs, execution process/thread IDs, and system user SID;
- bounded scalar `EventData` and `UserData` fields;
- conservative aliases for subject/target account identifiers, logon metadata, process/parent process, command line, network endpoint, RDP session, service, and device fields;
- recovered-record state when explicit record recovery is enabled.

Each artifact has record-level provenance (`source`, source object ID, parser/version, `EventRecordID` locator) and a `provenance.fields` map from normalized attributes to exact rendered-XML JSON paths, for example `$.Event.EventData.TargetUserName`. The worker deliberately omits full rendered XML and localized message blobs.

## Timestamp contract

All recognized EVTX times are stored only in canonical `attributes.timestamps.<role>` objects. Each includes:

- exact raw source string;
- exact `sourceField` JSON path;
- `epoch`, `unit`, `precision`, and `timezone`;
- `normalizedUtc` only when conversion is valid.

The primary `Event.System.TimeCreated@SystemTime` is `timestamps.event_created`. Event-specific fields such as `PreviousTime`, `NewTime`, and `UtcTime` receive independent roles. Windows seven-digit fractional precision is retained. Invalid or timezone-ambiguous values stay visible as raw values and are not projected to the top-level `timestamp`. Timestamp-like fields are omitted from the generic `event_data` map to avoid a second raw copy.

## Bounds and cancellation

Defaults (all configurable downward or up to hard limits):

- 2 GiB input;
- 1,000,000 records and artifacts per file;
- 512 scalar event fields per record;
- 64 KiB per scalar field;
- 1,000 recoverable record/chunk parse errors;
- 56 MiB protocol output per input, inside a 64 MiB process-wide hard boundary;
- progress every 1,000 records.

The stdin reader sets cancellation immediately while parsing is underway. The worker checks cancellation between every record. Field-limit omissions, parse failures, zero-byte inputs, and partial output are explicit warnings. At the output limit the worker emits `PARTIAL_OUTPUT_LIMIT` and a `complete` frame with `partial=true`; it never silently truncates output.

Configuration keys are `maxInputBytes`, `maxRecords`, `maxArtifacts`, `maxEventFields`, `maxFieldBytes`, `maxParseErrors`, `progressInterval`, `maxOutputBytes`, `includeBaseEventForSpecialized`, `recoverRecords`, and `validateChecksums`.

## Security and limitations

- Network access is disabled in the manifest.
- Provider message DLL rendering is intentionally unsupported. The parser reports structural fields, not localized display messages.
- Arbitrary EventData may include private usernames, paths, addresses, or command lines; artifacts are marked `private`. No special claim is made that arbitrary provider payloads are secret-free.
- No execution claim is made from a filename or channel alone. Process execution specialization requires Security 4688 or Sysmon 1.
- USB classification requires both a known provider/Event ID pair and a concrete USB identifier.
- Corrupt chunks are warned and skipped until the configured parse-error bound. Existing successfully emitted records remain a documented partial prefix if a hard bound is reached.
- JSONL protocol artifacts are used for coordinator compatibility. Large deployments should retain the existing scheduler output bound or add Arrow negotiation without changing these logical schemas.

## Tests and release validation

Synthetic rendered-record fixtures cover generic events and the logon, service, process, RDP, USB, account, and system-time classifications. Tests also cover exact provenance, timestamp precision/invalidity, duplicate suppression, allocation/regular-file gates, zero-byte handling, malformed files, manifest selectors, and protocol framing.

```bash
cargo test --locked --manifest-path techniques/windows-event-logs/Cargo.toml
techniques/windows-event-logs/release-validate.sh
```

For read-only live corpus validation, point `EVTX_CORPUS` at the prepared corpus. The validator checks 11,932 expected allocated records across Application, Security, System, Program Inventory, BITS, and an empty firewall log; it also checks representative Security event counts and 27 System 7045 service installs.

```bash
EVTX_CORPUS=/tmp/postmortem-windows-corpus \
  techniques/windows-event-logs/release-validate.sh
```
