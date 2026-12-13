# Microsoft Defender Logs technique

`org.postmortem.windows.defender` is a read-only `postmortem.plugin/v1`
file technique for bounded Microsoft Defender Antivirus support text logs. Its
binary is `postmortem-windows-defender`.

## Scope and ownership

The manifest selects only `MPLog-*.log` and `MPDetection-*.log` below the
case-insensitive logical path
`/ProgramData/Microsoft/Windows Defender/Support/`. The parser independently
requires coordinator `source_path` metadata matching that directory and those
file names; a generic or renamed `.log` file fails closed.

The technique emits:

- `os.security_product_event` for service lifecycle, product versions,
  platform/signature updates, Security Center status, and Defender protected
  path denials;
- `analysis.scan_event` for explicitly logged scheduled, skipped, started,
  completed, or cancelled scans; and
- `analysis.malware_finding` only for explicit threat/detection records.

Windows Defender Operational EVTX is deliberately excluded because it belongs
to `org.postmortem.windows.event-logs`. `MpWppTracing-*.bin`, `MpDiag.bin`,
CacheManager data, quarantine ResourceData/Entries, and other opaque or
protected binary stores are not selected, decrypted, heuristically decoded, or
reported as findings. Their format/version/cryptographic context cannot be
established safely from these staged bytes alone.

## Timestamp honesty and provenance

A timestamp at the beginning of a record is normalized only when it is valid
RFC 3339 and has an explicit trailing `Z`. The artifact retains the raw value,
`timezone: UTC`, and the normalization basis. `Started On MM-DD-YYYY ...`
service headers have no offset, so their raw value is retained with
`timezone: unknown` and no top-level timestamp. Filename dates and sandbox
file times are never treated as event times.

Every artifact includes the exact source path, source object ID when supplied,
format, source line locator, and original encoded byte offset/length. UTF-8,
UTF-16LE, and UTF-16BE text are supported. The real implementation sample is
UTF-16LE.

## Detection records

`MPDetection` records are processed as blank-line-delimited bounded blocks.
Only allowlisted labels are emitted: threat/detection name and ID, severity,
category, action, status, resource/path, detection source, user, and process.
A block without an explicit threat/detection name produces no finding. In
particular, MPLog statistics such as `Threat:0,0,0` are never interpreted as a
malware finding.

Paths, users, and process names are private evidence, so artifacts use
`sensitivity: private`. The worker performs no network access.

## Protocol example

```json
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}
{"type":"input","input_id":"defender-log","object_id":"file-7","staged_path":"/sandbox/log-7","metadata":{"source_path":"C:/ProgramData/Microsoft/Windows Defender/Support/MPLog-20250513-172834.log"}}
{"type":"finish"}
```

The worker emits newline-delimited `ready`, `progress`, `artifact`, optional
`warning`/`error`, and `complete` frames.

## Bounds

| Configuration | Default | Hard maximum |
| --- | ---: | ---: |
| `maxInputBytes` | 16 MiB | 64 MiB |
| `maxLines` | 100,000 | 1,000,000 |
| `maxRecords` | 10,000 | 100,000 |
| `maxLineBytes` | 64 KiB | 256 KiB |

Cancellation is checked before and during reads, line decoding, classification,
and detection-block parsing. Inputs must be regular files. Oversized inputs,
lines, malformed text, and unsupported paths fail closed.

## Validation

```sh
cargo fmt --check
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release
./scripts/validate.sh
```

The fixtures cover service, update, scan, protected-path, and threat records.
When available, tests also parse the original sample at:

`~/Documents/CTFs/25-l3ak/wifight/KAPEOUT/C/ProgramData/Microsoft/Windows Defender/Support/MPLog-20250513-172834.log`

That sample is opened read-only and currently yields service/security-product
and scan-scheduling records, with no false malware finding from zero-valued
threat statistics.
