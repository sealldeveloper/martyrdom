# Linux systemd Journal Analysis

`org.postmortem.linux.journal` streams bounded records from native systemd journal files into normalized Postmortem artifacts.

## Parsing boundary

The journal container format is intentionally accessed through the host systemd project's fixed executable, `/usr/bin/journalctl`. On `start`, the technique fails closed unless the executable identifies itself as systemd and advertises `--file`, `--output-fields`, and JSON output. It never searches `PATH`, invokes a shell, reads the live journal, or uses the network. Each invocation receives exactly one staged `--file` path.

Only a fixed allow-list of standard journal fields is requested and retained. Unknown fields are not copied. JSON records and individual fields have independent byte bounds; oversized records are discarded with a warning. Binary values are represented only as a bounded hexadecimal prefix. The adapter's stderr is bounded to 64 KiB.

## Outputs

| Type | Conservative classification |
| --- | --- |
| `os.audit_event` | Audit transport or explicit audit metadata/producer. |
| `os.authentication_event` | Recognized authentication/authorization producer or explicit PAM/login message. |
| `os.service_event` | systemd producer with unit context or a lifecycle message. |
| `os.system_log_event` | All other valid journal entries. |

The technique emits one artifact per source journal entry; it does not duplicate a specialized entry as a generic event.

## Time and provenance

`__REALTIME_TIMESTAMP` is retained as raw decimal microseconds and normalized to UTC at the artifact top level. `__MONOTONIC_TIMESTAMP` remains raw because it is boot-relative. `_BOOT_ID`, `__CURSOR`, source evidence path, fixed adapter path, and observed adapter version are retained. No local-time interpretation is invented.

## Configuration

- `maxInputBytes` (default 2 GiB)
- `maxRecords` and `maxArtifacts` (default 250,000)
- `maxRecordBytes` (default 512 KiB)
- `maxFieldBytes` (default 16 KiB)
- `progressInterval` (default 1,000)

Cancellation kills the active adapter process and stops emission.

## Validation

```bash
cargo test --manifest-path techniques/linux-journal/Cargo.toml
python3 scripts/techniques.py validate techniques/linux-journal

sample=/path/to/system.journal
printf '%s\n' \
  '{"type":"start","protocol":"postmortem.plugin/v1","run_id":"live","config":{"maxRecords":100}}' \
  "{\"type\":\"input\",\"input_id\":\"journal\",\"staged_path\":\"$sample\",\"metadata\":{\"source_path\":\"/var/log/journal/.../system.journal\"}}" \
  '{"type":"finish"}' | target/debug/postmortem-linux-journal
```
