# DJI Drone Analyzer technique

`postmortem-dji-drone` is a read-only `postmortem.plugin/v1` worker for bounded DJI flight-track and media-metadata analysis.

Autopsy 4.23 documents its DJI Drone Analyzer as locating aircraft/controller `.DAT` files, processing them with DatCon, publishing extracted GPS content, and making the resulting path available to its geolocation and KML views. The Autopsy documentation names Phantom 3/4/4 Pro, Inspire 1/2, Mavic Pro, and Mavic Air media as its intended evidence sources. DatCon's own documentation is more specific: many newer onboard Mavic/Air/Mini logs are encrypted and cannot be decoded by DatCon. This technique therefore identifies exact supported structures and fails closed on unknown/encrypted record definitions instead of treating arbitrary `.DAT` bytes as telemetry.

## Supported evidence

### DJI DAT V1/V3 GPS records

The built-in parser recognizes:

- the legacy V1 record stream at byte 128, but only after CRC-valid DJI records and a supported GPS record are found;
- the `DJI_LOG_V3` marker at byte 242 and V3 record stream at byte 256;
- framed records beginning with `0x55`, DJI's reflected CRC-16 check (initial value `0x3692`), the little-endian record type/ticket fields, and ticket-byte XOR payload encoding; and
- GPS record type `0x0830` (`2096`), containing UTC date/time, WGS84 longitude/latitude, DJI-reported mean-sea-level height, and X/Y/Z velocity components.

It emits:

- one `drone.flight` summary with time range, bounds, altitude range, point count, track distance, and maximum horizontal speed; and
- one `geo.location` artifact per valid track point, including the raw DJI timestamp, normalized UTC timestamp when valid, coordinates, altitude, velocity, record offset/length/type, ticket number, and field-level provenance.

Every record must pass CRC validation. Invalid candidates are skipped with a bounded warning count. Impossible coordinates and non-finite telemetry are never emitted. If a valid DAT stream has no supported `0x0830` records, parsing ends with `UNSUPPORTED_VERSION` and emits no partial artifacts.

### DJI image metadata

For JPEG, TIFF, and DNG inputs, the worker requires either a DJI EXIF make value or the DJI XMP namespace. It extracts only a curated set of forensic fields:

- camera/aircraft model and available body/camera/device serial identifiers;
- capture timestamp, retaining the raw value and normalizing only an explicit offset or configured fallback;
- WGS84 latitude/longitude;
- absolute and takeoff-relative altitude;
- X/Y/Z flight speed;
- aircraft roll/yaw/pitch and gimbal roll/yaw/pitch;
- calibrated focal length/optical centre and RTK flags/standard deviations.

The worker emits `drone.media.capture` and, when valid coordinates are present, a related `geo.location` artifact. DJI XMP byte ranges and exact selected EXIF/XMP field names are recorded. Large image pixels, thumbnails, arbitrary XML fields, debug blobs, and unknown maker-note data are not copied to JSONL.

## Bounds, cancellation, and safety

- Network access is disabled and evidence is never modified.
- Only regular coordinator-staged files are read.
- DAT input defaults to 128 MiB and is hard-capped at 256 MiB.
- Media input defaults to 64 MiB and is hard-capped at 128 MiB.
- XMP packets default to 2 MiB and are hard-capped at 4 MiB, with a 100,000-event XML limit.
- Track output defaults to 50,000 points and is hard-capped at 200,000. The parser fails before emission if the track would exceed the configured limit.
- Reads are chunked and cancellation is checked before/during I/O, during record scanning, and before each artifact emission.
- stdout is reserved for protocol frames; diagnostics are bounded by the coordinator.
- Location, movement, and serial/device identifiers are classified `restricted`.

Accepted `start.config` keys are `maxDatBytes`, `maxMediaBytes`, `maxXmpBytes`, `maxPoints`, `progressIntervalRecords`, and optional `defaultTimezoneOffsetMinutes`.

## Deliberate gaps

This is not a bundled copy of DatCon and does not claim all DatCon/Autopsy model coverage.

- Only the independently documented CRC-framed `0x0830` GPS record definition is decoded. Other RecDefs, home-point events, battery/RC telemetry, motor state, warning messages, and firmware-specific fields are not guessed.
- Encrypted onboard DAT files from newer Mavic/Air/Mini families are unsupported; the worker does not decrypt, upload, or contact DJI.
- DJI GO/Fly `.TXT` flight records, mobile application databases, cloud-synced logs, and `.SRT` telemetry are separate future parser boundaries.
- MP4/MOV `djmd`/`dbgi` protobuf telemetry, thermal RJPEG calibration payloads, and model-specific DJI maker-note fields are not decoded.
- Aircraft/device identifiers are emitted only when actually present in supported image metadata. The supported DAT GPS record does not contain an identifier, so none is inferred from a filename or directory.
- Raw DAT date/time is treated as UTC to match the documented `0x0830` interpretation; the raw integer values and the assumption are retained for review.
- Synthetic fixtures prove parser mechanics only and are not independent validation against a physical aircraft.

## Protocol example

```jsonl
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{"maxPoints":50000}}
{"type":"input","input_id":"flight-1","staged_path":"/controlled/staging/FLY005.DAT","metadata":{"source_path":"card/MISC/LOG/FLY005.DAT"}}
{"type":"finish"}
```

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
python3 - <<'PY'
import json, jsonschema
schema = json.load(open('../manifest.schema.json'))
manifest = json.load(open('technique.json'))
jsonschema.Draft202012Validator(schema).validate(manifest)
print('manifest valid')
PY
```
