# Picture Analyzer technique

`postmortem-picture-analyzer` is a read-only `postmortem.plugin/v1` worker for bounded image-container and metadata analysis. It provides the core forensic behavior of Autopsy 4.23's Picture Analyzer/EXIF Parser while also handling curated XMP and IPTC-IIM fields that are commonly present in modern image evidence.

## Evidence and outputs

The worker identifies inputs by file signature rather than trusting the filename extension. It supports:

- JPEG and TIFF;
- PNG and WebP;
- HEIF/HEIC and AVIF metadata readable by `kamadak-exif`;
- GIF and BMP dimensions (plus a bounded embedded-XMP packet if present).

It emits:

- `media.image.metadata` with the container type, MIME type, dimensions, curated EXIF/XMP/IPTC values, camera/device information, capture-time evidence and metadata-presence flags; and
- `geo.location` only when both latitude and longitude are valid WGS84 coordinates.

The media artifact's top-level `timestamp` is populated only when the source metadata contains a timezone/UTC offset or the coordinator/configuration supplies an explicit offset. A timezone-less EXIF time is retained as both `captured_at_raw` and normalized local ISO text, but is **not** silently treated as UTC.

### Curated metadata

The worker extracts bounded values for:

- camera make/model, lens make/model and software;
- original/create/modify timestamps, subsecond data and EXIF offsets;
- latitude, longitude and altitude;
- orientation, exposure time, f-number, sensitivity, focal length, flash, color space and resolution;
- XMP title, description, creator, keywords, rating, label and selected location fields; and
- IPTC object name, keywords, byline, location, headline, credit, source, copyright and caption fields.

Embedded thumbnail **presence** is reported, but thumbnail bytes are never emitted. Arbitrary EXIF tags, arbitrary XML properties, image pixels, ICC profiles and large binary metadata are not copied to JSONL.

## Provenance

Every artifact records:

- the coordinator-provided evidence-relative `source_path` (never the staging path when supplied);
- parser ID/version and detected container;
- exact selected field paths such as `EXIF:ExifIFD/DateTimeOriginal`, `XMP:xmp:CreateDate`, or `IPTC:2:90`; and
- byte offset/length ranges for discovered EXIF, XMP and IPTC metadata blocks when the container exposes a direct range.

For HEIF/AVIF, the library parses embedded EXIF directly. The metadata-block range can be broader than an individual ISO-BMFF item because resolving every item-location construction method would require a full media-file rewrite/parser; field provenance and source-path provenance remain exact.

## Bounds and cancellation

- No network access and no writes to evidence.
- Regular staged files only.
- Default maximum input: 128 MiB; hard maximum: 512 MiB.
- Default maximum XMP packet: 1 MiB; hard maximum: 4 MiB.
- Curated text values default to 4 KiB and are capped at 16 KiB.
- XMP parsing has packet, event and retained-field limits.
- IPTC parsing has dataset and repeated-value limits.
- Cancellation is checked before I/O, during chunked reads, and between EXIF, XMP, IPTC and artifact-emission phases.
- At most two artifacts are emitted for one input.

Configuration keys accepted in the `start` frame are `maxInputBytes`, `maxXmpBytes`, `maxTextBytes`, `progressIntervalBytes`, and optional `defaultTimezoneOffsetMinutes`.

## Deliberate exclusions

- Image pixels are not decoded and no HEIC-to-JPEG derivative is created. This avoids altering or multiplying evidence; a separate derived-file/export technique should own conversion.
- WAV metadata, RAW-vendor maker-note interpretation, ICC color-profile analysis, face/object detection and image hashing are separate analysis boundaries.
- XMP extension packets, compressed PNG iTXt XMP, corrupt/reassembled metadata fragments and encrypted containers are not reconstructed.
- The parser does not infer a timezone from GPS coordinates, locale, filename, filesystem timestamps or camera make/model.

## Protocol example

```jsonl
{"type":"start","protocol":"postmortem.plugin/v1","run_id":"run-1","config":{}}
{"type":"input","input_id":"photo-1","staged_path":"/controlled/staging/input","metadata":{"source_path":"Users/alice/Pictures/IMG_0001.HEIC","timezone_offset_minutes":600}}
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
