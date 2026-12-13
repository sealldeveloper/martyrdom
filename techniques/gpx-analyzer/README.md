# GPX Analyzer

Read-only, streaming GPX 1.0/1.1 analysis for Postmortem. This technique follows the documented behavior of Autopsy 4.23's GPX Analyzer: GPX `wpt`, `rte`, and `trk` records become GPS Bookmark, GPS Route, and GPS Track results. Postmortem additionally emits each valid coordinate as a `geo.location` record so the same evidence can feed map and timeline views without reparsing XML.

Official behavior reference: [Autopsy 4.23 GPX Analyzer](https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/gpx_page.html).

## Inputs

- GPX 1.0 (`http://www.topografix.com/GPX/1/0`)
- GPX 1.1 (`http://www.topografix.com/GPX/1/1`)
- Case-insensitive `.gpx` extension or `application/gpx+xml` MIME type
- Coordinator-staged regular files only; no network or evidence writes

The parser recognizes namespace-prefixed and default-namespace GPX elements by local name. A declared default namespace must agree with the `version` attribute.

## Outputs

| Artifact | Meaning |
| --- | --- |
| `gps.bookmark` | One valid GPX waypoint (`wpt`). |
| `gps.route` | One route summary (`rte`) with point count, bounds, distance, time range, duration, and speed summary. |
| `gps.track` | One track summary (`trk`) with segment count and the same bounded summary fields. Distance never bridges separate track segments. |
| `geo.location` | One valid waypoint, route point, or track point with WGS84 coordinates and parent indexes. |

Point fields include latitude, longitude, elevation, name/comment/description/source/symbol/type/fix, satellite and dilution values, reported speed/course, and timestamps where present. Timestamps retain the raw value and a normalized value. Offset/Zulu timestamps are normalized to UTC. A timezone-less timestamp is preserved but is not assigned a timeline instant unless `defaultTimezoneOffsetMinutes` is explicitly configured.

When GPX does not report speed, a point speed is derived from haversine distance over elapsed time inside the same route or track segment. Both `speed_mps` and `speed_source` identify whether speed was reported or derived.

Every artifact includes:

- canonical coordinator `source_path` and optional source object ID;
- parser/version and GPX version;
- exact XPath-like record path;
- byte offset and byte length covering the source XML element;
- field-level provenance;
- `private` sensitivity because GPS evidence can reveal precise movements.

## Safety and resource controls

The XML parser is forward-only and never resolves external resources.

- DTD declarations and unknown general entities are rejected.
- XML depth, event count, input bytes, point count, and per-field text length are bounded.
- Attribute values are bounded and duplicate/malformed attributes fail closed.
- Coordinates must be finite WGS84 values (`[-90,90]`, `[-180,180]`). Invalid points are warned and skipped.
- Cancellation is checked before I/O and before every XML event.
- Default limits: 64 MiB input, depth 64, 2,000,000 XML events, 25,000 points, and 16 KiB per text field.
- Hard configurable limits: 256 MiB input, depth 128, 8,000,000 events, 100,000 points, and 64 KiB per field.
- Protocol output is capped at 128 MiB.

Configuration keys use camel case: `maxInputBytes`, `maxXmlDepth`, `maxXmlEvents`, `maxPoints`, `maxTextBytes`, `progressIntervalEvents`, and `defaultTimezoneOffsetMinutes`.

## Deliberate limitations

- Vendor extension elements are ignored unless they use a directly supported GPX point field such as base-schema `speed`; arbitrary extension XML is never copied to output.
- Routes and tracks are summarized and linked by stable indexes rather than embedding a duplicate, potentially huge points array. Coordinates are represented by the corresponding `geo.location` artifacts.
- The parser does not map-match, reverse-geocode, infer a timezone, or claim that a recorded point proves a person was present.
- Invalid numeric optional fields are omitted; invalid coordinates skip the record. No repair is attempted.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
```

Validate `technique.json` against `../manifest.schema.json` before release.
