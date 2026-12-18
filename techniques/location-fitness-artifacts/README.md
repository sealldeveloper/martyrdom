# Location and Fitness History Artifacts (`org.martyrdom.geolocation.history`)

Opt-in, offline forensic parser for location history and fitness activity exports using the `martyrdom.plugin/v1` protocol.

## Supported Formats

- **Google Location History**: Takeout `Records.json`, Semantic Location History (`YYYY_MONTH.json`), and modern on-device `Timeline.json` (supporting E7 integer coordinates, decimal coordinates, `geo:` URIs, and degree-formatted `latLng` strings).
- **Garmin FIT (`.fit`)**: Pure-Rust binary protocol parser for 12/14-byte headers, CRC-16 checks, Definition/Data messages (LE and BE, developer data fields, compressed timestamp headers), GPS `record` (global msg `20`), and workout `session` (global msg `18`).
- **Garmin TCX (`.tcx`)**: Streaming `quick-xml` parser for `<Activity>`, `<Lap>`, and `<Trackpoint>` elements.
- **GPX (`.gpx`)**: Streaming `quick-xml` parser for `<trkpt>`, `<wpt>`, and `<rtept>`, including Apple Health `workout-routes/*.gpx` extensions (`<speed>`, `<hAcc>`).
- **Apple Health (`export.xml`)**: Bounded streaming `quick-xml` parser for `<Workout>` (including `<WorkoutStatistics>`) and key `<Record>` items.

## Output Artifact Types

- `geo.location` (`category: "geolocation"`, `sensitivity: "private"`): Directly compatible with Martyrdom's native offline Geolocation view.
- `health.activity_record` (`category: "health"`, `sensitivity: "private"`): Workout sessions, place visits without coordinates, and bounded Apple Health summary records.

## Configuration

`start.config` enforces a strict allowlist:

- `maxInputBytes` (default 512 MiB, max 1 GiB)
- `maxRecords` (default 100,000, max 500,000)
- `maxHealthRecords` (default 25,000, max 250,000)
